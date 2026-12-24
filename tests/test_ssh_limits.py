import asyncio

import asyncssh
import pytest

from app.config import HOST_KEY_PATH
from app.limits import ConnectionLimiter
from app.ssh import ssh_session
from app.ssh.ssh_server import HoneySSHServer
from app.startup import ensure_host_key
from tests.helpers import LOOPBACK, TIMEOUT, connect_ssh, finish_tasks, open_client, wait_until


@pytest.fixture
async def start_server(database, auth_manager, monkeypatch):
    """Start an SSH honeypot on loopback that grants the first password."""
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)
    await ensure_host_key()
    servers = []

    async def start(limiter=None):
        limiter = limiter or ConnectionLimiter.from_config("SSH")
        server = await asyncssh.listen(
            host=LOOPBACK,
            port=0,
            server_factory=lambda: HoneySSHServer(auth_manager=auth_manager, limiter=limiter),
            server_host_keys=[HOST_KEY_PATH],
            encoding="utf-8",
        )
        servers.append(server)
        return server.get_port()

    yield start
    await HoneySSHServer.close_all_sessions()
    for server in servers:
        server.close()
        await asyncio.wait_for(server.wait_closed(), TIMEOUT)
    await finish_tasks("HoneySSHSession._process_buffer")


async def logged_commands(database):
    await finish_tasks("HoneySSHSession._process_buffer")
    rows = reversed(await database.query_recent_logs(1000))
    return [row["raw"] for row in rows if row["event_type"] == "command"]


async def test_no_command_is_accepted_after_the_command_limit(start_server, database, monkeypatch):
    monkeypatch.setattr(ssh_session, "MAX_COMMANDS_PER_SESSION", 3)
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process()
        process.stdin.write("whoami\n" * 10)
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["whoami"] * 3


async def test_nothing_after_exit_is_run(start_server, database):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process()
        process.stdin.write("exit\nwhoami\n")
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["exit"]


async def test_new_channels_do_not_reset_the_command_limit(start_server, database, monkeypatch):
    monkeypatch.setattr(ssh_session, "MAX_COMMANDS_PER_SESSION", 3)
    port = await start_server()

    async with connect_ssh(port) as conn:
        for _ in range(5):
            if conn.is_closed():
                break
            process = await conn.create_process()
            await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)
            process.stdin.write("whoami\n")
            try:
                await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)
            except asyncio.IncompleteReadError:
                break
            process.close()
            await asyncio.wait_for(process.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["whoami"] * 3


def limiter_with(**limit_settings):
    limiter = ConnectionLimiter.from_config("SSH")
    for name, value in limit_settings.items():
        setattr(limiter, name, value)
    return limiter


async def test_connections_over_the_per_ip_limit_are_dropped(start_server, database, auth_manager):
    limiter = limiter_with(max_per_ip=2)
    port = await start_server(limiter)

    clients = [await open_client(port) for _ in range(5)]
    await finish_tasks("AuthManager.check_aggressive_scan")

    assert [client.served for client in clients] == [True, True, False, False, False]
    assert await database.query_recent_logs() == []
    # Refused connections still count toward scan detection.
    assert len(auth_manager._conn_history[LOOPBACK]) == 5

    clients[0].writer.close()
    await wait_until(lambda: limiter.open_connections == 1)
    assert (await open_client(port)).served


async def test_a_burst_cannot_exceed_the_total_limit(start_server):
    limiter = limiter_with(max_total=3, max_per_ip=0)
    port = await start_server(limiter)

    clients = await asyncio.gather(*[open_client(port) for _ in range(12)])

    assert sum(client.served for client in clients) == 3
    assert limiter.open_connections == 3


async def test_connections_over_the_rate_limit_are_dropped(start_server):
    limiter = limiter_with(rate_max=3)
    port = await start_server(limiter)
    served = []

    for _ in range(5):
        client = await open_client(port)
        served.append(client.served)
        client.writer.close()
        await wait_until(lambda: limiter.open_connections == 0)

    assert served == [True, True, True, False, False]
