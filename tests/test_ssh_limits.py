import asyncio

import asyncssh
import pytest

from app.config import HOST_KEY_PATH
from app.limits import ConnectionLimiter
from app.ssh import ssh_server, ssh_session
from app.ssh.ssh_server import HoneySSHServer
from app.startup import ensure_host_key
from tests.helpers import LOOPBACK, TIMEOUT, connect_ssh, finish_tasks, longest_hold, wait_until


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
    await finish_tasks("HoneySSHSession._log_command")


async def logged_commands(database):
    await finish_tasks("HoneySSHSession._process_buffer")
    await finish_tasks("HoneySSHSession._log_command")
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


async def test_connections_over_the_per_ip_limit_are_dropped(start_server, open_client, database, auth_manager):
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


async def test_a_burst_cannot_exceed_the_total_limit(start_server, open_client):
    limiter = limiter_with(max_total=3, max_per_ip=0)
    port = await start_server(limiter)

    clients = await asyncio.gather(*[open_client(port) for _ in range(12)])

    assert sum(client.served for client in clients) == 3
    assert limiter.open_connections == 3


async def test_connections_over_the_rate_limit_are_dropped(start_server, open_client):
    limiter = limiter_with(rate_max=3)
    port = await start_server(limiter)
    served = []

    for _ in range(5):
        client = await open_client(port)
        served.append(client.served)
        client.writer.close()
        await wait_until(lambda: limiter.open_connections == 0)

    assert served == [True, True, True, False, False]


@pytest.fixture
def timeouts(monkeypatch):
    def set_timeouts(idle=30.0, duration=30.0):
        monkeypatch.setattr(ssh_server, "SESSION_IDLE_TIMEOUT", idle)
        monkeypatch.setattr(ssh_server, "MAX_SESSION_DURATION", duration)

    return set_timeouts


async def read_until_closed(process):
    output = ""
    try:
        while data := await asyncio.wait_for(process.stdout.read(1024), TIMEOUT):
            output += data
    except asyncssh.Error:
        pass
    return output


async def test_authenticated_connection_without_a_session_times_out(start_server, timeouts):
    timeouts(idle=0.5)
    port = await start_server()

    async with connect_ssh(port) as conn:
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)


async def test_idle_shell_is_told_and_disconnected(start_server, timeouts):
    timeouts(idle=0.5)
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process()
        assert "Session timed out" in await read_until_closed(process)


async def test_activity_does_not_extend_the_maximum_duration(start_server, timeouts):
    timeouts(idle=0.6, duration=1.5)
    port = await start_server()
    clock = asyncio.get_running_loop().time

    async with connect_ssh(port) as conn:
        started = clock()
        process = await conn.create_process()
        while not conn.is_closed() and clock() - started < TIMEOUT:
            try:
                process.stdin.write("\n")
            except BrokenPipeError:
                # The server closed the channel before the client noticed the whole connection was gone.
                break
            await asyncio.sleep(0.2)

        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)
        # Longer than the idle timeout: the input did count as activity.
        assert clock() - started > 1.0


async def test_only_four_channels_are_open_at_once(start_server):
    port = await start_server()

    async with connect_ssh(port) as conn:
        processes = [await conn.create_process() for _ in range(4)]
        with pytest.raises(asyncssh.ChannelOpenError):
            await conn.create_process()

        processes[0].close()
        await asyncio.wait_for(processes[0].wait_closed(), TIMEOUT)
        await conn.create_process()


async def test_input_that_never_ends_a_line_is_logged_and_dropped(start_server, database):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process()
        process.stdin.write("A" * 70_000)
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["A" * 256]


async def test_client_that_leaves_its_channel_unread_is_disconnected(start_server, monkeypatch):
    monkeypatch.setattr(ssh_server, "MAX_UNSENT_OUTPUT", 10_000)
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(window=1024)
        process.stdin.write("\n" * 5000)
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)


async def test_client_that_stops_reading_the_socket_is_disconnected(start_server, monkeypatch):
    monkeypatch.setattr(ssh_server, "MAX_UNSENT_OUTPUT", 10_000)
    limiter = limiter_with()
    port = await start_server(limiter)

    async with connect_ssh(port) as conn:
        process = await conn.create_process()
        await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)
        conn._transport.pause_reading()
        process.stdin.write("\n" * 60_000)
        await wait_until(lambda: limiter.open_connections == 0)
        conn.abort()


@pytest.mark.parametrize("term_type", [None, "xterm"], ids=["no terminal", "terminal"])
async def test_a_large_script_is_recorded_up_to_the_command_limit(start_server, database, term_type):
    """Regression: input over MAX_PENDING_INPUT once left only the first command stored."""
    port = await start_server()
    script = [f"echo line-{i:05d}-{'x' * 15}" for i in range(3000)]
    assert len("\n".join(script)) > ssh_session.MAX_PENDING_INPUT

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type=term_type)
        process.stdin.write("".join(f"{line}\n" for line in script))
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == script[:ssh_session.MAX_COMMANDS_PER_SESSION]


async def test_blank_lines_in_front_do_not_hide_commands(start_server, database, monkeypatch):
    """Their prompts are enough output to get the connection dropped before the commands are reached."""
    monkeypatch.setattr(ssh_server, "MAX_UNSENT_OUTPUT", 10_000)
    port = await start_server()

    async with connect_ssh(port) as conn:
        # The output is left unread.
        process = await conn.create_process(window=1024)
        process.stdin.write("\n" * 5000 + "whoami\nuname\nexit\nid\n")
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["whoami", "uname", "exit"]


async def test_blank_lines_do_not_hold_up_other_clients(start_server, monkeypatch):
    port = await start_server()

    async def send_blank_lines():
        async with connect_ssh(port) as conn:
            process = await conn.create_process()
            process.stdin.write("\n" * 2000 + "exit\n")
            await read_until_closed(process)

    assert await longest_hold(monkeypatch, ssh_session.HoneySSHSession, send_blank_lines) < 10
