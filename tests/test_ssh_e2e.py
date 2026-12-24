import asyncio
import json

import asyncssh
import pytest

from app.config import HOST_KEY_PATH
from app.ssh.ssh_server import HoneySSHServer
from app.startup import ensure_host_key

TIMEOUT = 10


@pytest.fixture
async def ssh_port(database, auth_manager, grant_on_second_attempt):
    # start_ssh_honeypot() listens on 0.0.0.0, so the test repeats its listen call on loopback.
    await ensure_host_key()
    server = await asyncssh.listen(
        host="127.0.0.1",
        port=0,
        server_factory=lambda: HoneySSHServer(auth_manager=auth_manager),
        server_host_keys=[HOST_KEY_PATH],
        encoding="utf-8",
    )
    yield server.get_port()
    await HoneySSHServer.close_all_sessions()
    server.close()
    await asyncio.wait_for(server.wait_closed(), TIMEOUT)


def connect(port, password):
    return asyncssh.connect(
        "127.0.0.1",
        port,
        username="admin",
        password=password,
        preferred_auth="password",
        # Ignore the developer's own SSH setup.
        known_hosts=None,
        client_keys=None,
        agent_path=None,
        config=None,
    )


async def test_login_and_command_are_logged(ssh_port, database):
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(ssh_port, "first-guess")

    async with connect(ssh_port, "second-guess") as conn:
        process = await conn.create_process(term_type="xterm")
        welcome = await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)
        assert "Welcome to Ubuntu" in welcome

        process.stdin.write("whoami\n")
        output = await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)
        assert "admin" in output.splitlines()

        process.stdin.write("exit\n")
        assert "logout" in await asyncio.wait_for(process.stdout.read(), TIMEOUT)

    rows = list(reversed(await database.query_recent_logs()))
    assert [row["event_type"] for row in rows] == [
        "auth_attempt", "auth_attempt", "auth_granted", "command", "command",
    ]
    for row in rows:
        assert (row["protocol"], row["src_ip"], row["dst_port"]) == ("ssh", "127.0.0.1", ssh_port)
    assert json.loads(rows[0]["parsed"])["username"] == "admin"
    assert rows[2]["classification"] == "honeypot_grant"
    assert (rows[3]["raw"], rows[3]["classification"]) == ("whoami", "reconnaissance")
