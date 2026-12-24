import asyncio

import asyncssh
import pytest

from app.config import HOST_KEY_PATH
from app.ssh.ssh_server import HoneySSHServer
from app.startup import ensure_host_key
from tests.helpers import (
    COMMAND,
    EXIT_COMMAND,
    GRANTED_PASSWORD,
    LOOPBACK,
    REFUSED_PASSWORD,
    TIMEOUT,
    USERNAME,
    assert_session_logged,
)

PROMPT_END = "$ "


@pytest.fixture
async def ssh_port(database, auth_manager, grant_on_second_attempt):
    # start_ssh_honeypot() listens on 0.0.0.0, so the test repeats its listen call on loopback.
    await ensure_host_key()
    server = await asyncssh.listen(
        host=LOOPBACK,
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
        LOOPBACK,
        port,
        username=USERNAME,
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
        await connect(ssh_port, REFUSED_PASSWORD)

    async with connect(ssh_port, GRANTED_PASSWORD) as conn:
        process = await conn.create_process(term_type="xterm")

        async def read_to_prompt():
            return await asyncio.wait_for(process.stdout.readuntil(PROMPT_END), TIMEOUT)

        assert "Welcome to Ubuntu" in await read_to_prompt()

        process.stdin.write(f"{COMMAND}\n")
        assert USERNAME in (await read_to_prompt()).splitlines()

        process.stdin.write(f"{EXIT_COMMAND}\n")
        assert "logout" in await asyncio.wait_for(process.stdout.read(), TIMEOUT)

    await assert_session_logged(database, "ssh", ssh_port)
