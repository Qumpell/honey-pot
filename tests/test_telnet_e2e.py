import asyncio

import pytest

from app.telnet.telnet_server import HoneyTelnetServer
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

LOGIN_PROMPT = b"login: "
PASSWORD_PROMPT = b"Password: "
PROMPT_END = b"$ "


@pytest.fixture
async def telnet_server(database, auth_manager, grant_on_second_attempt):
    server = HoneyTelnetServer(auth_manager=auth_manager)
    await server.start(host=LOOPBACK, port=0)
    yield server
    await server.stop()
    # A session may still be logging; let it finish before the database closes.
    async with asyncio.timeout(TIMEOUT):
        while server.sessions:
            await asyncio.sleep(0.01)


async def test_login_and_command_are_logged(telnet_server, database):
    port = telnet_server.server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection(LOOPBACK, port)

    async def read_to(marker):
        return await asyncio.wait_for(reader.readuntil(marker), TIMEOUT)

    async def send(line):
        writer.write(f"{line}\r\n".encode())
        await writer.drain()

    async def log_in(password):
        await send(USERNAME)
        await read_to(PASSWORD_PROMPT)
        await send(password)

    try:
        await read_to(LOGIN_PROMPT)
        await log_in(REFUSED_PASSWORD)
        assert b"Login incorrect" in await read_to(LOGIN_PROMPT)

        await log_in(GRANTED_PASSWORD)
        assert b"Welcome to Ubuntu" in await read_to(PROMPT_END)

        await send(COMMAND)
        assert USERNAME.encode() in (await read_to(PROMPT_END)).splitlines()

        await send(EXIT_COMMAND)
        assert b"logout" in await asyncio.wait_for(reader.read(), TIMEOUT)
    finally:
        writer.close()

    await assert_session_logged(database, "telnet", port)
