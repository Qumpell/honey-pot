import asyncio
import json

import pytest

from app.telnet.telnet_server import HoneyTelnetServer

TIMEOUT = 10


@pytest.fixture
async def telnet_server(database, auth_manager, grant_on_second_attempt):
    server = HoneyTelnetServer(auth_manager=auth_manager)
    await server.start(host="127.0.0.1", port=0)
    yield server
    await server.stop()
    # A session may still be logging; let it finish before the database closes.
    async with asyncio.timeout(TIMEOUT):
        while server.sessions:
            await asyncio.sleep(0.01)


async def test_login_and_command_are_logged(telnet_server, database):
    port = telnet_server.server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    async def expect(marker):
        return await asyncio.wait_for(reader.readuntil(marker), TIMEOUT)

    async def send(line):
        writer.write(line + b"\r\n")
        await writer.drain()

    try:
        await expect(b"login: ")
        await send(b"admin")
        await expect(b"Password: ")
        await send(b"first-guess")
        assert b"Login incorrect" in await expect(b"login: ")

        await send(b"admin")
        await expect(b"Password: ")
        await send(b"second-guess")
        assert b"Welcome to Ubuntu" in await expect(b"$ ")

        await send(b"whoami")
        assert b"admin" in (await expect(b"$ ")).splitlines()

        await send(b"exit")
        assert b"logout" in await asyncio.wait_for(reader.read(), TIMEOUT)
    finally:
        writer.close()

    rows = list(reversed(await database.query_recent_logs()))
    assert [row["event_type"] for row in rows] == [
        "auth_attempt", "auth_attempt", "auth_granted", "command", "command",
    ]
    for row in rows:
        assert (row["protocol"], row["src_ip"], row["dst_port"]) == ("telnet", "127.0.0.1", port)
    assert json.loads(rows[0]["parsed"])["username"] == "admin"
    assert rows[2]["classification"] == "honeypot_grant"
    assert (rows[3]["raw"], rows[3]["classification"]) == ("whoami", "reconnaissance")
