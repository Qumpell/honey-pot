import asyncio

import pytest

from app.telnet.telnet_server import HoneyTelnetServer
from app.utils import hash_secret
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
async def telnet_server(telnet_service, grant_on_second_attempt):
    server = HoneyTelnetServer(service=telnet_service)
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


def auth_row(event_type, password):
    return event_type, f"{USERNAME}:{hash_secret(password)}"


# What one refused login, one granted login and three commands must leave in the database.
SESSION_ROWS = [
    auth_row("auth_attempt", REFUSED_PASSWORD),
    auth_row("auth_attempt", GRANTED_PASSWORD),
    auth_row("auth_granted", GRANTED_PASSWORD),
    ("command", COMMAND),
    ("command", "pwd"),
    ("command", EXIT_COMMAND),
]
SESSION_LINES = [USERNAME, REFUSED_PASSWORD, USERNAME, GRANTED_PASSWORD, COMMAND, "pwd", EXIT_COMMAND]
# What the server sends once it has handled each of those lines but the last.
ANSWERS = [PASSWORD_PROMPT, LOGIN_PROMPT, PASSWORD_PROMPT, PROMPT_END, PROMPT_END, PROMPT_END]


async def stored_rows(server, database, chunks):
    """Send each chunk once the server has answered the one before it, then return what was logged.

    chunks is a list of (bytes to send, answer to wait for); None means do not wait.
    """
    port = server.server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        await asyncio.wait_for(reader.readuntil(LOGIN_PROMPT), TIMEOUT)
        for data, answer in chunks:
            writer.write(data)
            if answer:
                await asyncio.wait_for(reader.readuntil(answer), TIMEOUT)
        # Closing only the sending side lets the server finish everything it received.
        writer.write_eof()
        await asyncio.wait_for(reader.read(), TIMEOUT)
    finally:
        writer.close()

    rows = reversed(await database.query_recent_logs())
    return [(row["event_type"], row["raw"]) for row in rows]


@pytest.mark.parametrize("ending", [b"\r\n", b"\r\0", b"\r", b"\n"], ids=["cr-lf", "cr-nul", "cr", "lf"])
async def test_line_endings_one_line_per_packet(telnet_server, database, ending):
    chunks = [(line.encode() + ending, answer) for line, answer in zip(SESSION_LINES, ANSWERS + [None])]

    assert await stored_rows(telnet_server, database, chunks) == SESSION_ROWS


@pytest.mark.parametrize("ending", [b"\r\n", b"\r\0", b"\r", b"\n"], ids=["cr-lf", "cr-nul", "cr", "lf"])
async def test_line_endings_several_lines_in_one_packet(telnet_server, database, ending):
    data = b"".join(line.encode() + ending for line in SESSION_LINES)

    assert await stored_rows(telnet_server, database, [(data, None)]) == SESSION_ROWS


@pytest.mark.parametrize("second", [b"\n", b"\0"], ids=["lf", "nul"])
async def test_packets_split_between_cr_and_its_second_byte(telnet_server, database, second):
    # The second byte of each ending is sent only after the server has acted on the CR.
    chunks = [
        ((second if number else b"") + line.encode() + b"\r", answer)
        for number, (line, answer) in enumerate(zip(SESSION_LINES, ANSWERS + [None]))
    ]

    assert await stored_rows(telnet_server, database, chunks) == SESSION_ROWS


async def test_late_lf_does_not_shift_the_password_into_the_username(telnet_server, database):
    chunks = [
        (f"{USERNAME}\r".encode(), PASSWORD_PROMPT),
        (f"\n{REFUSED_PASSWORD}\r\n{USERNAME}\r\n{GRANTED_PASSWORD}\r\n".encode(), None),
    ]

    assert await stored_rows(telnet_server, database, chunks) == SESSION_ROWS[:3]


async def test_telnet_command_between_cr_and_lf_does_not_add_a_line(telnet_server, database):
    do_suppress_go_ahead = b"\xff\xfd\x03"
    data = b"".join(line.encode() + b"\r" + do_suppress_go_ahead + b"\n" for line in SESSION_LINES)

    assert await stored_rows(telnet_server, database, [(data, None)]) == SESSION_ROWS


@pytest.mark.parametrize("ending", [b"\r\n", b"\r\0", b"\r", b"\n"], ids=["cr-lf", "cr-nul", "cr", "lf"])
async def test_empty_password_is_still_read_as_its_own_line(telnet_server, database, ending):
    data = USERNAME.encode() + ending + ending

    assert await stored_rows(telnet_server, database, [(data, None)]) == [auth_row("auth_attempt", "")]


async def test_line_ends_are_sent_as_one_cr_and_one_lf(telnet_server, database):
    port = telnet_server.server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    received = b""

    async def exchange(data, marker):
        nonlocal received
        writer.write(data)
        received += await asyncio.wait_for(reader.readuntil(marker), TIMEOUT)

    try:
        await exchange(b"", LOGIN_PROMPT)
        for password in (REFUSED_PASSWORD, GRANTED_PASSWORD):
            await exchange(f"{USERNAME}\r\n".encode(), PASSWORD_PROMPT)
            await exchange(f"{password}\r\n".encode(),
                           LOGIN_PROMPT if password == REFUSED_PASSWORD else PROMPT_END)
        await exchange(b"\x03", PROMPT_END)
        await exchange(b"A" * 257, PROMPT_END)
        writer.write(f"{EXIT_COMMAND}\r\n".encode())
        received += await asyncio.wait_for(reader.read(), TIMEOUT)
    finally:
        writer.close()

    for message in (b"Login incorrect", b"^C", b"command too long", b"logout"):
        assert message in received
    assert b"\r\r" not in received


# The interrupt key, and the Telnet command that stands for it (IAC IP).
@pytest.mark.parametrize("interrupt", [b"\x03", b"\xff\xf4"], ids=["ctrl-c", "iac-ip"])
async def test_an_interrupt_at_the_login_prompt_drops_the_typed_username(telnet_server, database, interrupt):
    chunks = [
        (b"junk" + interrupt, LOGIN_PROMPT),
        (f"{USERNAME}\r\n".encode(), PASSWORD_PROMPT),
        (f"{REFUSED_PASSWORD}\r\n".encode(), None),
    ]

    assert await stored_rows(telnet_server, database, chunks) == [auth_row("auth_attempt", REFUSED_PASSWORD)]


@pytest.mark.parametrize("interrupt", [b"\x03", b"\xff\xf4"], ids=["ctrl-c", "iac-ip"])
async def test_an_interrupt_in_the_shell_drops_the_typed_command(telnet_server, database, interrupt):
    chunks = [(line.encode() + b"\r\n", answer) for line, answer in zip(SESSION_LINES[:4], ANSWERS)]
    chunks += [(b"junk" + interrupt, PROMPT_END), (b"pwd\r\n", PROMPT_END)]

    assert await stored_rows(telnet_server, database, chunks) == SESSION_ROWS[:3] + [("command", "pwd")]
