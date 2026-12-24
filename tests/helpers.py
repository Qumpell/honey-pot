"""Values and checks shared by the SSH and Telnet end-to-end tests."""
import asyncio
import json
from types import SimpleNamespace

import asyncssh

LOOPBACK = "127.0.0.1"
TIMEOUT = 10
USERNAME = "admin"
REFUSED_PASSWORD = "first-guess"
GRANTED_PASSWORD = "second-guess"
COMMAND = "whoami"
EXIT_COMMAND = "exit"


async def assert_session_logged(database, protocol, port):
    """One refused login, one granted login, then COMMAND and EXIT_COMMAND."""
    rows = list(reversed(await database.query_recent_logs()))

    assert [row["event_type"] for row in rows] == [
        "auth_attempt", "auth_attempt", "auth_granted", "command", "command",
    ]
    for row in rows:
        assert (row["protocol"], row["src_ip"], row["dst_port"]) == (protocol, LOOPBACK, port)
    assert json.loads(rows[0]["parsed"])["username"] == USERNAME
    assert rows[2]["classification"] == "honeypot_grant"
    assert (rows[3]["raw"], rows[3]["classification"]) == (COMMAND, "reconnaissance")
    assert json.loads(rows[3]["details"]) == {"severity": "low", "tags": ["reconnaissance"]}


def connect_ssh(port, password=GRANTED_PASSWORD):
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


async def finish_tasks(qualname):
    """Wait for the server's background tasks that run the given coroutine function."""
    async with asyncio.timeout(TIMEOUT):
        while running := [task for task in asyncio.all_tasks()
                          if getattr(task.get_coro(), "__qualname__", "") == qualname]:
            await asyncio.wait(running)


async def logged_commands(database):
    await finish_tasks("HoneySSHSession._process_buffer")
    await finish_tasks("HoneySSHSession._run_exec")
    await finish_tasks("HoneySSHSession._log_command")
    rows = reversed(await database.query_recent_logs(1000))
    return [row["raw"] for row in rows if row["event_type"] == "command"]


async def open_client(port):
    """Open a TCP connection; served says whether the server sent anything before closing it."""
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        served = bool(await asyncio.wait_for(reader.read(100), TIMEOUT))
    except ConnectionError:
        served = False
    return SimpleNamespace(served=served, reader=reader, writer=writer)


async def wait_until(condition):
    async with asyncio.timeout(TIMEOUT):
        while not condition():
            await asyncio.sleep(0.01)


async def longest_hold(monkeypatch, session_class, action):
    """The most writes session_class made during action without any other task getting a turn."""
    write = session_class._write
    run = longest = 0

    def counted_write(session, text):
        nonlocal run, longest
        run += 1
        longest = max(longest, run)
        write(session, text)

    async def other_task():
        nonlocal run
        while True:
            run = 0
            await asyncio.sleep(0)

    monkeypatch.setattr(session_class, "_write", counted_write)
    ticker = asyncio.create_task(other_task())
    try:
        await action()
    finally:
        ticker.cancel()
    return longest
