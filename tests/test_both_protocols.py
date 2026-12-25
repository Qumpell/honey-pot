"""What SSH and Telnet store, count and send, so that code they share cannot change it unnoticed."""
import asyncio
import contextlib
import json
import time
from datetime import datetime
from types import SimpleNamespace

import asyncssh
import pytest
from prometheus_client import REGISTRY

from app import session, utils
from app.ssh.ssh_server import HoneySSHServer
from app.stats import StatsManager
from app.telnet.telnet_server import HoneyTelnetServer
from app.utils import hash_secret
from tests.helpers import (
    GRANTED_PASSWORD,
    LOOPBACK,
    TIMEOUT,
    USERNAME,
    connect_ssh,
    finish_tasks,
    wait_until,
)

# Everything stored but the time, the ports and the confidence.
COLUMNS = ("protocol", "src_ip", "event_type", "raw", "parsed", "classification", "details", "headers")
LIMIT_MESSAGE = "Session command limit reached. Goodbye."
PROMPT = f"\x1b[01;32m{USERNAME}@ubuntu\x1b[00m:\x1b[01;34m~\x1b[00m$ "
BANNER = (
    "\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\n\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/advantage\n"
)
# Longer than the 64 characters that a username is cut to, with an exploit after the cut.
LONG_USERNAME = "u" * 70 + "${jndi:x}"


@pytest.fixture(autouse=True)
def grant_the_first_password(monkeypatch):
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)


@pytest.fixture(autouse=True)
def slow_login(monkeypatch):
    """A login within half a second of connecting is classified as a bot, so move that clock on."""
    monkeypatch.setattr(utils, "time", SimpleNamespace(time=lambda: time.time() + 60))


@pytest.fixture
async def ssh_port(start_server):
    return await start_server()


@pytest.fixture
async def telnet_port(telnet_service):
    server = HoneyTelnetServer(service=telnet_service)
    await server.start(host=LOOPBACK, port=0)
    assert server.server
    yield server.server.sockets[0].getsockname()[1]
    await server.stop()
    await finish_tasks("HoneyTelnetServer._handle_connection")


@pytest.fixture
def use_stats(recorder, monkeypatch):
    """Count the events that are stored from now on in the given StatsManager."""
    return lambda stats: monkeypatch.setattr(recorder, "stats", stats)


async def stored(database):
    rows = reversed(await database.query_recent_logs(1000))
    return [tuple(row[column] for column in COLUMNS) for row in rows]


async def wait_for_rows(database, count):
    async with asyncio.timeout(TIMEOUT):
        while len(rows := await stored(database)) < count:
            await asyncio.sleep(0.01)
    return rows


def login_rows(protocol, details):
    password_hash = hash_secret(GRANTED_PASSWORD)
    raw = f"{USERNAME}:{password_hash}"
    parsed = json.dumps({"username": USERNAME, "password_hash": password_hash})
    return [
        (protocol, LOOPBACK, "auth_attempt", raw, parsed, "password_guess", "{}", "{}"),
        (protocol, LOOPBACK, "auth_granted", raw, parsed, "honeypot_grant", details, "{}"),
    ]


def command_row(protocol, command):
    return (protocol, LOOPBACK, "command", command, json.dumps({"cmd": command}), "reconnaissance",
            '{"severity": "low", "tags": ["reconnaissance"]}', "{}")


class Telnet:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer

    async def read_to(self, marker):
        data = await asyncio.wait_for(self.reader.readuntil(marker.encode()), TIMEOUT)
        # The Telnet options that open a connection are not UTF-8.
        return data.decode(errors="replace")

    async def read_to_end(self):
        return (await asyncio.wait_for(self.reader.read(), TIMEOUT)).decode(errors="replace")

    def send(self, line):
        self.writer.write(f"{line}\r\n".encode())

    async def log_in(self, username=USERNAME, password=GRANTED_PASSWORD):
        """Log in and return what the server sent after the password."""
        await self.read_to("login: ")
        self.send(username)
        await self.read_to("Password: ")
        self.send(password)
        return await self.read_to("$ ")


@contextlib.asynccontextmanager
async def telnet_client(port):
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        yield Telnet(reader, writer)
    finally:
        writer.close()


async def read_to_prompt(process):
    return await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)


async def test_ssh_login_and_command_rows(ssh_port, database):
    async with connect_ssh(ssh_port) as conn:
        await asyncio.wait_for(conn.run("whoami"), TIMEOUT)

    grant = json.dumps({"attempts": 1, "threshold": 1})
    assert await stored(database) == login_rows("ssh", grant) + [command_row("ssh", "whoami")]


async def test_telnet_login_and_command_rows(telnet_port, database):
    async with telnet_client(telnet_port) as client:
        await client.log_in()
        client.send("whoami")
        await client.read_to("$ ")

    assert await stored(database) == login_rows("telnet", "{}") + [command_row("telnet", "whoami")]


async def test_public_key_rows(ssh_port, database):
    key = asyncssh.generate_private_key("ssh-ed25519")
    fingerprint = key.get_fingerprint("sha256")

    async with asyncssh.connect(LOOPBACK, ssh_port, username=USERNAME, client_keys=[key],
                                preferred_auth="publickey", known_hosts=None, agent_path=None, config=None):
        pass

    # AsyncSSH asks about the key and then verifies the signature, which is still one login.
    raw = f"{USERNAME}:{fingerprint}"
    parsed = json.dumps({"username": USERNAME, "pub_key": fingerprint})
    grant = json.dumps({"attempts": 1, "threshold": 1})
    assert await stored(database) == [
        ("ssh", LOOPBACK, "auth_attempt_pubkey", raw, parsed, "pubkey_guess", "{}", "{}"),
        ("ssh", LOOPBACK, "auth_granted_pubkey", raw, parsed, "honeypot_grant", grant, "{}"),
    ]


async def event_types(database):
    return [row[2] for row in await stored(database)]


def open_ssh_client(ssh_service):
    return ssh_service.open(session.Peer(LOOPBACK, 40000, 2222))


async def test_a_key_counts_once_towards_the_grant(ssh_service, database, grant_on_second_attempt):
    client = open_ssh_client(ssh_service)

    assert not await client.public_key_attempt(USERNAME, "SHA256:first")
    assert not await client.public_key_attempt(USERNAME, "SHA256:first")
    assert await client.public_key_attempt(USERNAME, "SHA256:second")

    assert await event_types(database) == ["auth_attempt_pubkey"] * 2


async def test_a_key_offered_for_another_username_is_another_attempt(ssh_service, database):
    client = open_ssh_client(ssh_service)

    await client.public_key_attempt("root", "SHA256:first")
    await client.public_key_attempt("admin", "SHA256:first")

    assert await event_types(database) == ["auth_attempt_pubkey"] * 2


async def test_a_key_grant_is_stored_when_the_login_completes(ssh_service, database):
    client = open_ssh_client(ssh_service)

    # A client may ask about a key and never prove that it holds it.
    assert await client.public_key_attempt(USERNAME, "SHA256:first")
    assert await event_types(database) == ["auth_attempt_pubkey"]

    await client.login_completed()

    assert await event_types(database) == ["auth_attempt_pubkey", "auth_granted_pubkey"]


async def test_a_password_login_is_not_also_a_key_grant(ssh_service, database):
    client = open_ssh_client(ssh_service)

    await client.public_key_attempt(USERNAME, "SHA256:first")
    await client.password_attempt(USERNAME, GRANTED_PASSWORD)
    await client.login_completed()

    assert await event_types(database) == ["auth_attempt_pubkey", "auth_attempt", "auth_granted"]


async def test_a_password_attempt_cut_off_while_being_stored_is_still_stored(ssh_service, database):
    client = open_ssh_client(ssh_service)

    async with database._lock:
        attempt = asyncio.create_task(client.password_attempt(USERNAME, GRANTED_PASSWORD))
        await asyncio.sleep(0.01)
        attempt.cancel()
        with pytest.raises(asyncio.CancelledError):
            await attempt

    # No grant row: the client never got an answer, so there was no login.
    assert await event_types(database) == ["auth_attempt"]


async def test_a_key_attempt_cut_off_while_being_stored_is_still_stored_once(ssh_service, database):
    client = open_ssh_client(ssh_service)

    # AsyncSSH cancels a request when the client sends the next one without waiting for the answer.
    async with database._lock:
        first = asyncio.create_task(client.public_key_attempt(USERNAME, "SHA256:first"))
        await asyncio.sleep(0.01)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    await client.public_key_attempt(USERNAME, "SHA256:first")

    assert await event_types(database) == ["auth_attempt_pubkey"]


def scan_row(protocol):
    return (protocol, LOOPBACK, "connection_lost", "Connection closed without auth",
            '{"reason": "scan_detected"}', "scanning", "{}")


def without_details(rows):
    return [row[:6] + row[7:] for row in rows]


async def ssh_connections_finished():
    await wait_until(lambda: not HoneySSHServer._all_connections)
    await finish_tasks("HoneySSHServer._log_scan_event")


async def test_ssh_probe_is_stored_as_a_scan(ssh_port, database):
    reader, writer = await asyncio.open_connection(LOOPBACK, ssh_port)
    await asyncio.wait_for(reader.readline(), TIMEOUT)
    writer.close()

    assert without_details(await wait_for_rows(database, 1)) == [scan_row("ssh")]


async def test_ssh_username_without_a_credential_is_a_scan(ssh_port, database):
    with pytest.raises(asyncssh.PermissionDenied):
        async with asyncssh.connect(LOOPBACK, ssh_port, username=USERNAME, client_keys=None,
                                    known_hosts=None, agent_path=None, config=None):
            pass

    assert without_details(await wait_for_rows(database, 1)) == [scan_row("ssh")]


async def test_ssh_login_is_not_also_a_scan(ssh_port, database):
    async with connect_ssh(ssh_port):
        pass
    await ssh_connections_finished()

    assert [row[2] for row in await stored(database)] == ["auth_attempt", "auth_granted"]


@pytest.mark.parametrize("sent", [b"", b"\r\n"], ids=["nothing", "blank username"])
async def test_telnet_probe_is_stored_as_a_scan(telnet_port, database, sent):
    async with telnet_client(telnet_port) as client:
        await client.read_to("login: ")
        client.writer.write(sent)
        client.writer.write_eof()
        await client.read_to_end()

    assert without_details(await stored(database)) == [scan_row("telnet")]


async def test_telnet_username_without_a_password_is_a_scan(telnet_port, database):
    async with telnet_client(telnet_port) as client:
        await client.read_to("login: ")
        client.send(USERNAME)
        await client.read_to("Password: ")
        client.writer.write_eof()
        await client.read_to_end()

    assert without_details(await stored(database)) == [scan_row("telnet")]


async def test_telnet_refuses_a_login_whose_own_attempt_was_not_granted(
        telnet_port, database, auth_manager, monkeypatch):
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 2)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 2)
    register_attempt = auth_manager.register_attempt

    async def overtaken(ip):
        result = await register_attempt(ip)
        await register_attempt(ip)
        return result

    monkeypatch.setattr(auth_manager, "register_attempt", overtaken)

    async with telnet_client(telnet_port) as client:
        await client.read_to("login: ")
        client.send(USERNAME)
        await client.read_to("Password: ")
        client.send(GRANTED_PASSWORD)
        # Another connection earned the grant meanwhile, but this attempt did not.
        assert "Login incorrect" in await client.read_to("login: ")

        client.send(USERNAME)
        await client.read_to("Password: ")
        client.send(GRANTED_PASSWORD)
        assert "Welcome to Ubuntu" in await client.read_to("$ ")

    assert [row[2] for row in await stored(database)] == ["auth_attempt", "auth_attempt", "auth_granted"]


async def test_events_are_counted_and_the_daily_summary_survives_a_restart(
        ssh_port, telnet_port, database, use_stats):
    day = datetime.now().strftime("%Y-%m-%d")
    labels = [{"protocol": protocol, "classification": classification}
              for protocol in ("ssh", "telnet") for classification in ("password_guess", "honeypot_grant")]

    def counted():
        return [REGISTRY.get_sample_value("honeypot_events_total", label) or 0 for label in labels]

    async def summary_of(stats, total):
        async with asyncio.timeout(TIMEOUT):
            while True:
                await stats.flush()
                summary = await database.get_daily_summary(day)
                if summary and summary["total"] >= total:
                    return summary["total"], summary["counts"]
                await asyncio.sleep(0.01)

    before = counted()
    stats = StatsManager(database)
    use_stats(stats)
    async with connect_ssh(ssh_port):
        pass
    assert await summary_of(stats, 2) == (2, {"password_guess": 1, "honeypot_grant": 1})

    restarted = StatsManager(database)
    await restarted.load_today_stats()
    use_stats(restarted)
    async with telnet_client(telnet_port) as client:
        await client.log_in()

    assert await summary_of(restarted, 4) == (4, {"password_guess": 2, "honeypot_grant": 2})
    assert [after - earlier for after, earlier in zip(counted(), before)] == [1, 1, 1, 1]


async def test_ssh_banner_and_logout(ssh_port):
    async with connect_ssh(ssh_port) as conn:
        process = await conn.create_process()
        assert await read_to_prompt(process) == BANNER + PROMPT
        process.stdin.write("exit\n")
        assert await asyncio.wait_for(process.stdout.read(), TIMEOUT) == "\nlogout\n"


async def test_telnet_banner(telnet_port):
    async with telnet_client(telnet_port) as client:
        # Telnet has one blank line more than SSH between the banner and the prompt.
        assert await client.log_in() == (BANNER + "\n").replace("\n", "\r\n") + PROMPT


@pytest.mark.parametrize("command", ["exit", "logout", "quit"])
async def test_telnet_exit_disconnects(telnet_port, database, command):
    async with telnet_client(telnet_port) as client:
        await client.log_in()
        client.send(command)
        # The client has not closed its side, so the end of the stream means that the server has.
        assert "logout" in await client.read_to_end()

    assert [row[3] for row in await stored(database) if row[2] == "command"] == [command]


async def test_telnet_command_limit_disconnects(telnet_port, database, monkeypatch):
    monkeypatch.setattr(session, "MAX_COMMANDS_PER_SESSION", 3)

    async with telnet_client(telnet_port) as client:
        await client.log_in()
        client.send("\r\n".join(["whoami"] * 10))
        assert LIMIT_MESSAGE in await client.read_to_end()

    assert [row[3] for row in await stored(database) if row[2] == "command"] == ["whoami"] * 3


async def test_exec_over_the_command_limit_gets_the_message_and_no_status(ssh_port, monkeypatch):
    monkeypatch.setattr(session, "MAX_COMMANDS_PER_SESSION", 1)

    async with connect_ssh(ssh_port) as conn:
        result = await asyncio.wait_for(conn.run("whoami\nwhoami"), TIMEOUT)

    assert LIMIT_MESSAGE in result.stdout
    assert result.exit_status is None


async def test_ssh_exit_leaves_another_open_channel_working(ssh_port):
    async with connect_ssh(ssh_port) as conn:
        first = await conn.create_process()
        second = await conn.create_process()
        await read_to_prompt(first)
        await read_to_prompt(second)

        first.stdin.write("exit\n")
        await asyncio.wait_for(first.wait_closed(), TIMEOUT)
        second.stdin.write("whoami\n")

        assert (await read_to_prompt(second)).startswith(f"{USERNAME}\n")


def active_sessions(protocol):
    return REGISTRY.get_sample_value("honeypot_active_sessions", {"protocol": protocol}) or 0


async def test_ssh_counts_each_channel_as_a_session(ssh_port):
    before = active_sessions("ssh")

    async with connect_ssh(ssh_port) as conn:
        assert active_sessions("ssh") == before
        processes = [await conn.create_process() for _ in range(2)]
        assert active_sessions("ssh") == before + 2

        for process in processes:
            process.close()
        await wait_until(lambda: active_sessions("ssh") == before)


async def test_telnet_counts_each_connection_as_a_session(telnet_port):
    before = active_sessions("telnet")

    async with telnet_client(telnet_port) as client:
        await client.read_to("login: ")
        assert active_sessions("telnet") == before + 1
        client.writer.write_eof()
        await client.read_to_end()

    assert active_sessions("telnet") == before


async def test_ssh_shell_and_classifier_get_the_username_as_sent(ssh_port, database):
    async with asyncssh.connect(LOOPBACK, ssh_port, username=LONG_USERNAME, password=GRANTED_PASSWORD,
                                preferred_auth="password", known_hosts=None, client_keys=None,
                                agent_path=None, config=None) as conn:
        result = await asyncio.wait_for(conn.run("whoami"), TIMEOUT)

    assert result.stdout == f"{LONG_USERNAME}\n"
    assert (await stored(database))[0][5] == "exploit_attempt"


async def test_telnet_shell_and_classifier_get_the_username_cut(telnet_port, database):
    async with telnet_client(telnet_port) as client:
        await client.log_in(username=LONG_USERNAME)
        client.send("whoami")

        assert LONG_USERNAME[:64] in (await client.read_to("$ ")).splitlines()

    assert (await stored(database))[0][5] == "password_guess"
