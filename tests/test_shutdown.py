import asyncio
import contextlib
import json
import sqlite3
from datetime import datetime

import asyncssh
import pytest

import main
from app import db
from app.ssh.ssh_server import HoneySSHServer
from app.telnet.telnet_server import HoneyTelnetServer
from app.utils import EventType, now_iso
from tests.helpers import GRANTED_PASSWORD, LOOPBACK, TIMEOUT, USERNAME, connect_ssh


def tasks_running(qualname):
    return [task for task in asyncio.all_tasks()
            if getattr(task.get_coro(), "__qualname__", "") == qualname and not task.done()]


async def start_main(path, monkeypatch):
    """Run main() on loopback, granting the first password. Return its task and the ports."""
    started = asyncio.Event()
    ports = {}
    listen = asyncssh.listen
    start_telnet = HoneyTelnetServer.start
    start_telnet_honeypot = main.start_telnet_honeypot

    # main() listens on every interface and fixed ports; keep the test on loopback.
    async def listen_on_loopback(**options):
        server = await listen(**{**options, "host": LOOPBACK, "port": 0})
        ports["ssh"] = server.get_port()
        return server

    async def start_telnet_on_loopback(server, host, port):
        listener = await start_telnet(server, host=LOOPBACK, port=0)
        ports["telnet"] = listener.sockets[0].getsockname()[1]
        return listener

    async def start_last_server(*args, **options):
        server = await start_telnet_honeypot(*args, **options)
        started.set()
        return server

    monkeypatch.setattr(asyncssh, "listen", listen_on_loopback)
    monkeypatch.setattr(HoneyTelnetServer, "start", start_telnet_on_loopback)
    monkeypatch.setattr(main, "start_telnet_honeypot", start_last_server)
    monkeypatch.setattr(main, "start_http_server", lambda port: None)
    monkeypatch.setattr(main, "Database", lambda: db.Database(path))
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)

    app = asyncio.create_task(main.main())
    async with asyncio.timeout(TIMEOUT):
        await started.wait()
    return app, ports


async def stop_main(app):
    # Cancelling main() is what Ctrl+C does under asyncio.run().
    app.cancel()
    async with asyncio.timeout(TIMEOUT):
        await app


async def test_main_counts_the_per_ip_limit_over_both_protocols(tmp_path, monkeypatch, open_client):
    monkeypatch.setattr("app.config.MAX_CONNS_PER_IP", 2)
    app, ports = await start_main(str(tmp_path / "main.db"), monkeypatch)

    clients = [await open_client(ports[protocol]) for protocol in ("ssh", "telnet", "ssh", "telnet")]

    assert [client.served for client in clients] == [True, True, False, False]
    await stop_main(app)


async def test_main_detects_over_both_protocols(tmp_path, monkeypatch, open_client):
    monkeypatch.setattr("app.config.DETECT_BRUTE_ATTEMPTS", 2)
    path = str(tmp_path / "main.db")
    app, ports = await start_main(path, monkeypatch)

    # Seven connections that never log in, which is a burst only when both protocols are added up.
    for protocol in ["ssh"] * 4 + ["telnet"] * 3:
        client = await open_client(ports[protocol])
        client.writer.close()
    async with connect_ssh(ports["ssh"]):
        pass
    reader, writer = await asyncio.open_connection(LOOPBACK, ports["telnet"])
    for line, answer in (("", b"login: "), (f"{USERNAME}\r\n", b"Password: "), (f"{GRANTED_PASSWORD}\r\n", b"$ ")):
        writer.write(line.encode())
        await asyncio.wait_for(reader.readuntil(answer), TIMEOUT)
    writer.close()
    await stop_main(app)

    stored = sqlite3.connect(path)
    try:
        rows = stored.execute("SELECT protocol, event_type, details FROM logs ORDER BY id").fetchall()
    finally:
        stored.close()
    scans = {protocol: json.loads(details) for protocol, event, details in rows if event == "connection_lost"}
    assert (scans["ssh"]["connections"], scans["telnet"]["connections"]) == (4, 3)
    assert scans["telnet"]["conn_frequency"] == "high"
    logins = [(protocol, json.loads(details)) for protocol, event, details in rows if event == "auth_attempt"]
    assert logins == [("ssh", {}), ("telnet", {"detections": [{"rule": "brute_force_rate", "attempts": 2}]})]


async def test_main_stores_both_protocols_and_shuts_down_cleanly(tmp_path, monkeypatch):
    path = str(tmp_path / "main.db")
    # What an earlier run left in today's summary, which main() has to carry on from.
    earlier = db.Database(path)
    await earlier.open()
    today, seen = datetime.now().strftime("%Y-%m-%d"), now_iso()
    await earlier.upsert_daily_summary(today, {"scanning": 10}, seen, seen, 10)
    await earlier.close()

    app, ports = await start_main(path, monkeypatch)
    assert len(tasks_running("AuthManager._periodic_cleanup")) == 2
    assert len(tasks_running("StatsManager.run_background_saver")) == 1

    async with connect_ssh(ports["ssh"]):
        pass
    reader, writer = await asyncio.open_connection(LOOPBACK, ports["telnet"])
    for line, answer in (("", b"login: "), (f"{USERNAME}\r\n", b"Password: "), (f"{GRANTED_PASSWORD}\r\n", b"$ ")):
        writer.write(line.encode())
        await asyncio.wait_for(reader.readuntil(answer), TIMEOUT)
    writer.close()

    await stop_main(app)

    assert tasks_running("AuthManager._periodic_cleanup") == []
    assert tasks_running("StatsManager.run_background_saver") == []

    stored = sqlite3.connect(path)
    try:
        rows = stored.execute("SELECT protocol, event_type FROM logs ORDER BY id").fetchall()
        summary = stored.execute("SELECT total_events FROM daily_summary").fetchall()
    finally:
        stored.close()
    assert rows == [(protocol, event) for protocol in ("ssh", "telnet")
                    for event in ("auth_attempt", "auth_granted")]
    # The ten from before and the four events above, written out on shutdown.
    assert summary == [(14,)]


def delay_writes(monkeypatch, event_type, seconds):
    """Make storing events of one type take longer. The result is set once one is waiting."""
    writing = asyncio.Event()
    log_event = db.Database.log_event

    async def delayed(database, event):
        if event.event_type is event_type:
            writing.set()
            await asyncio.sleep(seconds)
        return await log_event(database, event)

    monkeypatch.setattr(db.Database, "log_event", delayed)
    return writing


@contextlib.asynccontextmanager
async def command_sent(protocol, port):
    """Log in and send a command, without waiting for its output."""
    if protocol == "ssh":
        async with connect_ssh(port) as conn:
            await conn.create_process("whoami")
            yield
        return
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    for line, answer in (("", b"login: "), (f"{USERNAME}\r\n", b"Password: "), (f"{GRANTED_PASSWORD}\r\n", b"$ ")):
        writer.write(line.encode())
        await asyncio.wait_for(reader.readuntil(answer), TIMEOUT)
    writer.write(b"whoami\r\n")
    try:
        yield
    finally:
        writer.close()


@contextlib.asynccontextmanager
async def left_without_login(protocol, port):
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    await asyncio.wait_for(reader.read(1), TIMEOUT)
    writer.close()
    yield


@pytest.mark.parametrize("protocol", ["ssh", "telnet"])
async def test_shutdown_stores_a_command_that_is_still_being_processed(tmp_path, monkeypatch, protocol):
    writing = delay_writes(monkeypatch, EventType.COMMAND, 0.5)
    path = str(tmp_path / "main.db")
    app, ports = await start_main(path, monkeypatch)

    async with command_sent(protocol, ports[protocol]):
        await asyncio.wait_for(writing.wait(), TIMEOUT)
        await stop_main(app)

    stored = sqlite3.connect(path)
    try:
        assert stored.execute("SELECT raw FROM logs WHERE event_type = 'command'").fetchall() == [("whoami",)]
    finally:
        stored.close()


@pytest.mark.parametrize("client, protocol, event_type, qualname", [
    (command_sent, "ssh", EventType.COMMAND, "HoneySSHSession._run_exec"),
    (command_sent, "telnet", EventType.COMMAND, "HoneyTelnetServer._handle_connection"),
    (left_without_login, "ssh", EventType.CONNECTION_CLOSED, "HoneySSHServer._log_scan_event"),
], ids=["ssh command", "telnet command", "ssh scan"])
async def test_shutdown_cancels_a_write_that_takes_too_long(tmp_path, monkeypatch, client, protocol,
                                                            event_type, qualname):
    monkeypatch.setattr("app.utils.SHUTDOWN_GRACE", 0.1)
    writing = delay_writes(monkeypatch, event_type, 60)
    app, ports = await start_main(str(tmp_path / "main.db"), monkeypatch)

    async with client(protocol, ports[protocol]):
        await asyncio.wait_for(writing.wait(), TIMEOUT)
        await stop_main(app)

        # One left running would find the database closed.
        assert tasks_running(qualname) == []


async def test_shutdown_stops_listening_before_it_closes_the_sessions(tmp_path, monkeypatch):
    app, ports = await start_main(str(tmp_path / "main.db"), monkeypatch)
    close_all_sessions = HoneySSHServer.close_all_sessions
    refused = []

    async def checked_close():
        try:
            _, writer = await asyncio.open_connection(LOOPBACK, ports["ssh"])
        except ConnectionRefusedError:
            refused.append(True)
        else:
            refused.append(False)
            writer.close()
        await close_all_sessions()

    monkeypatch.setattr(HoneySSHServer, "close_all_sessions", checked_close)
    await stop_main(app)

    assert refused == [True]
