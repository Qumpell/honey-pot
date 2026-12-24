import asyncio
import json
import sqlite3
from datetime import datetime

import asyncssh

import main
from app import db
from app.telnet.telnet_server import HoneyTelnetServer
from app.utils import now_iso
from tests.helpers import GRANTED_PASSWORD, LOOPBACK, TIMEOUT, USERNAME, connect_ssh


def cleanup_tasks():
    return [task for task in asyncio.all_tasks()
            if getattr(task.get_coro(), "__qualname__", "") == "AuthManager._periodic_cleanup"]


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
    today, seen = datetime.now().strftime("%Y-%m-%d"), now_iso()
    await earlier.upsert_daily_summary(today, {"scanning": 10}, seen, seen, 10)
    await earlier.close()

    app, ports = await start_main(path, monkeypatch)
    running = cleanup_tasks()
    assert len(running) == 2

    async with connect_ssh(ports["ssh"]):
        pass
    reader, writer = await asyncio.open_connection(LOOPBACK, ports["telnet"])
    for line, answer in (("", b"login: "), (f"{USERNAME}\r\n", b"Password: "), (f"{GRANTED_PASSWORD}\r\n", b"$ ")):
        writer.write(line.encode())
        await asyncio.wait_for(reader.readuntil(answer), TIMEOUT)
    writer.close()

    await stop_main(app)

    assert [task for task in running if not task.done()] == []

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
