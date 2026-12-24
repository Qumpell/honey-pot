import asyncio

import asyncssh

import main
from app.telnet.telnet_server import HoneyTelnetServer
from tests.helpers import LOOPBACK, TIMEOUT


def cleanup_tasks():
    return [task for task in asyncio.all_tasks()
            if getattr(task.get_coro(), "__qualname__", "") == "AuthManager._periodic_cleanup"]


async def test_shutdown_stops_both_cleanup_tasks(database, monkeypatch):
    started = asyncio.Event()
    listen = asyncssh.listen
    start_telnet = HoneyTelnetServer.start
    start_telnet_honeypot = main.start_telnet_honeypot

    # main() listens on every interface and fixed ports; keep the test on loopback.
    async def listen_on_loopback(**options):
        return await listen(**{**options, "host": LOOPBACK, "port": 0})

    async def start_telnet_on_loopback(server, host, port):
        return await start_telnet(server, host=LOOPBACK, port=0)

    async def start_last_server(*args, **options):
        server = await start_telnet_honeypot(*args, **options)
        started.set()
        return server

    monkeypatch.setattr(asyncssh, "listen", listen_on_loopback)
    monkeypatch.setattr(HoneyTelnetServer, "start", start_telnet_on_loopback)
    monkeypatch.setattr(main, "start_telnet_honeypot", start_last_server)
    monkeypatch.setattr(main, "start_http_server", lambda port: None)
    # main() registers a stats manager globally; restore the previous one afterwards.
    monkeypatch.setattr(database, "_STATS_MANAGER", None)

    app = asyncio.create_task(main.main())
    async with asyncio.timeout(TIMEOUT):
        await started.wait()
    running = cleanup_tasks()
    assert len(running) == 2

    # Cancelling main() is what Ctrl+C does under asyncio.run().
    app.cancel()
    async with asyncio.timeout(TIMEOUT):
        await app

    assert [task for task in running if not task.done()] == []
