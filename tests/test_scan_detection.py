"""Connections that never try to log in, as SSH and Telnet count and store them."""
import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app import auth_manager as auth_manager_module
from app import session
from app.limits import ConnectionLimiter
from app.ssh.ssh_server import HoneySSHServer
from app.telnet.telnet_server import HoneyTelnetServer
from tests.helpers import LOOPBACK, TIMEOUT, USERNAME, connect_ssh, finish_tasks, open_client, wait_until


@pytest.fixture
def clock(monkeypatch):
    """Replace the clock that AuthManager reads; tests move clock.now by hand."""
    fake = SimpleNamespace(now=1_000_000.0)
    fake.time = lambda: fake.now
    monkeypatch.setattr(auth_manager_module, "time", fake)
    return fake


class Honeypot:
    def __init__(self, protocol, port, limiter, service, stop):
        self.stop = stop
        self.protocol = protocol
        self.port = port
        self.limiter = limiter
        self.service = service

    async def finished(self):
        """Wait until the server has dealt with every connection that was closed."""
        await wait_until(lambda: not self.limiter.open_connections)
        await finish_tasks("SessionService.count_refused")
        await finish_tasks("HoneySSHServer._log_scan_event")

    async def probe(self, count=1):
        """Connect and leave without logging in, count times in a row."""
        for _ in range(count):
            client = await open_client(self.port)
            client.writer.close()
        await self.finished()

    async def try_to_log_in(self):
        if self.protocol == "ssh":
            async with connect_ssh(self.port):
                pass
        else:
            reader, writer = await asyncio.open_connection(LOOPBACK, self.port)
            await asyncio.wait_for(reader.readuntil(b"login: "), TIMEOUT)
            writer.write(f"{USERNAME}\r\n".encode())
            await asyncio.wait_for(reader.readuntil(b"Password: "), TIMEOUT)
            writer.write(b"password\r\n")
            # Closing only the sending side lets the server finish the attempt first.
            writer.write_eof()
            await asyncio.wait_for(reader.read(), TIMEOUT)
            writer.close()
        await self.finished()


@pytest.fixture(params=["ssh", "telnet"])
async def honeypot(request, start_server, ssh_service, telnet_service):
    limiter = ConnectionLimiter.from_config(request.param.upper())
    if request.param == "ssh":
        port = await start_server(limiter)
        yield Honeypot("ssh", port, limiter, ssh_service, HoneySSHServer.close_all_sessions)
        return

    server = HoneyTelnetServer(service=telnet_service, limiter=limiter)
    await server.start(host=LOOPBACK, port=0)
    assert server.server
    yield Honeypot("telnet", server.server.sockets[0].getsockname()[1], limiter, telnet_service, server.stop)
    await server.stop()
    await finish_tasks("HoneyTelnetServer._handle_connection")


async def scans(database):
    """The connections, the refused ones among them and the frequency of every stored scan, oldest first."""
    rows = reversed(await database.query_recent_logs(1000))
    details = [json.loads(row["details"]) for row in rows if row["event_type"] == "connection_lost"]
    return [(entry.get("connections"), entry.get("refused"), entry.get("conn_frequency")) for entry in details]


async def test_a_single_probe_is_one_quiet_scan(honeypot, database):
    await honeypot.probe()

    assert await scans(database) == [(1, 0, "low")]


async def test_a_burst_is_one_aggressive_scan_with_every_connection_counted(honeypot, database):
    await honeypot.probe(9)

    assert await scans(database) == [(9, 0, "high")]


async def test_a_burst_that_outlasts_the_window_starts_a_second_row(honeypot, database, clock):
    await honeypot.probe(8)
    clock.now += 595
    await honeypot.probe(8)
    clock.now += 4
    await honeypot.probe(3)
    # 601 seconds after the first connection, and 2 after the last one.
    clock.now += 2
    await honeypot.probe(2)

    # The second row is aggressive from its start, because the burst never stopped.
    assert await scans(database) == [(19, 0, "high"), (2, 0, "high")]


async def test_login_attempts_are_not_counted(honeypot, database):
    # Enough of them to be a burst, which must not make the probe after them part of one.
    for _ in range(7):
        await honeypot.try_to_log_in()
    await honeypot.probe()

    assert await scans(database) == [(1, 0, "low")]


async def test_connections_refused_in_a_burst_are_counted(honeypot, database):
    clients = [await open_client(honeypot.port) for _ in range(12)]
    assert [client.served for client in clients] == [True] * 10 + [False] * 2

    # The ten that were served all end at the same moment.
    for client in clients:
        client.writer.close()
    await honeypot.finished()

    assert await scans(database) == [(12, 2, "high")]


async def test_refusals_after_the_last_scan_reach_its_row(honeypot, database, monkeypatch):
    monkeypatch.setattr(session, "SCAN_UPDATE_DELAY", 0.05)
    honeypot.limiter.rate_max = 3
    await honeypot.probe(3)

    await honeypot.probe(5)

    async with asyncio.timeout(TIMEOUT):
        while await scans(database) != [(8, 5, "high")]:
            await asyncio.sleep(0.01)


async def test_refusals_are_written_together_and_not_lost_on_shutdown(honeypot, database, monkeypatch):
    monkeypatch.setattr(session, "SCAN_UPDATE_DELAY", 60)
    honeypot.limiter.rate_max = 3
    await honeypot.probe(3)

    await honeypot.probe(5)
    assert await scans(database) == [(3, 0, "low")]

    async with asyncio.timeout(TIMEOUT):
        await honeypot.service.close()
    assert await scans(database) == [(8, 5, "high")]


async def test_stopping_the_server_waits_for_the_scans_of_open_connections(honeypot, database):
    clients = [await open_client(honeypot.port) for _ in range(3)]

    async with asyncio.timeout(TIMEOUT):
        await honeypot.stop()

    # Shutdown closes the database next, so nothing may still be on its way.
    assert await scans(database) == [(3, 0, "low")]
    for client in clients:
        client.writer.close()


async def test_only_refused_connections_are_stored_too(honeypot, database, monkeypatch):
    monkeypatch.setattr(session, "SCAN_UPDATE_DELAY", 0.05)
    honeypot.limiter.max_total = 0

    await honeypot.probe(9)

    async with asyncio.timeout(TIMEOUT):
        while await scans(database) != [(9, 9, "high")]:
            await asyncio.sleep(0.01)


@pytest.mark.parametrize("apart, open_for, frequency", [(0, 200, "high"), (11, 0, "low")],
                         ids=["together, closed late", "far apart, closed together"])
async def test_a_burst_is_judged_by_when_the_connections_arrived(
        honeypot, database, clock, apart, open_for, frequency):
    clients = []
    for _ in range(8):
        clients.append(await open_client(honeypot.port))
        clock.now += apart
    clock.now += open_for

    for client in clients:
        client.writer.close()
    await honeypot.finished()

    assert await scans(database) == [(8, 0, frequency)]


async def test_a_burst_closed_over_many_minutes_is_still_a_burst(honeypot, database, clock):
    clients = [await open_client(honeypot.port) for _ in range(8)]

    for still_open, client in zip(reversed(range(8)), clients):
        clock.now += 70
        await honeypot.service.auth_manager.cleanup_old_data()
        client.writer.close()
        await wait_until(lambda: honeypot.limiter.open_connections == still_open)
        await finish_tasks("HoneySSHServer._log_scan_event")

    assert await scans(database) == [(8, 0, "high")]


async def test_the_details_say_when_the_last_connection_was_counted(honeypot, database, clock):
    await honeypot.probe()
    clock.now += 30
    await honeypot.probe()

    [row] = await database.query_recent_logs()
    extra = {"tool": "nmap_likely"} if honeypot.protocol == "ssh" else {}
    assert json.loads(row["details"]) == {
        **extra, "connections": 2, "refused": 0, "conn_frequency": "low",
        "last_seen": datetime.fromtimestamp(clock.now, timezone.utc).isoformat(),
    }
