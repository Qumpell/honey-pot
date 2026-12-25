import asyncio
import json
import socket
import sqlite3

import pytest
from prometheus_client import REGISTRY

from app.limits import ConnectionLimiter
from app.telnet import telnet_session
from app.telnet.telnet_server import HoneyTelnetServer
from tests.helpers import LOOPBACK, TIMEOUT, finish_tasks, longest_hold, wait_until


@pytest.fixture
async def start_server(telnet_service):
    servers = []

    async def start(**limit_settings):
        limiter = ConnectionLimiter.from_config("TELNET")
        for name, value in limit_settings.items():
            setattr(limiter, name, value)
        server = HoneyTelnetServer(service=telnet_service, limiter=limiter)
        await server.start(host=LOOPBACK, port=0)
        servers.append(server)
        assert server.server
        return server, server.server.sockets[0].getsockname()[1]

    yield start
    for server in servers:
        await server.stop()
    await finish_tasks("HoneyTelnetServer._handle_connection")


async def test_connections_over_the_per_ip_limit_are_dropped(start_server, open_client, database, auth_manager,
                                                            telnet_service):
    server, port = await start_server(max_per_ip=2)

    clients = [await open_client(port) for _ in range(5)]

    assert [client.served for client in clients] == [True, True, False, False, False]
    # Refused connections count toward scan detection and are stored. The two that are open do not yet.
    assert len(auth_manager._conn_history[LOOPBACK]) == 3
    await telnet_service.close()
    [row] = await database.query_recent_logs()
    details = json.loads(row["details"])
    assert (details["connections"], details["refused"]) == (3, 3)

    clients[0].writer.close()
    await wait_until(lambda: server.limiter.open_connections == 1)
    assert (await open_client(port)).served


async def test_a_burst_cannot_exceed_the_total_limit(start_server, open_client):
    server, port = await start_server(max_total=3, max_per_ip=0)

    clients = await asyncio.gather(*[open_client(port) for _ in range(12)])

    assert sum(client.served for client in clients) == 3
    assert server.limiter.open_connections == 3


async def test_connections_over_the_rate_limit_are_dropped(start_server, open_client):
    server, port = await start_server(rate_max=3)
    served = []

    for _ in range(5):
        client = await open_client(port)
        served.append(client.served)
        client.writer.close()
        await wait_until(lambda: server.limiter.open_connections == 0)

    assert served == [True, True, True, False, False]


@pytest.fixture
def timeouts(monkeypatch):
    def set_timeouts(idle=30.0, duration=30.0):
        monkeypatch.setattr(telnet_session, "SESSION_IDLE_TIMEOUT", idle)
        monkeypatch.setattr(telnet_session, "MAX_SESSION_DURATION", duration)
        monkeypatch.setattr(telnet_session, "CLOSE_GRACE", 0.1)

    return set_timeouts


@pytest.fixture
async def deaf_client(monkeypatch):
    """Log in, then send empty lines without ever reading the answers."""
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)
    clients = []

    async def connect(port):
        loop = asyncio.get_running_loop()
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        sock.setblocking(False)
        await loop.sock_connect(sock, (LOOPBACK, port))
        lines = b"user\r\npassword\r\n" + b"\r\n" * 2_000_000
        clients.append((sock, asyncio.create_task(loop.sock_sendall(sock, lines))))

    yield connect
    for sock, sending in clients:
        sending.cancel()
        await asyncio.gather(sending, return_exceptions=True)
        sock.close()


async def test_silent_client_is_told_and_disconnected(start_server, open_client, timeouts):
    timeouts(idle=0.5)
    _, port = await start_server()
    client = await open_client(port)

    assert b"Session timed out" in await asyncio.wait_for(client.reader.read(), TIMEOUT)


async def test_one_byte_now_and_then_does_not_extend_the_maximum_duration(start_server, open_client, timeouts):
    timeouts(idle=0.6, duration=1.5)
    server, port = await start_server()
    clock = asyncio.get_running_loop().time
    client = await open_client(port)
    started = clock()

    while server.limiter.open_connections and clock() - started < TIMEOUT:
        client.writer.write(b"a")
        await asyncio.sleep(0.2)

    assert server.limiter.open_connections == 0
    # Longer than the idle timeout: the bytes did count as activity.
    assert clock() - started > 1.0


async def test_output_does_not_pile_up_for_a_client_that_is_not_reading(start_server, deaf_client):
    server, port = await start_server()
    await deaf_client(port)
    await wait_until(lambda: server.sessions)
    session = next(iter(server.sessions))
    largest = 0

    for _ in range(100):
        largest = max(largest, session.writer.transport.get_write_buffer_size())
        await asyncio.sleep(0.01)

    assert largest < 200_000


async def test_client_that_is_not_reading_still_times_out(start_server, timeouts, deaf_client):
    timeouts(idle=0.5)
    server, port = await start_server()
    await deaf_client(port)
    await wait_until(lambda: server.limiter.open_connections == 1)

    await wait_until(lambda: server.limiter.open_connections == 0)


async def test_blank_lines_do_not_hold_up_other_clients(start_server, open_client, monkeypatch):
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)
    _, port = await start_server()
    client = await open_client(port)
    client.writer.write(b"user\r\npassword\r\n")
    await asyncio.wait_for(client.reader.readuntil(b"$ "), TIMEOUT)

    async def send_blank_lines():
        client.writer.write(b"\r\n" * 2000 + b"exit\r\n")
        await asyncio.wait_for(client.reader.read(), TIMEOUT)

    assert await longest_hold(monkeypatch, telnet_session.HoneyTelnetSession, send_blank_lines) < 10


async def test_a_failed_scan_write_still_closes_the_session(start_server, open_client, database, monkeypatch):
    async def fail(event):
        raise sqlite3.OperationalError("disk full")

    def active_sessions():
        return REGISTRY.get_sample_value("honeypot_active_sessions", {"protocol": "telnet"}) or 0

    monkeypatch.setattr(database, "log_event", fail)
    server, port = await start_server()
    before = active_sessions()
    client = await open_client(port)

    client.writer.write_eof()
    # Ends only when the server closes its side.
    await asyncio.wait_for(client.reader.read(), TIMEOUT)

    await wait_until(lambda: not server.sessions)
    assert active_sessions() == before
