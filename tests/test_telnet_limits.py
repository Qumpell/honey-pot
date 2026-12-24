import asyncio

import pytest

from app.limits import ConnectionLimiter
from app.telnet.telnet_server import HoneyTelnetServer
from tests.helpers import LOOPBACK, finish_tasks, open_client, wait_until


@pytest.fixture
async def start_server(database, auth_manager):
    servers = []

    async def start(**limit_settings):
        limiter = ConnectionLimiter.from_config("TELNET")
        for name, value in limit_settings.items():
            setattr(limiter, name, value)
        server = HoneyTelnetServer(auth_manager=auth_manager, limiter=limiter)
        await server.start(host=LOOPBACK, port=0)
        servers.append(server)
        assert server.server
        return server, server.server.sockets[0].getsockname()[1]

    yield start
    for server in servers:
        await server.stop()
    await finish_tasks("HoneyTelnetServer._handle_connection")


async def test_connections_over_the_per_ip_limit_are_dropped(start_server, database, auth_manager):
    server, port = await start_server(max_per_ip=2)

    clients = [await open_client(port) for _ in range(5)]

    assert [client.served for client in clients] == [True, True, False, False, False]
    assert await database.query_recent_logs() == []
    # Refused connections still count toward scan detection.
    assert len(auth_manager._conn_history[LOOPBACK]) == 5

    clients[0].writer.close()
    await wait_until(lambda: server.limiter.open_connections == 1)
    assert (await open_client(port)).served


async def test_a_burst_cannot_exceed_the_total_limit(start_server):
    server, port = await start_server(max_total=3, max_per_ip=0)

    clients = await asyncio.gather(*[open_client(port) for _ in range(12)])

    assert sum(client.served for client in clients) == 3
    assert server.limiter.open_connections == 3


async def test_connections_over_the_rate_limit_are_dropped(start_server):
    server, port = await start_server(rate_max=3)
    served = []

    for _ in range(5):
        client = await open_client(port)
        served.append(client.served)
        client.writer.close()
        await wait_until(lambda: server.limiter.open_connections == 0)

    assert served == [True, True, True, False, False]
