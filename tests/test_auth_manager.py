import asyncio
from types import SimpleNamespace

import pytest

from app import auth_manager as auth_manager_module

IP = "192.0.2.1"
OTHER_IP = "192.0.2.2"


@pytest.fixture
def clock(monkeypatch):
    """Replace the clock that AuthManager reads; tests move clock.now by hand."""
    fake = SimpleNamespace(now=1_000_000.0)
    fake.time = lambda: fake.now
    monkeypatch.setattr(auth_manager_module, "time", fake)
    return fake


async def test_access_is_granted_on_reaching_the_threshold(auth_manager, grant_on_second_attempt):
    assert await auth_manager.register_attempt(IP) == (False, 1, 2)
    assert not auth_manager.is_granted(IP)

    assert await auth_manager.register_attempt(IP) == (True, 2, 2)
    assert auth_manager.is_granted(IP)
    assert not auth_manager.is_granted(OTHER_IP)


async def test_threshold_is_in_range_and_fixed_per_ip(auth_manager):
    for i in range(20):
        ip = f"198.51.100.{i}"
        _, _, first = await auth_manager.register_attempt(ip)
        _, _, second = await auth_manager.register_attempt(ip)

        assert auth_manager_module.BRUTE_MIN <= first <= auth_manager_module.BRUTE_MAX
        assert second == first


async def test_cleanup_forgets_only_expired_ips(
        auth_manager, grant_on_second_attempt, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    for _ in range(2):
        await auth_manager.register_attempt(IP)

    clock.now += 60
    await auth_manager.register_attempt(OTHER_IP)
    clock.now += 60
    await auth_manager.cleanup_old_data()

    assert not auth_manager.is_granted(IP)
    assert await auth_manager.register_attempt(IP) == (False, 1, 2)


async def test_scan_is_aggressive_from_the_seventh_connection_in_ten_seconds(auth_manager, clock):
    for _ in range(6):
        assert not await auth_manager.check_aggressive_scan(IP)
    assert await auth_manager.check_aggressive_scan(IP)
    assert not await auth_manager.check_aggressive_scan(OTHER_IP)

    clock.now += 11
    assert not await auth_manager.check_aggressive_scan(IP)


@pytest.fixture
async def sharing_managers():
    """One for each protocol, as main() makes them."""
    history: dict[str, list[float]] = {}
    managers = [auth_manager_module.AuthManager(history) for _ in range(2)]
    yield managers
    for manager in managers:
        await manager.close_cleaning_task()


async def test_a_burst_split_over_both_protocols_is_aggressive(sharing_managers, clock):
    ssh, telnet = sharing_managers

    for manager in (ssh, telnet, ssh, telnet, ssh, telnet):
        assert not (await manager.count_scan(IP)).aggressive
    window = await ssh.count_scan(IP)

    assert window.aggressive
    # The rows stay apart.
    assert (window.connections, (await telnet.count_scan(IP)).connections) == (4, 4)


async def test_forgetting_an_ip_keeps_what_the_other_protocol_saw_since(sharing_managers, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    ssh, telnet = sharing_managers
    await ssh.check_aggressive_scan(IP)
    clock.now += 101
    await telnet.check_aggressive_scan(IP)

    await ssh.cleanup_old_data()
    assert len(ssh._conn_history[IP]) == 2

    clock.now += 101
    await telnet.cleanup_old_data()
    assert IP not in telnet._conn_history


async def test_close_stops_the_cleanup_task(auth_manager):
    await auth_manager.close_cleaning_task()

    assert auth_manager._cleanup_task.done()


def tracked_ips(manager):
    """Every IP that any per-IP table still holds."""
    return set().union(
        manager._attempts,
        manager._thresholds,
        manager._granted,
        manager._last_seen,
        manager._conn_history,
        manager._scans,
    )


async def connect_without_auth(manager, ip):
    await manager.count_scan(ip)


async def test_cleanup_removes_expired_scanner_ips(auth_manager, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    for i in range(1000):
        await connect_without_auth(auth_manager, f"10.0.{i // 256}.{i % 256}")

    clock.now += 101
    await auth_manager.cleanup_old_data()

    assert tracked_ips(auth_manager) == set()


async def test_cleanup_drops_empty_connection_histories(auth_manager, clock):
    await auth_manager.check_aggressive_scan(IP)

    clock.now += auth_manager_module.MAX_SESSION_DURATION + 1
    await auth_manager.cleanup_old_data()

    assert IP not in auth_manager._conn_history


async def test_a_connection_without_auth_restarts_the_retention_period(
        auth_manager, grant_on_second_attempt, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    for _ in range(2):
        await auth_manager.register_attempt(IP)

    clock.now += 60
    await auth_manager.check_aggressive_scan(IP)
    clock.now += 60
    await auth_manager.cleanup_old_data()

    assert auth_manager.is_granted(IP)


@pytest.mark.parametrize("visit", [
    connect_without_auth,
    lambda manager, ip: manager.register_attempt(ip),
], ids=["scans", "auth attempts"])
async def test_full_table_forgets_the_ip_seen_longest_ago(auth_manager, clock, monkeypatch, visit):
    monkeypatch.setattr(auth_manager_module, "MAX_TRACKED_IPS", 3)
    first, second, third, fourth = (f"198.51.100.{i}" for i in range(4))
    for ip in (first, second, third, first, fourth):
        await visit(auth_manager, ip)
        clock.now += 1

    assert tracked_ips(auth_manager) == {first, third, fourth}


async def test_expired_grant_is_refused_without_waiting_for_the_sweep(
        auth_manager, grant_on_second_attempt, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    for _ in range(2):
        await auth_manager.register_attempt(IP)

    clock.now += 101

    assert not auth_manager.is_granted(IP)
    assert tracked_ips(auth_manager) == set()


async def test_an_attempt_after_expiry_starts_over(
        auth_manager, grant_on_second_attempt, clock, monkeypatch):
    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", 100)
    for _ in range(2):
        await auth_manager.register_attempt(IP)

    clock.now += 101

    assert await auth_manager.register_attempt(IP) == (False, 1, 2)


@pytest.mark.parametrize("retention, longest_wait", [(3600, 60), (10, 10), (0, 1)])
async def test_expired_state_is_swept_at_least_every_minute(monkeypatch, retention, longest_wait):
    waits = []

    async def record_wait(seconds):
        waits.append(seconds)
        raise asyncio.CancelledError

    monkeypatch.setattr(auth_manager_module, "AUTH_RETENTION_PERIOD", retention)
    monkeypatch.setattr(auth_manager_module, "asyncio", SimpleNamespace(
        sleep=record_wait, Lock=asyncio.Lock, create_task=asyncio.create_task,
        CancelledError=asyncio.CancelledError))
    manager = auth_manager_module.AuthManager()
    await asyncio.wait([manager._cleanup_task])

    assert waits == [longest_wait]


async def test_stored_connection_times_are_capped_per_ip(auth_manager, clock):
    for _ in range(1000):
        aggressive = await auth_manager.check_aggressive_scan(IP)

    assert aggressive
    assert len(auth_manager._conn_history[IP]) == 20
