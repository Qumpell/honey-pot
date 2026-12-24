import logging
from types import SimpleNamespace

import pytest

from app import limits

IP = "192.0.2.1"
OTHER_IP = "192.0.2.2"


@pytest.fixture
def clock(monkeypatch):
    """Replace the clock that ConnectionLimiter reads; tests move clock.now by hand."""
    fake = SimpleNamespace(now=1_000.0)
    fake.monotonic = lambda: fake.now
    monkeypatch.setattr(limits, "time", fake)
    return fake


def limiter(**settings):
    defaults = dict(max_total=50, max_per_ip=0, rate_max=0, rate_window=60, max_tracked_ips=100)
    return limits.ConnectionLimiter("TEST", **{**defaults, **settings})


def accepted(connections, ip, attempts):
    return sum(connections.acquire(ip) for _ in range(attempts))


def test_one_ip_cannot_take_every_slot():
    connections = limiter(max_total=5, max_per_ip=2)

    assert accepted(connections, IP, 100) == 2
    assert connections.acquire(OTHER_IP)


def test_shared_limiters_count_one_ip_together_and_totals_apart():
    ssh = limiter(max_total=2, max_per_ip=2)
    telnet = limiter(max_total=2, max_per_ip=2, share_with=ssh)

    assert ssh.acquire(IP) and telnet.acquire(IP)
    assert not ssh.acquire(IP) and not telnet.acquire(IP)

    # The total of one protocol does not use up the other's.
    assert ssh.acquire(OTHER_IP)
    assert not ssh.acquire("192.0.2.3")
    assert telnet.acquire("192.0.2.3")

    telnet.release(IP)
    assert not ssh.acquire(OTHER_IP)  # still full in total
    ssh.release(OTHER_IP)
    assert ssh.acquire(IP)


def test_shared_limiters_count_the_rate_together(clock):
    ssh = limiter(rate_max=3)
    telnet = limiter(rate_max=3, share_with=ssh)

    assert accepted(ssh, IP, 2) + accepted(telnet, IP, 2) == 3
    clock.now += 60
    assert accepted(telnet, IP, 2) == 2


def test_the_total_limit_covers_all_ips():
    connections = limiter(max_total=3)

    assert sum(connections.acquire(f"198.51.100.{i}") for i in range(10)) == 3


def test_a_released_slot_can_be_taken_again():
    connections = limiter(max_total=1, max_per_ip=1)
    assert connections.acquire(IP)
    assert not connections.acquire(IP)

    connections.release(IP)

    assert connections.acquire(IP)


def test_rate_limit_allows_a_burst_and_again_after_the_window(clock):
    connections = limiter(rate_max=3, rate_window=60)

    assert accepted(connections, IP, 10) == 3
    assert connections.acquire(OTHER_IP)
    clock.now += 59
    assert not connections.acquire(IP)
    clock.now += 1
    assert accepted(connections, IP, 10) == 3


def test_rate_window_slides(clock):
    connections = limiter(rate_max=2, rate_window=60)
    assert connections.acquire(IP)
    clock.now += 40
    assert connections.acquire(IP)

    clock.now += 20
    assert accepted(connections, IP, 10) == 1


def test_zero_turns_the_per_ip_limits_off():
    connections = limiter(max_total=1000, max_per_ip=0, rate_max=0)

    assert accepted(connections, IP, 1000) == 1000


def test_memory_stays_bounded_during_a_flood(clock):
    connections = limiter(max_total=5, rate_max=3, max_tracked_ips=10)

    for i in range(1000):
        ip = f"10.0.{i // 256}.{i % 256}"
        if connections.acquire(ip):
            connections.release(ip)
        connections.acquire(IP)

    assert connections.open_connections <= 5
    assert len(connections._open_per_ip) <= 5
    assert len(connections._accepted) <= 10
    assert len(connections._warnings) <= 10


def test_rate_history_expires(clock):
    connections = limiter(rate_max=3, rate_window=60)
    connections.acquire(IP)

    clock.now += 61
    connections.acquire(OTHER_IP)

    assert list(connections._accepted) == [OTHER_IP]


def test_refusals_are_logged_once_a_minute_per_ip(clock, caplog):
    caplog.set_level(logging.WARNING, logger="honeypot")
    connections = limiter(max_total=0)

    for _ in range(100):
        connections.acquire(IP)
    assert len(caplog.records) == 1

    clock.now += 61
    connections.acquire(IP)
    assert "99 more refused" in caplog.records[1].getMessage()
