import asyncio
import random
import time
from bisect import insort
from collections import OrderedDict
from dataclasses import dataclass, field

from app.config import BRUTE_MIN, BRUTE_MAX, AUTH_RETENTION_PERIOD, MAX_SESSION_DURATION, MAX_TRACKED_IPS

# Enough for the detection rules (more than 3 users, more than 6 connections) and no more.
MAX_USERNAMES_PER_IP = 20
MAX_CONN_TIMES_PER_IP = 20
MAX_SWEEP_INTERVAL = 60
# Seconds during which the scanning connections from one IP are counted in the same row.
SCAN_WINDOW = 600


@dataclass(eq=False)
class ScanWindow:
    """The connections from one IP that did not try to log in, during one window."""
    started: float
    connections: int = 0
    # How many of them the connection limits turned away.
    refused: int = 0
    aggressive: bool = False
    # When the latest one was counted.
    last_seen: float = 0.0
    # The row that stores them, once there is one. The lock is held while it is written.
    row_id: int | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class AuthManager:
    def __init__(self):
        self._attempts = {}
        self._thresholds = {}
        self._granted = set()
        self._lock = asyncio.Lock()
        self._tried_users = {}
        # Every IP with state in any table is listed here, the longest unseen first.
        self._last_seen = OrderedDict()
        self._cleanup_task = asyncio.create_task(self._periodic_cleanup())
        self._conn_history = {}
        self._scans = {}

    def _touch(self, ip: str, now: float):
        """Record that ip was seen. If that overfills the table, forget the IP unseen longest."""
        # What has expired goes first, so that ip starts over if its own state is too old.
        self._forget_expired(now)
        self._last_seen[ip] = now
        self._last_seen.move_to_end(ip)
        while len(self._last_seen) > MAX_TRACKED_IPS:
            self._forget(next(iter(self._last_seen)))

    def _forget_expired(self, now: float) -> int:
        """Forget every IP unseen for the retention period and return how many there were."""
        count = 0
        while self._last_seen:
            ip, last_ts = next(iter(self._last_seen.items()))
            if last_ts >= now - AUTH_RETENTION_PERIOD:
                break
            self._forget(ip)
            count += 1
        return count

    def _forget(self, ip: str):
        self._attempts.pop(ip, None)
        self._thresholds.pop(ip, None)
        self._tried_users.pop(ip, None)
        self._last_seen.pop(ip, None)
        self._granted.discard(ip)
        self._conn_history.pop(ip, None)
        self._scans.pop(ip, None)

    async def register_attempt(self, ip: str, username:str):
        async with self._lock:
            self._touch(ip, time.time())

            if username:
                if ip not in self._tried_users:
                    self._tried_users[ip] = set()
                if len(self._tried_users[ip]) < MAX_USERNAMES_PER_IP:
                    self._tried_users[ip].add(username)

            cur = self._attempts.get(ip, 0) + 1
            self._attempts[ip] = cur

            if ip not in self._thresholds:
                self._thresholds[ip] = random.randint(BRUTE_MIN, BRUTE_MAX)
            threshold = self._thresholds[ip]

            if ip in self._granted:
                return True, cur, threshold

            if cur >= threshold:
                self._granted.add(ip)
                return True, cur, threshold

            return False, cur, threshold

    def is_granted(self, ip: str) -> bool:
        self._forget_expired(time.time())
        return ip in self._granted

    def get_user_count(self, ip: str) -> int:
        self._forget_expired(time.time())
        return len(self._tried_users.get(ip, set()))

    async def _periodic_cleanup(self):
        while True:
            await asyncio.sleep(max(1, min(MAX_SWEEP_INTERVAL, AUTH_RETENTION_PERIOD)))
            await self.cleanup_old_data()

    async def cleanup_old_data(self):
        async with self._lock:
            now = time.time()
            expired = self._forget_expired(now)

            # A connection is recorded when it ends, with the time it arrived. The times are kept
            # while others from the same burst can still be open.
            for ip, history in list(self._conn_history.items()):
                if now - history[-1] > MAX_SESSION_DURATION:
                    del self._conn_history[ip]

            if expired:
                from app.utils import log
                log.info(f"[AUTH] Cleaned up {expired} expired IP records from memory")

    async def close_cleaning_task(self):
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                from app.utils import log
                log.debug("[AUTH] Cleanup task cancelled successfully")

    def now(self) -> float:
        """The clock that arrival times are given in."""
        return time.time()

    async def check_aggressive_scan(self, ip: str, arrived: float | None = None) -> bool:
        """Record when a connection that did not try to log in arrived, which is now if not given.

        True if it was part of a burst: more than 6 such connections from ip within 10 seconds.
        """
        async with self._lock:
            return self._record_arrival(ip, arrived)

    async def count_scan(self, ip: str, arrived: float | None = None, *, refused: bool = False) -> ScanWindow:
        """Count a connection that did not try to log in and return the window it belongs to."""
        async with self._lock:
            aggressive = self._record_arrival(ip, arrived)
            now = time.time()
            window = self._scans.get(ip)
            if window is None or now - window.started > SCAN_WINDOW:
                window = self._scans[ip] = ScanWindow(started=now)
            window.connections += 1
            window.refused += refused
            window.aggressive = window.aggressive or aggressive
            window.last_seen = now
            return window

    def _record_arrival(self, ip: str, arrived: float | None) -> bool:
        now = time.time()
        self._touch(ip, now)
        if arrived is None:
            arrived = now
        history = self._conn_history.setdefault(ip, [])
        # Connections end in any order, so their arrival times do not come in order.
        insort(history, arrived)
        del history[:-MAX_CONN_TIMES_PER_IP]
        # Every run of seven, by its first and last time.
        return any(first <= arrived <= seventh and seventh - first < 10
                   for first, seventh in zip(history, history[6:]))
