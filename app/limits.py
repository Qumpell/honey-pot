import asyncio
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from app import config
from app.utils import log

# Seconds between warnings about refused connections from one IP.
WARNING_INTERVAL = 60


class ConnectionDeadline:
    """Calls expire once: after idle_timeout seconds without touch(), or max_duration after creation."""

    def __init__(self, idle_timeout: float, max_duration: float, expire: Callable[[str], None]):
        self._loop = asyncio.get_running_loop()
        self._expire = expire
        self._idle_timeout = idle_timeout
        self._done = False
        self._idle = self._loop.call_later(idle_timeout, self._fire, "idle timeout")
        self._total = self._loop.call_later(max_duration, self._fire, "maximum session duration")

    def touch(self):
        """Record activity, which restarts the idle timeout only."""
        if not self._done:
            self._idle.cancel()
            self._idle = self._loop.call_later(self._idle_timeout, self._fire, "idle timeout")

    def cancel(self):
        self._done = True
        self._idle.cancel()
        self._total.cancel()

    def _fire(self, reason: str):
        self.cancel()
        self._expire(reason)


class ConnectionLimiter:
    """The connection limits of one protocol: in total, per IP, and new connections per IP over time.

    Limiters that share count the two per-IP limits together, each still with its own total.
    Nothing here awaits, so a slot is checked and taken in one step.
    """

    def __init__(self, name: str, *, max_total: int, max_per_ip: int, rate_max: int,
                 rate_window: int, max_tracked_ips: int, share_with: "ConnectionLimiter | None" = None):
        """A max_per_ip or rate_max of 0 turns that limit off."""
        self.name = name
        self.max_total = max_total
        self.max_per_ip = max_per_ip
        self.rate_max = rate_max
        self.rate_window = rate_window
        self.max_tracked_ips = max_tracked_ips
        self.open_connections = 0
        self._open_per_ip: dict[str, int] = {} if share_with is None else share_with._open_per_ip
        # Times of the last rate_max accepted connections per IP, the longest idle IP first.
        self._accepted: OrderedDict[str, deque[float]] = (
            OrderedDict() if share_with is None else share_with._accepted)
        # Per IP: when it was last warned about, and how many refusals went unreported since.
        self._warnings: OrderedDict[str, tuple[float, int]] = OrderedDict()

    @classmethod
    def from_config(cls, name: str, share_with: "ConnectionLimiter | None" = None) -> "ConnectionLimiter":
        return cls(
            name,
            max_total=config.MAX_CONCURRENT_SESSIONS,
            max_per_ip=config.MAX_CONNS_PER_IP,
            rate_max=config.CONN_RATE_MAX,
            rate_window=config.CONN_RATE_WINDOW,
            max_tracked_ips=config.MAX_TRACKED_IPS,
            share_with=share_with,
        )

    def acquire(self, ip: str) -> bool:
        """Take a slot for a new connection from ip. False means that it has to be refused."""
        now = time.monotonic()
        self._expire_history(now)

        reason = self._refusal_reason(ip, now)
        if reason:
            self._warn(ip, reason, now)
            return False

        self.open_connections += 1
        self._open_per_ip[ip] = self._open_per_ip.get(ip, 0) + 1
        if self.rate_max:
            self._accepted.setdefault(ip, deque(maxlen=self.rate_max)).append(now)
            self._accepted.move_to_end(ip)
            if len(self._accepted) > self.max_tracked_ips:
                self._accepted.popitem(last=False)
        return True

    def release(self, ip: str):
        """Give back the slot of a connection that acquire() accepted."""
        self.open_connections -= 1
        self._open_per_ip[ip] -= 1
        if not self._open_per_ip[ip]:
            del self._open_per_ip[ip]

    def _refusal_reason(self, ip: str, now: float) -> str:
        if self.open_connections >= self.max_total:
            return "too many connections in total"
        if self.max_per_ip and self._open_per_ip.get(ip, 0) >= self.max_per_ip:
            return "too many connections from this IP"
        times = self._accepted.get(ip)
        if times and len(times) == self.rate_max and now - times[0] < self.rate_window:
            return "connecting too often"
        return ""

    def _expire_history(self, now: float):
        while self._accepted:
            ip, times = next(iter(self._accepted.items()))
            if now - times[-1] < self.rate_window:
                break
            del self._accepted[ip]

    def _warn(self, ip: str, reason: str, now: float):
        """Log a refusal, at most once per interval for each IP, so a flood cannot fill the log."""
        warned_at, unreported = self._warnings.get(ip, (None, 0))
        if warned_at is not None and now - warned_at < WARNING_INTERVAL:
            self._warnings[ip] = (warned_at, unreported + 1)
            return

        self._warnings[ip] = (now, 0)
        self._warnings.move_to_end(ip)
        if len(self._warnings) > self.max_tracked_ips:
            self._warnings.popitem(last=False)
        log.warning("[%s] Refused connection from %s: %s (%d more refused since the last warning)",
                    self.name, ip, reason, unreported)
