"""Patterns that no single event shows, looked for over both protocols.

Everything is kept in memory, bounded, and lost on restart. An event is tagged by each rule whose
condition holds when it arrives, so the events before a threshold was reached carry no tag.
"""
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Hashable
from dataclasses import dataclass
from hashlib import blake2b
from typing import Generic, TypeVar

from app import config
from app.command_classifier import split_chain
from app.utils import UNKNOWN, log

BRUTE_FORCE_RATE = "brute_force_rate"
PASSWORD_SPRAYING = "password_spraying"
USERNAME_SWEEP = "username_sweep"
DISTRIBUTED_ATTEMPTS = "distributed_attempts"
REPEATED_COMMAND_SEQUENCE = "repeated_command_sequence"

# Distinct usernames or addresses kept in one entry, or the rule's threshold where that is higher.
KEPT_VALUES = 20
# Passwords followed for one IP. With more than this between two uses of one, spraying is missed.
PASSWORDS_PER_IP = 100
# Passwords followed for all IPs together, for each IP that may be tracked.
PASSWORDS_PER_TRACKED_IP = 5
# Openings of command sequences that one IP can add, so that it cannot push out everyone else's.
SEQUENCES_PER_IP = 100
# The longest opening of a session that is compared, or the threshold where that is higher.
MAX_SEQUENCE_COMMANDS = 10

# Commands that end a session and say nothing about what it did.
_ENDINGS = ("exit", "logout")


class _Recent:
    """Distinct values by when each was last seen. Only the latest cap of them are kept."""

    def __init__(self, cap: int):
        self._cap = cap
        self._seen: dict[Hashable, float] = {}

    def add(self, value: Hashable, now: float):
        # Removed first, so that the order stays that of the last sighting.
        self._seen.pop(value, None)
        self._seen[value] = now
        if len(self._seen) > self._cap:
            del self._seen[next(iter(self._seen))]

    def count(self, now: float, window: float) -> int:
        """How many were seen within the window."""
        while self._seen:
            value, seen = next(iter(self._seen.items()))
            if now - seen <= window:
                break
            del self._seen[value]
        return len(self._seen)


Value = TypeVar("Value")


@dataclass
class _Entry(Generic[Value]):
    value: Value
    owner: Hashable
    used: float = 0.0


class _Table(Generic[Value]):
    """Entries that are dropped after ttl seconds without use, or when there are too many.

    A full table drops the entry unused longest. With max_per_owner, an owner that has that many
    loses its own entry unused longest before it can add one.
    """

    def __init__(self, make: Callable[[], Value], *, ttl: float, max_size: int, max_per_owner: int = 0):
        self._make = make
        self._ttl = ttl
        self._max_size = max_size
        self._max_per_owner = max_per_owner
        self._entries: OrderedDict[Hashable, _Entry[Value]] = OrderedDict()
        # The keys of each owner, least recently used first. Filled only with max_per_owner.
        self._owned: dict[Hashable, OrderedDict[Hashable, None]] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def find(self, key: Hashable, now: float) -> Value | None:
        self._expire(now)
        entry = self._entries.get(key)
        return entry.value if entry else None

    def use(self, key: Hashable, now: float, owner: Hashable = None) -> Value:
        """Return the value of key, adding it first if it is not there."""
        self._expire(now)
        entry = self._entries.get(key)
        if entry is None:
            if self._max_per_owner and len(self._owned.get(owner, ())) >= self._max_per_owner:
                self._drop(next(iter(self._owned[owner])))
            entry = self._entries[key] = _Entry(self._make(), owner)
            if self._max_per_owner:
                self._owned.setdefault(owner, OrderedDict())[key] = None
            if len(self._entries) > self._max_size:
                self._drop(next(iter(self._entries)))
        else:
            self._entries.move_to_end(key)
            if self._max_per_owner:
                self._owned[entry.owner].move_to_end(key)
        entry.used = now
        return entry.value

    def _expire(self, now: float):
        while self._entries:
            key, entry = next(iter(self._entries.items()))
            if now - entry.used <= self._ttl:
                break
            self._drop(key)

    def _drop(self, key: Hashable):
        entry = self._entries.pop(key)
        if self._max_per_owner:
            owned = self._owned[entry.owner]
            del owned[key]
            if not owned:
                del self._owned[entry.owner]


@dataclass
class _Activity:
    """What one IP has tried."""
    # Times of its latest password attempts, as many as the rate rule needs.
    attempts: deque[float]
    usernames: _Recent


@dataclass
class CommandSequence:
    """The commands of one connection, as far as they are compared with those of others."""
    commands: int = 0
    # Stands for all of them, in their order.
    digest: bytes = b""


def _digest(text: str) -> bytes:
    """A short stand-in for attacker text, which may be long."""
    return blake2b(text.encode("utf-8", errors="ignore"), digest_size=8).digest()


class Detector:
    """One for both protocols."""

    def __init__(self, *, brute_attempts: int, brute_window: float, spray_users: int, sweep_users: int,
                 distributed_ips: int, window: float, sequence_commands: int, sequence_ips: int,
                 sequence_window: float, max_tracked_ips: int):
        self.brute_attempts = brute_attempts
        self.brute_window = brute_window
        self.spray_users = spray_users
        self.sweep_users = sweep_users
        self.distributed_ips = distributed_ips
        self.window = window
        self.sequence_commands = sequence_commands
        self.sequence_ips = sequence_ips
        self.sequence_window = sequence_window
        self.max_sequence = max(MAX_SEQUENCE_COMMANDS, sequence_commands)

        self._activity: _Table[_Activity] = _Table(
            lambda: _Activity(deque(maxlen=brute_attempts), _Recent(max(KEPT_VALUES, sweep_users))),
            ttl=max(brute_window, window), max_size=max_tracked_ips)
        # Usernames tried with one password by one IP, under (ip, password).
        self._sprays: _Table[_Recent] = _Table(
            lambda: _Recent(spray_users), ttl=window,
            max_size=max_tracked_ips * PASSWORDS_PER_TRACKED_IP, max_per_owner=PASSWORDS_PER_IP)
        # IPs that tried one username.
        self._targets: _Table[_Recent] = _Table(
            lambda: _Recent(max(KEPT_VALUES, distributed_ips)), ttl=window, max_size=max_tracked_ips)
        # IPs whose sessions opened with the same commands.
        self._sequences: _Table[_Recent] = _Table(
            lambda: _Recent(max(KEPT_VALUES, sequence_ips)), ttl=sequence_window,
            max_size=max_tracked_ips, max_per_owner=SEQUENCES_PER_IP)

    @classmethod
    def from_config(cls) -> "Detector":
        if config.DETECT_BRUTE_ATTEMPTS > config.BRUTE_MAX:
            log.warning("[DETECT] HP_DETECT_BRUTE_ATTEMPTS (%d) is above HP_BRUTE_MAX (%d): a tool that stops "
                        "at its first login never reaches it on one protocol",
                        config.DETECT_BRUTE_ATTEMPTS, config.BRUTE_MAX)
        return cls(
            brute_attempts=config.DETECT_BRUTE_ATTEMPTS,
            brute_window=config.DETECT_BRUTE_WINDOW,
            spray_users=config.DETECT_SPRAY_USERS,
            sweep_users=config.DETECT_SWEEP_USERS,
            distributed_ips=config.DETECT_DISTRIBUTED_IPS,
            window=config.DETECT_WINDOW,
            sequence_commands=config.DETECT_SEQUENCE_COMMANDS,
            sequence_ips=config.DETECT_SEQUENCE_IPS,
            sequence_window=config.DETECT_SEQUENCE_WINDOW,
            max_tracked_ips=config.MAX_TRACKED_IPS,
        )

    def password_attempt(self, ip: str, username: str, password: str) -> list[dict]:
        """Count a password login and return the rules that it matches."""
        if ip == UNKNOWN:
            return []
        now = time.monotonic()
        found: list[dict] = []

        attempts = self._activity.use(ip, now).attempts
        attempts.append(now)
        if len(attempts) == self.brute_attempts and now - attempts[0] <= self.brute_window:
            found.append({"rule": BRUTE_FORCE_RATE, "attempts": len(attempts)})

        if not username:
            return found

        users = self._sprays.use((ip, _digest(password)), now, owner=ip)
        users.add(_digest(username), now)
        count = users.count(now, self.window)
        if count >= self.spray_users:
            found.append({"rule": PASSWORD_SPRAYING, "usernames": count})

        found += self._add_username(ip, username, now)

        addresses = self._targets.use(_digest(username), now)
        addresses.add(ip, now)
        count = addresses.count(now, self.window)
        if count >= self.distributed_ips:
            found.append({"rule": DISTRIBUTED_ATTEMPTS, "ips": count})

        return found

    def key_attempt(self, ip: str, username: str) -> list[dict]:
        """Count a public-key login, which only says which usernames are tried."""
        if ip == UNKNOWN or not username:
            return []
        return self._add_username(ip, username, time.monotonic())

    def user_count(self, ip: str) -> int:
        """How many usernames ip has tried lately, up to the number that is kept."""
        now = time.monotonic()
        activity = self._activity.find(ip, now)
        return activity.usernames.count(now, self.window) if activity else 0

    def command(self, ip: str, sequence: CommandSequence, line: str) -> list[dict]:
        """Add a line to the sequence of its connection and return the rules that it matches."""
        if ip == UNKNOWN:
            return []
        now = time.monotonic()
        found: list[dict] = []

        for command in split_chain(line):
            if sequence.commands >= self.max_sequence:
                break
            if command.split()[0] in _ENDINGS:
                continue
            sequence.commands += 1
            # The digest so far has a fixed length, so no two sequences run together into the same text.
            sequence.digest = blake2b(sequence.digest + command.encode("utf-8", errors="ignore"),
                                      digest_size=16).digest()
            if sequence.commands < self.sequence_commands:
                continue

            addresses = self._sequences.use(sequence.digest, now, owner=ip)
            addresses.add(ip, now)
            count = addresses.count(now, self.sequence_window)
            if count >= self.sequence_ips:
                # One line can complete several openings. The longest match says the most.
                found = [{"rule": REPEATED_COMMAND_SEQUENCE, "ips": count, "commands": sequence.commands}]

        return found

    def _add_username(self, ip: str, username: str, now: float) -> list[dict]:
        usernames = self._activity.use(ip, now).usernames
        usernames.add(_digest(username), now)
        count = usernames.count(now, self.window)
        return [{"rule": USERNAME_SWEEP, "usernames": count}] if count >= self.sweep_users else []
