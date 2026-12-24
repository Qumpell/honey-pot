"""What SSH and Telnet do the same way: decide on logins and scans, run commands and store what clients do.

The protocols own their connections. Nothing here writes to a client or closes anything, and a failed
write raises, as each protocol reacts to that in its own way.
"""
import asyncio
import time
from contextlib import suppress
from dataclasses import dataclass
from enum import Enum, auto
from typing import Protocol

from app.auth_manager import AuthManager, ScanWindow
from app.command_classifier import classify_command
from app.config import MAX_COMMAND_LENGTH, MAX_COMMANDS_PER_SESSION
from app.fake_shell import FakeShell
from app.utils import Classification, EventType, SupportedProtocols, classify_attempt, classify_pubkey_attempt, \
    UNKNOWN, hash_secret, log, now_iso, sanitize_identity, sanitize_input, to_json


class EventStore(Protocol):
    async def log_event(self, *, timestamp: str, src_ip: str, src_port: int, dst_port: int,
                        protocol: SupportedProtocols, event_type: EventType, raw: str, parsed: str,
                        classification: Classification, confidence: float, details: str, headers: str) -> int: ...

    async def update_details(self, row_id: int, details: str) -> None: ...


# Seconds by which a scan row may lag behind the connections that were refused.
SCAN_UPDATE_DELAY = 1

# Sent after a login, with "\n" for every line end.
WELCOME_BANNER = (
    "\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\n\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/advantage\n"
)


@dataclass(frozen=True)
class Peer:
    ip: str
    src_port: int
    dst_port: int


@dataclass(frozen=True)
class ProtocolProfile:
    """Where one protocol differs from the other in what is stored."""
    protocol: SupportedProtocols
    # Whether auth_granted rows store the number of attempts and the threshold.
    grant_details: bool
    # What the details of a scan row hold besides the connection count and frequency.
    scan_details: dict[str, str]


SSH_PROFILE = ProtocolProfile(
    SupportedProtocols.SSH,
    grant_details=True,
    scan_details={"tool": "nmap_likely"},
)
TELNET_PROFILE = ProtocolProfile(
    SupportedProtocols.TELNET,
    grant_details=False,
    scan_details={},
)


class Outcome(Enum):
    BLANK = auto()  # nothing was entered
    OUTPUT = auto()  # a command ran
    EXIT = auto()  # a command ran that ends the shell
    LIMIT = auto()  # one command too many: nothing was stored or run


@dataclass(frozen=True)
class CommandResult:
    outcome: Outcome
    output: str = ""


class SessionService:
    """One per protocol."""

    def __init__(self, store: EventStore, auth_manager: AuthManager, profile: ProtocolProfile):
        self.store = store
        self.auth_manager = auth_manager
        self.profile = profile
        # Scan windows with refused connections that a waiting task is going to write.
        self._waiting: set[ScanWindow] = set()
        self._scan_writes: set[asyncio.Task] = set()
        self._closing = asyncio.Event()

    def open(self, peer: Peer) -> "ClientSession":
        return ClientSession(self, peer)

    def count_refused(self, ip: str, aggressive: bool):
        """Count a connection that was refused, which never got the chance to log in.

        It does not create a row. An existing row is updated a little later, once for all the refusals
        until then, so that a flood of them is not a flood of writes.
        """
        if ip == UNKNOWN:
            return
        window = self.auth_manager.count_scan(ip, aggressive)
        # Without a row, the count goes into the one that the next scan from this address creates.
        if window.row_id is None or window in self._waiting:
            return
        self._waiting.add(window)
        task = asyncio.create_task(self._update_scan_later(window))
        self._scan_writes.add(task)
        task.add_done_callback(self._scan_writes.discard)

    async def close(self):
        """Write the scan counts that are still waiting."""
        self._closing.set()
        await asyncio.gather(*self._scan_writes)

    async def _update_scan_later(self, window: ScanWindow):
        with suppress(TimeoutError):
            await asyncio.wait_for(self._closing.wait(), SCAN_UPDATE_DELAY)
        # A refusal from here on may miss this write, so it has to schedule another.
        self._waiting.discard(window)
        try:
            async with window.lock:
                await self.update_scan(window)
        except Exception as e:
            log.error("[%s] Failed to update a scan row: %s", self.profile.protocol.name, e)

    async def update_scan(self, window: ScanWindow):
        """Bring the row of a window up to date. The caller holds the window's lock."""
        assert window.row_id is not None
        await self.store.update_details(window.row_id, to_json(self.scan_details(window)))

    def scan_details(self, window: ScanWindow) -> dict:
        return {
            **self.profile.scan_details,
            "connections": window.connections,
            "conn_frequency": "high" if window.aggressive else "low",
        }


class ClientSession:
    """What is known about one connection."""

    def __init__(self, service: SessionService, peer: Peer):
        self.service = service
        self.peer = peer
        self.start_time = time.time()
        # Counted for the whole connection, so that a new channel does not start over.
        self.command_count = 0

    @property
    def _tag(self) -> str:
        return self.service.profile.protocol.name

    async def password_attempt(self, username: str, password: str) -> bool:
        """Store a password login and return whether it was granted."""
        name = sanitize_identity(username)
        password_hash = hash_secret(password)
        log.info("[%s] Password attempt user='%s' pass='<redacted>' (len=%d)",
                 self._tag, name, len(password) if password else 0)

        auth = self.service.auth_manager
        granted, attempts, threshold = await auth.register_attempt(self.peer.ip, name)
        classification = classify_attempt(username, password, self.start_time, auth.get_user_count(self.peer.ip))

        await self._record_login(
            EventType.AUTH_ATTEMPT, EventType.AUTH_GRANTED, f"{name}:{password_hash}",
            {"username": name, "password_hash": password_hash}, classification, granted, attempts, threshold)
        return granted

    async def public_key_attempt(self, username: str, fingerprint: str) -> bool:
        """Store a public-key login and return whether it was granted."""
        name = sanitize_identity(username)

        auth = self.service.auth_manager
        granted, attempts, threshold = await auth.register_attempt(self.peer.ip, name)
        classification = classify_pubkey_attempt(username, auth.get_user_count(self.peer.ip))

        log.info("[%s] Public key attempt user='%s' key='%s'", self._tag, name, fingerprint)

        await self._record_login(
            EventType.AUTH_ATTEMPT_PUBKEY, EventType.AUTH_GRANTED_PUBKEY, f"{name}:{fingerprint}",
            {"username": name, "pub_key": fingerprint}, classification, granted, attempts, threshold)
        return granted

    def open_shell(self, username: str) -> FakeShell | None:
        """A fake shell, if the client's address has been granted one."""
        if not self.service.auth_manager.is_granted(self.peer.ip):
            return None
        return FakeShell(log, username=username)

    async def run_command(self, shell: FakeShell, raw_line: str) -> CommandResult:
        """Store a line that was entered and run it in the fake shell."""
        line = sanitize_input(raw_line.strip().replace("\r", ""), MAX_COMMAND_LENGTH)
        if not line:
            return CommandResult(Outcome.BLANK)

        self.command_count += 1
        log.info("[%s] Command received (len=%d count=%d)", self._tag, len(line), self.command_count)
        if self.command_count > MAX_COMMANDS_PER_SESSION:
            return CommandResult(Outcome.LIMIT)

        verdict = classify_command(line)
        await self._record(EventType.COMMAND, line, {"cmd": line}, verdict.classification, verdict.details())

        output = shell.handle_line(line)
        if output == "__EXIT__":
            return CommandResult(Outcome.EXIT)
        return CommandResult(Outcome.OUTPUT, output)

    async def record_scan(self, aggressive: bool):
        """Count a connection that ended without a login in the scan row of its address.

        aggressive says whether it arrived as part of a burst.
        """
        ip = self.peer.ip
        if ip == UNKNOWN:
            log.info("[%s] Scan event skipped: peer IP is UNKNOWN", self._tag)
            return

        window = self.service.auth_manager.count_scan(ip, aggressive)
        log.info("[%s] Detected SCAN/PROBE from %s (Disconnect without auth)", self._tag, ip)
        # Held so that connections ending together create one row.
        async with window.lock:
            if window.row_id is None:
                window.row_id = await self._record(
                    EventType.CONNECTION_CLOSED, "Connection closed without auth",
                    {"reason": "scan_detected"}, Classification.SCANNING, self.service.scan_details(window))
            else:
                await self.service.update_scan(window)

    async def _record_login(self, attempt_event: EventType, granted_event: EventType, raw: str, parsed: dict,
                            classification: Classification, granted: bool, attempts: int, threshold: int):
        await self._record(attempt_event, raw, parsed, classification)

        if not granted:
            return

        log.info("[%s] Granting fake shell to %s (%d/%d)", self._tag, self.peer.ip, attempts, threshold)
        details = {"attempts": attempts, "threshold": threshold} if self.service.profile.grant_details else {}
        await self._record(granted_event, raw, parsed, Classification.HONEYPOT_GRANT, details)

    async def _record(self, event_type: EventType, raw: str, parsed: dict, classification: Classification,
                      details: dict | None = None) -> int:
        """Store one event and return its row. Every row that the service writes goes through here."""
        return await self.service.store.log_event(
            timestamp=now_iso(),
            src_ip=self.peer.ip,
            src_port=self.peer.src_port,
            dst_port=self.peer.dst_port,
            protocol=self.service.profile.protocol,
            event_type=event_type,
            raw=raw,
            parsed=to_json(parsed),
            classification=classification,
            confidence=1.0,
            details=to_json(details or {}),
            headers="{}",
        )
