"""What SSH and Telnet do the same way: decide on logins and scans, run commands and store what clients do.

The protocols own their connections. Nothing here writes to a client or closes anything, and a failed
write raises, as each protocol reacts to that in its own way.
"""
import asyncio
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Protocol

from app.auth_manager import AuthManager, ScanWindow
from app.command_classifier import classify_command
from app.config import MAX_COMMAND_LENGTH, MAX_COMMANDS_PER_SESSION
from app.detection import USERNAME_SWEEP, CommandSequence, Detector
from app.fake_shell import FakeShell
from app.utils import Classification, Event, EventType, SupportedProtocols, classify_attempt, classify_pubkey_attempt, \
    UNKNOWN, hash_secret, log, now_iso, sanitize_identity, sanitize_input, to_json


class EventStore(Protocol):
    async def log_event(self, event: Event) -> int: ...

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


def _is_sweep(detections: list[dict]) -> bool:
    return any(found["rule"] == USERNAME_SWEEP for found in detections)


def _with_detections(details: dict, detections: list[dict]) -> dict:
    """The details of an event, with the rules that it matched if there are any."""
    return {**details, "detections": detections} if detections else details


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

    def __init__(self, store: EventStore, auth_manager: AuthManager, profile: ProtocolProfile,
                 detector: Detector):
        self.store = store
        self.auth_manager = auth_manager
        self.profile = profile
        # Shared with the other protocol.
        self.detector = detector
        # Scan windows with refused connections that a waiting task is going to write.
        self._waiting: set[ScanWindow] = set()
        self._scan_writes: set[asyncio.Task] = set()
        self._closing = asyncio.Event()

    def open(self, peer: Peer) -> "ClientSession":
        return ClientSession(self, peer)

    async def count_refused(self, peer: Peer, arrived: float):
        """Count a connection that was refused, which never got the chance to log in.

        Its scan row is written a little later, once for all the refusals until then, so that a flood
        of them is not a flood of writes.
        """
        if peer.ip == UNKNOWN:
            return
        window = await self.auth_manager.count_scan(peer.ip, arrived, refused=True)
        if window in self._waiting:
            return
        self._waiting.add(window)
        task = asyncio.create_task(self._write_scan_later(self.open(peer), window))
        self._scan_writes.add(task)
        task.add_done_callback(self._scan_writes.discard)

    async def close(self):
        """Write the scan counts that are still waiting."""
        self._closing.set()
        await asyncio.gather(*self._scan_writes)

    async def _write_scan_later(self, client: "ClientSession", window: ScanWindow):
        with suppress(TimeoutError):
            await asyncio.wait_for(self._closing.wait(), SCAN_UPDATE_DELAY)
        # A refusal from here on may miss this write, so it has to schedule another.
        self._waiting.discard(window)
        try:
            await client.write_scan(window)
        except Exception as e:
            log.error("[%s] Failed to write a scan row: %s", self.profile.protocol.name, e)

    def scan_details(self, window: ScanWindow) -> dict:
        return {
            **self.profile.scan_details,
            "connections": window.connections,
            "refused": window.refused,
            "conn_frequency": "high" if window.aggressive else "low",
            "last_seen": datetime.fromtimestamp(window.last_seen, timezone.utc).isoformat(),
        }


@dataclass(frozen=True)
class _KeyOffer:
    """The answer a public key got when first offered, and what the row of its grant holds."""
    granted: bool
    raw: str
    parsed: dict
    attempts: int
    threshold: int


class ClientSession:
    """What is known about one connection."""

    def __init__(self, service: SessionService, peer: Peer):
        self.service = service
        self.peer = peer
        self.session_id = uuid.uuid4().hex
        self.start_time = time.time()
        # Counted for the whole connection, so that a new channel does not start over.
        self.command_count = 0
        self.sequence = CommandSequence()
        # By username and fingerprint.
        self._key_offers: dict[tuple[str, str], _KeyOffer] = {}
        # The key to credit if the login completes now. None after a password.
        self._latest_offer: _KeyOffer | None = None

    @property
    def _tag(self) -> str:
        return self.service.profile.protocol.name

    async def password_attempt(self, username: str, password: str) -> bool:
        """Store a password login and return whether it was granted."""
        self._latest_offer = None
        name = sanitize_identity(username)
        password_hash = hash_secret(password)
        log.info("[%s] Password attempt user=%r pass='<redacted>' (len=%d)",
                 self._tag, name, len(password) if password else 0)

        auth = self.service.auth_manager
        granted, attempts, threshold = await auth.register_attempt(self.peer.ip)
        detections = self.service.detector.password_attempt(self.peer.ip, name, password or "")
        classification = classify_attempt(username, password, self.start_time, _is_sweep(detections))

        raw = f"{name}:{password_hash}"
        parsed = {"username": name, "password_hash": password_hash}
        # Shielded: AsyncSSH cancels this request if the client sends the next one without waiting, and the
        # attempt has been counted already.
        await asyncio.shield(self._record(EventType.AUTH_ATTEMPT, raw, parsed, classification,
                                          _with_detections({}, detections)))
        if granted:
            await self._record_grant(EventType.AUTH_GRANTED, raw, parsed, attempts, threshold)
        return granted

    async def public_key_attempt(self, username: str, fingerprint: str) -> bool:
        """Store a public key that was offered and return whether it is accepted.

        SSH offers an accepted key twice, to ask about it and then signed, so a repeat only gets the same
        answer. login_completed() stores the grant.
        """
        offer = self._key_offers.get((username, fingerprint))
        if offer:
            self._latest_offer = offer
            return offer.granted

        name = sanitize_identity(username)

        auth = self.service.auth_manager
        granted, attempts, threshold = await auth.register_attempt(self.peer.ip)
        raw = f"{name}:{fingerprint}"
        parsed = {"username": name, "pub_key": fingerprint}
        offer = _KeyOffer(granted, raw, parsed, attempts, threshold)
        self._key_offers[username, fingerprint] = self._latest_offer = offer
        detections = self.service.detector.key_attempt(self.peer.ip, name)
        classification = classify_pubkey_attempt(username, _is_sweep(detections))

        log.info("[%s] Public key attempt user=%r key='%s'", self._tag, name, fingerprint)

        # Shielded, as a repeat does not store it again if this request is cancelled.
        await asyncio.shield(self._record(EventType.AUTH_ATTEMPT_PUBKEY, raw, parsed, classification,
                                          _with_detections({}, detections)))
        return granted

    async def login_completed(self):
        """Store the grant of a public-key login, now that the client has shown it holds the key."""
        offer, self._latest_offer = self._latest_offer, None
        if offer and offer.granted:
            await self._record_grant(EventType.AUTH_GRANTED_PUBKEY, offer.raw, offer.parsed,
                                     offer.attempts, offer.threshold)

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
        detections = self.service.detector.command(self.peer.ip, self.sequence, line)
        await self._record(EventType.COMMAND, line, {"cmd": line}, verdict.classification,
                           _with_detections(verdict.details(), detections))

        output = shell.handle_line(line)
        if output == "__EXIT__":
            return CommandResult(Outcome.EXIT)
        return CommandResult(Outcome.OUTPUT, output)

    async def record_scan(self, arrived: float):
        """Count a connection that ended without a login in the scan row of its address."""
        ip = self.peer.ip
        if ip == UNKNOWN:
            log.info("[%s] Scan event skipped: peer IP is UNKNOWN", self._tag)
            return

        window = await self.service.auth_manager.count_scan(ip, arrived)
        log.info("[%s] Detected SCAN/PROBE from %s (Disconnect without auth)", self._tag, ip)
        await self.write_scan(window)

    async def write_scan(self, window: ScanWindow):
        """Create the row of a scan window, or bring its details up to date."""
        # Held so that connections ending together create one row.
        async with window.lock:
            details = self.service.scan_details(window)
            if window.row_id is None:
                window.row_id = await self._record(
                    EventType.CONNECTION_CLOSED, "Connection closed without auth",
                    {"reason": "scan_detected"}, Classification.SCANNING, details,
                    # The row counts many connections, so it belongs to no single one.
                    in_session=False)
            else:
                await self.service.store.update_details(window.row_id, to_json(details))

    async def _record_grant(self, event_type: EventType, raw: str, parsed: dict, attempts: int,
                            threshold: int):
        log.info("[%s] Granting fake shell to %s (%d/%d)", self._tag, self.peer.ip, attempts, threshold)
        details = {"attempts": attempts, "threshold": threshold} if self.service.profile.grant_details else {}
        await self._record(event_type, raw, parsed, Classification.HONEYPOT_GRANT, details)

    async def _record(self, event_type: EventType, raw: str, parsed: dict, classification: Classification,
                      details: dict | None = None, *, in_session: bool = True) -> int:
        """Store one event and return its row. Every row that the service writes goes through here."""
        return await self.service.store.log_event(Event(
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
            session_id=self.session_id if in_session else None,
        ))
