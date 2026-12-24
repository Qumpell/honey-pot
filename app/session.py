"""What SSH and Telnet do the same way: decide on logins and store what clients do.

The protocols own their connections. Nothing here writes to a client or closes anything, and a failed
write raises, as each protocol reacts to that in its own way.
"""
import time
from dataclasses import dataclass
from typing import Protocol

from app.auth_manager import AuthManager
from app.fake_shell import FakeShell
from app.utils import Classification, EventType, SupportedProtocols, classify_attempt, classify_pubkey_attempt, \
    hash_secret, log, now_iso, sanitize_identity, to_json


class EventStore(Protocol):
    async def log_event(self, *, timestamp: str, src_ip: str, src_port: int, dst_port: int,
                        protocol: SupportedProtocols, event_type: EventType, raw: str, parsed: str,
                        classification: Classification, confidence: float, details: str, headers: str) -> None: ...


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


SSH_PROFILE = ProtocolProfile(SupportedProtocols.SSH, grant_details=True)
TELNET_PROFILE = ProtocolProfile(SupportedProtocols.TELNET, grant_details=False)


class SessionService:
    """One per protocol."""

    def __init__(self, store: EventStore, auth_manager: AuthManager, profile: ProtocolProfile):
        self.store = store
        self.auth_manager = auth_manager
        self.profile = profile

    def open(self, peer: Peer) -> "ClientSession":
        return ClientSession(self, peer)


class ClientSession:
    """What is known about one connection."""

    def __init__(self, service: SessionService, peer: Peer):
        self.service = service
        self.peer = peer
        self.start_time = time.time()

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

    async def _record_login(self, attempt_event: EventType, granted_event: EventType, raw: str, parsed: dict,
                            classification: Classification, granted: bool, attempts: int, threshold: int):
        await self._record(attempt_event, raw, parsed, classification)

        if not granted:
            return

        log.info("[%s] Granting fake shell to %s (%d/%d)", self._tag, self.peer.ip, attempts, threshold)
        details = {"attempts": attempts, "threshold": threshold} if self.service.profile.grant_details else {}
        await self._record(granted_event, raw, parsed, Classification.HONEYPOT_GRANT, details)

    async def _record(self, event_type: EventType, raw: str, parsed: dict, classification: Classification,
                      details: dict | None = None):
        """Store one event. Every row that the service writes goes through here."""
        await self.service.store.log_event(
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
