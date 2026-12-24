import asyncio
import time

import asyncssh

from app.auth_manager import AuthManager
from app.config import MAX_SESSION_DURATION, SESSION_IDLE_TIMEOUT
from app.db import log_event
from app.limits import ConnectionDeadline, ConnectionLimiter
from app.ssh.ssh_session import HoneySSHSession
from app.utils import now_iso, log, EventType, SupportedProtocols, Classification, UNKNOWN, normalize_str, \
    classify_attempt
from app.utils import sanitize_identity, to_json, hash_secret

MAX_CHANNELS = 4
# Output waiting for a client that is not taking it, above which the connection is dropped.
MAX_UNSENT_OUTPUT = 1024 * 1024

class HoneySSHServer(asyncssh.SSHServer):
    _all_connections = set()

    def __init__(self, auth_manager: AuthManager, limiter: ConnectionLimiter):
        super().__init__()
        self.conn = None
        self.limiter = limiter
        self._slot_held = False
        self._refused = False
        self.auth_manager = auth_manager
        self.auth_activity_detected = False
        self.start_time = time.time()
        self.peer_info: dict = {}
        # Counted for the whole connection, so that a new channel does not start over.
        self.command_count = 0
        # closing: run and write nothing more. finished: record nothing more either.
        self.closing = False
        self.finished = False
        self.sessions = set()
        self._deadline = None

    def disconnect(self):
        """Close the connection. Commands that have already arrived are still recorded."""
        self.closing = True
        self.conn.close()

    def finish(self):
        """Close a session that is over, after exit or the command limit."""
        self.finished = True
        self.disconnect()

    def touch(self):
        """Record activity from the client."""
        if self._deadline:
            self._deadline.touch()

    def _expire(self, reason: str):
        log.info("[SSH] Closing connection from %s: %s", self.peer_info["ip"], reason)
        for session in self.sessions:
            session.notify_timeout()
        self.disconnect()

    def check_unsent_output(self):
        """Drop the connection if the client leaves too much output waiting."""
        # asyncssh ignores pause_writing() from the transport and has no public way to ask its size.
        transport = getattr(self.conn, "_transport", None)
        unsent = sum(session.unsent_output() for session in self.sessions)
        if transport:
            unsent += transport.get_write_buffer_size()
        if unsent > MAX_UNSENT_OUTPUT:
            log.warning("[SSH] %s is not reading its output, dropping the connection", self.peer_info["ip"])
            self.closing = True
            self.conn.abort()

    def connection_made(self, conn):
        log.debug("[SSH] connection_made() called")
        self.conn = conn
        self.peer_info = self._get_peer_info()
        asyncio.create_task(
            self.auth_manager.check_aggressive_scan(self.peer_info["ip"]))
        if not self.limiter.acquire(self.peer_info["ip"]):
            self._refused = True
            # abort() sends nothing; close() would send an SSH message ahead of the version banner.
            conn.abort()
            return
        self._slot_held = True
        self._deadline = ConnectionDeadline(SESSION_IDLE_TIMEOUT, MAX_SESSION_DURATION, self._expire)
        HoneySSHServer._all_connections.add(conn)

    def begin_auth(self, username):
        log.info(
            "[SSH] begin_auth for username '%s'",
            sanitize_identity(username),
        )
        return True

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return True

    async def validate_password(self, username, password):
        self.touch()
        self.auth_activity_detected = True
        peer = self._get_peer_info()

        sanitized_username = sanitize_identity(username)
        password_hash = hash_secret(password)

        granted, attempts, threshold = await self.auth_manager.register_attempt(peer["ip"], sanitized_username)
        user_count = self.auth_manager.get_user_count(self._get_peer_info()["ip"])
        classification = classify_attempt(username, password, self.start_time, user_count)

        parsed = to_json({
            "username": sanitized_username,
            "password_hash": password_hash,
        })

        log.info(
            "[SSH] Password attempt user='%s' pass='<redacted>' (len=%d)",
            sanitized_username,
            len(password) if password else 0,
        )

        return await self._handle_auth_attempt(
            peer=peer,
            event_attempt=EventType.AUTH_ATTEMPT,
            event_granted=EventType.AUTH_GRANTED,
            raw=f"{sanitized_username}:{password_hash}",
            parsed=parsed,
            classification_attempt=classification,
            granted_info=(granted, attempts, threshold),
        )

    async def validate_public_key(self, username, key):
        self.touch()
        self.auth_activity_detected = True
        peer = self._get_peer_info()

        fp = key.get_fingerprint('sha256')
        fingerprint = normalize_str(fp)
        sanitized_username = sanitize_identity(username)

        granted, attempts, threshold = await self.auth_manager.register_attempt(peer["ip"], sanitized_username)
        user_count = self.auth_manager.get_user_count(self._get_peer_info()["ip"])
        classification = Classification.PUBKEY_GUESS
        if user_count > 3:
            classification = Classification.CREDENTIAL_STUFFING

        log.info("[SSH] Public key attempt user='%s' key='%s'", sanitized_username, fingerprint)

        parsed = to_json({"username": sanitized_username, "pub_key": fp})

        return await self._handle_auth_attempt(
            peer=peer,
            event_attempt=EventType.AUTH_ATTEMPT_PUBKEY,
            event_granted=EventType.AUTH_GRANTED_PUBKEY,
            raw=f"{sanitized_username}:{fingerprint}",
            parsed=parsed,
            classification_attempt=classification,
            granted_info=(granted, attempts, threshold)
        )

    async def _handle_auth_attempt(
            self,
            *,
            peer,
            event_attempt,
            event_granted,
            raw,
            parsed,
            classification_attempt,
            granted_info,
            confidence_attempt=1.0,
    ):

        granted, attempts, threshold = granted_info

        await log_event(
            timestamp=now_iso(),
            src_ip=peer["ip"],
            src_port=peer["src_port"],
            dst_port=peer["dst_port"],
            protocol=SupportedProtocols.SSH,
            event_type=event_attempt,
            raw=raw,
            parsed=parsed,
            classification=classification_attempt,
            confidence=confidence_attempt,
            details="{}",
            headers="{}",
        )

        if not granted:
            return False

        log.info("[SSH] Granting fake shell to %s (%d/%d)", peer["ip"], attempts, threshold)

        await log_event(
            timestamp=now_iso(),
            src_ip=peer["ip"],
            src_port=peer["src_port"],
            dst_port=peer["dst_port"],
            protocol=SupportedProtocols.SSH,
            event_type=event_granted,
            raw=raw,
            parsed=parsed,
            classification=Classification.HONEYPOT_GRANT,
            confidence=1.0,
            details=to_json({"attempts": attempts, "threshold": threshold}),
            headers="{}",
        )
        return True

    def _get_peer_info(self):
        peer = self.conn.get_extra_info("peername") or ()
        sock = self.conn.get_extra_info("sockname") or ()
        return {
            "ip": peer[0] if len(peer) > 0 else UNKNOWN,
            "src_port": peer[1] if len(peer) > 1 else 0,
            "dst_port": sock[1] if len(sock) > 1 else 0,
        }

    def session_requested(self):
        if len(self.sessions) >= MAX_CHANNELS:
            return False
        log.info("[SSH] Shell session requested")
        session = HoneySSHSession(self.conn, auth_manager=self.auth_manager, server=self)
        self.sessions.add(session)
        return session

    def connection_lost(self, exc):
        # A refused connection leaves no trace beyond the limiter's warning.
        if self._refused:
            return
        log.info(f"[SSH] connection_lost() called with exc={exc}")
        HoneySSHServer._all_connections.discard(self.conn)
        if self._deadline:
            self._deadline.cancel()
        log.debug(f"[SSH] Connection lost. auth_activity_detected={self.auth_activity_detected}")
        if not self.auth_activity_detected:
            if self.peer_info:
                log.info(f"[SSH] Creating scan event task for {self.peer_info['ip']}")
                task = asyncio.create_task(self._log_scan_event(self.peer_info))
                task.add_done_callback(self._log_scan_error_handler)
            else:
                log.warning("[SSH] peer_info is None, cannot log scan event")
        else:
            log.info(f"[SSH] NOT logging scan event because auth_activity_detected=True")
        if self._slot_held:
            self.limiter.release(self.peer_info["ip"])
            self._slot_held = False

    @staticmethod
    def _log_scan_error_handler(task):
        try:
            task.result()
        except Exception as e:
            log.error(f"[SSH] Error logging scan event: {e}")

    @classmethod
    async def close_all_sessions(cls):
        if not cls._all_connections:
            return
        log.info(f"[SSH] Force-closing {len(cls._all_connections)} sessions...")
        for conn in list(cls._all_connections):
            conn.close()
        await asyncio.gather(*[c.wait_closed() for c in cls._all_connections], return_exceptions=True)

    async def _log_scan_event(self, peer):
        try:
            if peer["ip"] == UNKNOWN:
                log.info("[SSH] Scan event skipped: peer IP is UNKNOWN")
                return

            log.info(f"[SSH] Checking should_log_scan for {peer['ip']}")
            should_log = await self.auth_manager.should_log_scan(peer["ip"])
            log.info(f"[SSH] should_log_scan returned: {should_log}")

            if not should_log:
                log.info(
                    f"[SSH] Scan event filtered by rate limit for {peer['ip']}")
                return

            log.info(
                f"[SSH] Detected SCAN/PROBE from {peer['ip']} (Disconnect without auth)")

            await log_event(
                timestamp=now_iso(),
                src_ip=peer["ip"],
                src_port=peer["src_port"],
                dst_port=peer["dst_port"],
                protocol=SupportedProtocols.SSH,
                event_type=EventType.CONNECTION_CLOSED,
                raw="Connection closed without auth",
                parsed=to_json({"reason": "scan_detected"}),
                classification=Classification.SCANNING,
                confidence=1.0,
                details='{"tool": "nmap_likely"}',
                headers="{}"
            )
            log.info(f"[SSH] Scan event logged successfully for {peer['ip']}")
        except Exception as e:
            log.error(
                f"[SSH] Exception in _log_scan_event: {e}", exc_info=True)
