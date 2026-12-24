import asyncio

import asyncssh

from app.config import MAX_SESSION_DURATION, SESSION_IDLE_TIMEOUT
from app.db import log_event
from app.limits import ConnectionDeadline, ConnectionLimiter
from app.session import ClientSession, Peer, SessionService
from app.ssh.ssh_session import HoneySSHSession
from app.utils import now_iso, log, EventType, SupportedProtocols, Classification, UNKNOWN, normalize_str
from app.utils import sanitize_identity, to_json

MAX_CHANNELS = 4
# Output waiting for a client that is not taking it, above which the connection is dropped.
MAX_UNSENT_OUTPUT = 1024 * 1024

class HoneySSHServer(asyncssh.SSHServer):
    _all_connections = set()
    # Set by connection_made(), which asyncssh calls before anything else.
    client: ClientSession

    def __init__(self, service: SessionService, limiter: ConnectionLimiter):
        super().__init__()
        self.conn = None
        self.limiter = limiter
        self._slot_held = False
        self._refused = False
        self.service = service
        self.auth_manager = service.auth_manager
        self.auth_activity_detected = False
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
        """Close a connection that is over, after the command limit."""
        self.finished = True
        self.disconnect()

    def touch(self):
        """Record activity from the client."""
        if self._deadline:
            self._deadline.touch()

    def _expire(self, reason: str):
        log.info("[SSH] Closing connection from %s: %s", self.client.peer.ip, reason)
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
            log.warning("[SSH] %s is not reading its output, dropping the connection", self.client.peer.ip)
            self.closing = True
            self.conn.abort()

    def connection_made(self, conn):
        log.debug("[SSH] connection_made() called")
        self.conn = conn
        self.client = self.service.open(self._get_peer())
        asyncio.create_task(
            self.auth_manager.check_aggressive_scan(self.client.peer.ip))
        if not self.limiter.acquire(self.client.peer.ip):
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
        return await self.client.password_attempt(username, password)

    async def validate_public_key(self, username, key):
        self.touch()
        self.auth_activity_detected = True
        return await self.client.public_key_attempt(username, normalize_str(key.get_fingerprint('sha256')))

    def _get_peer(self):
        peer = self.conn.get_extra_info("peername") or ()
        sock = self.conn.get_extra_info("sockname") or ()
        return Peer(
            ip=peer[0] if len(peer) > 0 else UNKNOWN,
            src_port=peer[1] if len(peer) > 1 else 0,
            dst_port=sock[1] if len(sock) > 1 else 0,
        )

    def session_requested(self):
        if len(self.sessions) >= MAX_CHANNELS:
            return False
        log.info("[SSH] Shell session requested")
        session = HoneySSHSession(self.conn, server=self)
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
            log.info(f"[SSH] Creating scan event task for {self.client.peer.ip}")
            task = asyncio.create_task(self._log_scan_event(self.client.peer))
            task.add_done_callback(self._log_scan_error_handler)
        else:
            log.info(f"[SSH] NOT logging scan event because auth_activity_detected=True")
        if self._slot_held:
            self.limiter.release(self.client.peer.ip)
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
            if peer.ip == UNKNOWN:
                log.info("[SSH] Scan event skipped: peer IP is UNKNOWN")
                return

            log.info(f"[SSH] Checking should_log_scan for {peer.ip}")
            should_log = await self.auth_manager.should_log_scan(peer.ip)
            log.info(f"[SSH] should_log_scan returned: {should_log}")

            if not should_log:
                log.info(
                    f"[SSH] Scan event filtered by rate limit for {peer.ip}")
                return

            log.info(
                f"[SSH] Detected SCAN/PROBE from {peer.ip} (Disconnect without auth)")

            await log_event(
                timestamp=now_iso(),
                src_ip=peer.ip,
                src_port=peer.src_port,
                dst_port=peer.dst_port,
                protocol=SupportedProtocols.SSH,
                event_type=EventType.CONNECTION_CLOSED,
                raw="Connection closed without auth",
                parsed=to_json({"reason": "scan_detected"}),
                classification=Classification.SCANNING,
                confidence=1.0,
                details='{"tool": "nmap_likely"}',
                headers="{}"
            )
            log.info(f"[SSH] Scan event logged successfully for {peer.ip}")
        except Exception as e:
            log.error(
                f"[SSH] Exception in _log_scan_event: {e}", exc_info=True)
