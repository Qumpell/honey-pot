import asyncio

from app.limits import ConnectionLimiter
from app.session import Peer, SessionService
from app.telnet.telnet_session import HoneyTelnetSession
from app.utils import log, UNKNOWN

class HoneyTelnetServer:
    def __init__(self, service: SessionService, limiter: ConnectionLimiter | None = None):
        self.service = service
        self.limiter = limiter or ConnectionLimiter.from_config("TELNET")
        self.server = None
        self.sessions = set()
        # The tasks that serve those sessions. A scan is stored after its connection has closed.
        self._handlers = set()

    async def start(self, host="0.0.0.0", port=23):
        log.info(f"[TELNET] Starting fake Telnet server on port {port}...")
        self.server = await asyncio.start_server(
            self._handle_connection,
            host=host,
            port=port
        )
        log.info(f"[TELNET] Server listening on {host}:{port}")
        return self.server

    async def stop(self):
        if not self.server:
            return
        log.info("[TELNET] Stopping server and closing sessions...")
        self.server.close()
        if self.sessions:
            log.info(f"[TELNET] Force-closing {len(self.sessions)} active sessions...")
            for session in list(self.sessions):
                if session.writer and not session.writer.is_closing():
                    session.writer.close()
            try:
                await asyncio.wait_for(
                    asyncio.gather(
                        *[s.writer.wait_closed() for s in self.sessions if s.writer],
                        return_exceptions=True
                    ),
                    timeout=2.0
                )
            except asyncio.TimeoutError:
                log.warning("[TELNET] Some sessions did not close in time, proceeding to shutdown")
        if self._handlers:
            # Unlike wait_for(), wait() leaves a slow one running.
            await asyncio.wait(self._handlers, timeout=2.0)
        try:
            await asyncio.wait_for(self.server.wait_closed(), timeout=1.0)
        except asyncio.TimeoutError:
            pass
        log.info("[TELNET] Server stopped")

    async def _handle_connection(self, reader, writer):
        peer = writer.get_extra_info("peername")
        sock = writer.get_extra_info("sockname")
        peer_info = Peer(
            ip=peer[0] if peer else UNKNOWN,
            src_port=peer[1] if peer and len(peer) > 1 else 0,
            dst_port=sock[1] if sock and len(sock) > 1 else 0,
        )
        aggressive = await self.service.auth_manager.check_aggressive_scan(peer_info.ip)

        if not self.limiter.acquire(peer_info.ip):
            writer.transport.abort()
            self.service.count_refused(peer_info.ip, aggressive)
            return

        log.info(f"[TELNET] New connection from {peer_info.ip}:{peer_info.src_port}")

        session = HoneyTelnetSession(
            reader=reader,
            writer=writer,
            client=self.service.open(peer_info),
            aggressive=aggressive,
        )
        self.sessions.add(session)
        handler = asyncio.current_task()
        self._handlers.add(handler)

        try:
            await session.run()
        except Exception as e:
            log.error(f"[TELNET] Session error: {e}")
        finally:
            self.sessions.discard(session)
            self._handlers.discard(handler)
            self.limiter.release(peer_info.ip)
            log.info(f"[TELNET] Connection closed for {peer_info.ip}:{peer_info.src_port}")
