import asyncio
import codecs

import asyncssh

from app.auth_manager import AuthManager
from app.config import MAX_COMMAND_LENGTH, MAX_COMMANDS_PER_SESSION
from app.db import log_event, PROM_SESSION_GAUGE
from app.fake_shell import FakeShell
from app.utils import now_iso, log, sanitize_input, EventType, UNKNOWN, SupportedProtocols, to_json, classify_command


# Characters received but not yet processed, above which the connection is closed.
MAX_PENDING_INPUT = 64 * 1024


class HoneySSHSession(asyncssh.SSHServerSession):
    def __init__(self, conn, auth_manager:AuthManager, server):
        self.conn = conn
        self.server = server
        self._chan = None
        self._buffer = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="ignore")
        self.shell = None
        self._prompt = ""
        self.auth_manager = auth_manager
        self._process_lock = asyncio.Lock()

    def connection_made(self, chan):
        self._chan = chan
        PROM_SESSION_GAUGE.labels(protocol=SupportedProtocols.SSH.value).inc()
        log.info("[SSH] Session channel opened")

    def notify_timeout(self):
        # Without a shell there is no terminal to write to.
        if self.shell:
            self._write("\r\nSession timed out. Closing connection.\r\n")

    def data_received(self, data, datatype):
        if self.server.closing:
            return
        self.server.touch()
        if isinstance(data, bytes):
            if data == b'\x03':
                self._buffer = ""
                self._prompt = self.shell.get_prompt()
                self._write("^C\r\n" + self._prompt)
                return

            try:
                self._buffer += self._decoder.decode(data)
            except UnicodeDecodeError:
                pass

        else:
            self._buffer += str(data)
        if len(self._buffer) > MAX_PENDING_INPUT:
            self._drop_overflowing_client()
            return
        if "\n" in self._buffer:
            task = asyncio.create_task(self._process_buffer())
            task.add_done_callback(
                lambda t: log.error(f"Buffer error: {t.exception()}")
                if t.exception() else None
            )

    def _drop_overflowing_client(self):
        first_line = self._buffer.split("\n", 1)[0]
        line = sanitize_input(first_line.strip().replace("\r", ""), MAX_COMMAND_LENGTH)
        self._buffer = ""
        log.warning("[SSH] Too much unprocessed input from %s, closing", self.server.peer_info["ip"])
        self.server.disconnect()
        if line:
            task = asyncio.create_task(self._log_command(line))
            task.add_done_callback(
                lambda t: log.error(f"Buffer error: {t.exception()}")
                if t.exception() else None
            )

    async def _process_buffer(self):
        async with self._process_lock:
            if "\n" in self._buffer:
                lines = self._buffer.split("\n")
                self._buffer = lines.pop()
                for raw_line in lines:
                    if self.server.closing:
                        break
                    await self._handle_line(raw_line)

    async def _handle_line(self, raw_line: str):
        line = sanitize_input(raw_line.strip().replace("\r", ""), MAX_COMMAND_LENGTH)
        if not line:
            self._write(self._prompt)
            return

        self.server.command_count += 1
        log.info(f"[SSH] Command received (len={len(line)} count={self.server.command_count})")

        if self.server.command_count > MAX_COMMANDS_PER_SESSION:
            self._write("\r\nSession command limit reached. Goodbye.\r\n")
            self.server.disconnect()
            self._chan = None
            return

        if self.shell:
            await self._handle_shell_command(line)
        else:
            log.error(f"[SSH] Should never happen. FakeShell was not created.")

    async def _log_command(self, line: str):
        # Kept from the start of the connection: asyncssh no longer knows the address once it is closed.
        peer = self.server.peer_info
        classification = classify_command(line)
        await log_event(
            timestamp=now_iso(),
            src_ip=peer["ip"],
            src_port=peer["src_port"],
            dst_port=peer["dst_port"],
            protocol=SupportedProtocols.SSH,
            event_type=EventType.COMMAND,
            raw=line,
            parsed=to_json({"cmd": line}),
            classification=classification,
            confidence=1.0,
            details="{}",
            headers="{}",
        )

    async def _handle_shell_command(self, line: str):
        await self._log_command(line)

        res = self.shell.handle_line(line)

        if res == "__EXIT__":
            self._write("\r\nlogout\r\n")
            self.server.disconnect()
            self._chan = None
            return

        if res:
            self._write(res)
        self._prompt = self.shell.get_prompt()
        self._write(self._prompt)

    def _write(self, text: str):
        # Nothing follows a disconnect, even from a command that was still being logged.
        if self._chan and not self._chan.is_closing() and not self.server.closing:
            self._chan.write(text.replace("\n", "\r\n"))
            self.server.check_unsent_output()

    def unsent_output(self) -> int:
        return self._chan.get_write_buffer_size() if self._chan else 0

    def shell_requested(self):
        ip = self.server.peer_info["ip"]
        username = self.conn.get_extra_info("username") or UNKNOWN

        if not self.auth_manager.is_granted(ip):
            self._write("\r\nLogin incorrect\r\n")
            return False

        self.shell = FakeShell(log, username=username)
        self._prompt = self.shell.get_prompt()
        banner = (
            "\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n"
        )
        self._write(banner)
        self._write(self._prompt)
        return True

    def eof_received(self):
        log.info("[SSH] EOF received")
        return True

    def connection_lost(self, exc):
        log.info("[SSH] Session closed")
        self.server.sessions.discard(self)
        PROM_SESSION_GAUGE.labels(protocol=SupportedProtocols.SSH.value).dec()