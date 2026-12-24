import asyncio
import codecs

import asyncssh

from app.auth_manager import AuthManager
from app.command_classifier import classify_command
from app.config import MAX_COMMAND_LENGTH, MAX_COMMANDS_PER_SESSION
from app.db import log_event, PROM_SESSION_GAUGE
from app.fake_shell import FakeShell
from app.utils import now_iso, log, sanitize_input, EventType, UNKNOWN, SupportedProtocols, to_json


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
        # Set on a channel that was opened to run one command instead of a shell.
        self._exec_command = None
        # Set by exit: this channel runs nothing more.
        self._exited = False
        self.auth_manager = auth_manager
        self._process_lock = asyncio.Lock()

    def connection_made(self, chan):
        self._chan = chan
        PROM_SESSION_GAUGE.labels(protocol=SupportedProtocols.SSH.value).inc()
        log.info("[SSH] Session channel opened")

    def notify_timeout(self):
        # Only an interactive shell is told, as the output of a command must stay clean.
        if self.shell and self._exec_command is None:
            self._write("\r\nSession timed out. Closing connection.\r\n")

    def data_received(self, data, datatype):
        if self.server.closing:
            return
        self.server.touch()
        # Input to a single command is not more commands, and after exit there is no shell to take any.
        if self._exec_command is not None or self._exited:
            return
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
            log.warning("[SSH] Too much unprocessed input from %s, closing", self.server.peer_info["ip"])
            self.server.disconnect()
            # What has arrived is still recorded, including a last line that never ended.
            self._buffer += "\n"
        if "\n" in self._buffer:
            self._start_task(self._process_buffer())

    def _start_task(self, coroutine):
        task = asyncio.create_task(coroutine)
        task.add_done_callback(
            lambda t: log.error(f"Buffer error: {t.exception()}")
            if t.exception() else None
        )

    async def _run_exec(self, command: str):
        # Each line is a command, with the same limits as a typed one.
        for raw_line in command.split("\n"):
            if self.server.finished or self._exited:
                break
            await self._handle_line(raw_line)
        self._exit_channel()

    def _exit_channel(self):
        """Send the shell's exit status and close this channel. The connection stays open."""
        if self._chan and not self._chan.is_closing() and not self.server.closing:
            self._chan.exit(self.shell.status)

    async def _process_buffer(self):
        async with self._process_lock:
            if "\n" in self._buffer:
                lines = self._buffer.split("\n")
                self._buffer = lines.pop()
                for raw_line in lines:
                    if self.server.finished or self._exited:
                        break
                    await self._handle_line(raw_line)

    async def _handle_line(self, raw_line: str):
        line = sanitize_input(raw_line.strip().replace("\r", ""), MAX_COMMAND_LENGTH)
        if not line:
            self._write(self._prompt)
            # Nothing else here waits, so a run of blank lines would hold up every other client.
            await asyncio.sleep(0)
            return

        self.server.command_count += 1
        log.info(f"[SSH] Command received (len={len(line)} count={self.server.command_count})")

        if self.server.command_count > MAX_COMMANDS_PER_SESSION:
            self._write("\r\nSession command limit reached. Goodbye.\r\n")
            self.server.finish()
            self._chan = None
            return

        if self.shell:
            await self._handle_shell_command(line)
        else:
            log.error(f"[SSH] Should never happen. FakeShell was not created.")

    async def _log_command(self, line: str):
        # Kept from the start of the connection: asyncssh no longer knows the address once it is closed.
        peer = self.server.peer_info
        verdict = classify_command(line)
        await log_event(
            timestamp=now_iso(),
            src_ip=peer["ip"],
            src_port=peer["src_port"],
            dst_port=peer["dst_port"],
            protocol=SupportedProtocols.SSH,
            event_type=EventType.COMMAND,
            raw=line,
            parsed=to_json({"cmd": line}),
            classification=verdict.classification,
            confidence=1.0,
            details=to_json(verdict.details()),
            headers="{}",
        )

    async def _handle_shell_command(self, line: str):
        await self._log_command(line)

        res = self.shell.handle_line(line)
        # On a dropped connection the shell is only consulted to notice exit.

        if res == "__EXIT__":
            self._exited = True
            # A single command ends without a word, and _run_exec closes its channel.
            if self._exec_command is None:
                self._write("\r\nlogout\r\n")
                self._exit_channel()
            return

        if res:
            self._write(res)
        if self._exec_command is None:
            self._prompt = self.shell.get_prompt()
            self._write(self._prompt)

    def _write(self, text: str):
        # Nothing follows a disconnect, even from a command that was still being logged.
        if self._chan and not self._chan.is_closing() and not self.server.closing:
            # As from a real server, a client without a terminal gets bare newlines. With one,
            # asyncssh adds the carriage returns itself, unless the terminal type is empty.
            text = text.replace("\r\n", "\n")
            if self._chan.get_terminal_type() == "":
                text = text.replace("\n", "\r\n")
            self._chan.write(text)
            self.server.check_unsent_output()

    def unsent_output(self) -> int:
        return self._chan.get_write_buffer_size() if self._chan else 0

    def _create_shell(self):
        """Give this channel a fake shell, if the client may have one."""
        # A client can ask again on a channel that already has one.
        if self.shell:
            return False

        ip = self.server.peer_info["ip"]
        username = self.conn.get_extra_info("username") or UNKNOWN

        if not self.auth_manager.is_granted(ip):
            self._write("\r\nLogin incorrect\r\n")
            return False

        self.shell = FakeShell(log, username=username)
        return True

    def exec_requested(self, command):
        if not self._create_shell():
            return False
        log.info("[SSH] Exec requested (len=%d)", len(command))
        self._exec_command = command
        return True

    def shell_requested(self):
        return self._create_shell()

    def session_started(self):
        # Output and exit status may only follow the reply that accepts the request. asyncssh also
        # converts newlines for a terminal from here on only.
        if self._exec_command is not None:
            self._start_task(self._run_exec(self._exec_command))
            return

        self._prompt = self.shell.get_prompt()
        banner = (
            "\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n"
        )
        self._write(banner)
        self._write(self._prompt)

    def eof_received(self):
        log.info("[SSH] EOF received")
        return True

    def connection_lost(self, exc):
        log.info("[SSH] Session closed")
        self.server.sessions.discard(self)
        PROM_SESSION_GAUGE.labels(protocol=SupportedProtocols.SSH.value).dec()