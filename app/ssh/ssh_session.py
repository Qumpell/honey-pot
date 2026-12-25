import asyncio

import asyncssh

from app.db import PROM_SESSION_GAUGE
from app.session import Outcome, WELCOME_BANNER
from app.utils import log, UNKNOWN, SupportedProtocols


# Characters received but not yet processed, above which the connection is closed.
MAX_PENDING_INPUT = 64 * 1024


class HoneySSHSession(asyncssh.SSHServerSession):
    def __init__(self, conn, server):
        self.conn = conn
        self.server = server
        self._chan = None
        self._buffer = ""
        self.shell = None
        self._prompt = ""
        # Set on a channel that was opened to run one command instead of a shell.
        self._exec_command = None
        # Set by exit: this channel runs nothing more.
        self._exited = False
        # Set by the end of the input, or Ctrl-D: nothing more is taken.
        self._input_ended = False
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
        if self._exec_command is not None or self._exited or self._input_ended:
            return
        self._buffer += data
        if len(self._buffer) > MAX_PENDING_INPUT:
            log.warning("[SSH] Too much unprocessed input from %s, closing", self.server.client.peer.ip)
            self.server.disconnect()
            # What has arrived is still recorded, including a last line that never ended.
            self._buffer += "\n"
        if "\n" in self._buffer:
            self.server.run_input_task(self._process_buffer())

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

    def _end_input(self, farewell: str = ""):
        """Log out once what has arrived has been run."""
        # A single command takes no input, and closes its channel itself.
        if not self.shell or self._exec_command is not None or self._input_ended:
            return
        self._input_ended = True
        self.server.run_input_task(self._finish_shell(farewell))

    async def _finish_shell(self, farewell: str):
        # A shell also runs a last line that has no newline.
        if self._buffer and not self._buffer.endswith("\n"):
            self._buffer += "\n"
        await self._process_buffer()
        # exit and the command limit have closed the channel already.
        if not self._exited and not self.server.finished:
            self._write(farewell)
            self._exit_channel()

    async def _handle_line(self, raw_line: str):
        if not self.shell:
            log.error("[SSH] Should never happen. FakeShell was not created.")
            return

        result = await self.server.client.run_command(self.shell, raw_line)

        if result.outcome is Outcome.BLANK:
            self._write(self._prompt)
            # Nothing else here waits, so a run of blank lines would hold up every other client.
            await asyncio.sleep(0)
        elif result.outcome is Outcome.LIMIT:
            self._write("\r\nSession command limit reached. Goodbye.\r\n")
            self.server.finish()
            self._chan = None
        elif result.outcome is Outcome.EXIT:
            self._exited = True
            # A single command ends without a word, and _run_exec closes its channel.
            if self._exec_command is None:
                self._write("\r\nlogout\r\n")
                self._exit_channel()
        else:
            if result.output:
                self._write(result.output)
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

        username = self.conn.get_extra_info("username") or UNKNOWN

        self.shell = self.server.client.open_shell(username)
        if not self.shell:
            self._write("\r\nLogin incorrect\r\n")
            return False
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
            self.server.run_input_task(self._run_exec(self._exec_command))
            return

        self._prompt = self.shell.get_prompt()
        self._write(WELCOME_BANNER)
        self._write(self._prompt)
        # With a terminal asyncssh edits the line, and it does nothing about Ctrl-C by itself.
        if self._chan.get_terminal_type():
            self._chan.register_key("\x03", self._interrupt)

    def _interrupt(self, line: str, pos: int):
        """Ctrl-C: drop the line being typed, but leave it on the screen, as a shell does."""
        if not self._chan or self._exited or self.server.closing:
            return line, pos
        self.server.touch()
        self._chan.clear_input()
        self._write(f"{line}^C\r\n{self._prompt}")
        return "", 0

    def eof_received(self):
        log.info("[SSH] EOF received")
        self._end_input()
        # Kept open for the output of what is still being run.
        return True

    def soft_eof_received(self):
        """Ctrl-D on an empty line of a terminal."""
        self.server.touch()
        self._end_input("logout\r\n")

    def connection_lost(self, exc):
        log.info("[SSH] Session closed")
        self.server.sessions.discard(self)
        PROM_SESSION_GAUGE.labels(protocol=SupportedProtocols.SSH.value).dec()