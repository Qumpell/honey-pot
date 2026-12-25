"""The console log, set up as the application sets it up."""
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.limits import ConnectionLimiter
from app.session import Peer
from app.ssh.ssh_server import HoneySSHServer
from app.startup import start_telnet_honeypot
from app.telnet.telnet_server import HoneyTelnetServer

ROOT = Path(__file__).resolve().parent.parent


def run_logging(script, **env):
    """Run script in a new interpreter, as pytest adds log handlers of its own to this one."""
    return subprocess.run([sys.executable, "-c", "import logging, app.utils\n" + script], cwd=ROOT,
                          env={**os.environ, **env}, capture_output=True, text=True, timeout=60)


def log_lines(script, **env):
    done = run_logging(script, **env)
    assert done.returncode == 0, done.stderr
    return done.stderr.splitlines()


# One SSH login and command over loopback. Nothing here logs, and asyncio, whose messages differ between
# platforms, is silenced, so every line is AsyncSSH's.
SSH_SESSION = """
import asyncio, asyncssh
logging.getLogger("asyncio").setLevel(logging.WARNING)

class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return False

async def main():
    server = await asyncssh.listen("127.0.0.1", 0, server_factory=Server,
                                   server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
                                   process_factory=lambda process: process.exit(0))
    async with asyncssh.connect("127.0.0.1", server.get_port(), username="admin", known_hosts=None,
                                client_keys=None, agent_path=None, config=None) as connection:
        await connection.run("whoami")
    server.close()
    await server.wait_closed()

asyncio.run(main())
"""


def test_asyncssh_is_quiet_by_default():
    assert log_lines(SSH_SESSION) == []


@pytest.mark.parametrize("level", ["DEBUG", "INFO"])
def test_the_application_level_does_not_turn_asyncssh_up(level):
    assert log_lines(SSH_SESSION, HP_LOG_LEVEL=level) == []


def test_asyncssh_debug_output_can_be_switched_on():
    lines = log_lines(SSH_SESSION, HP_ASYNCSSH_LOG_LEVEL="DEBUG")

    assert any("[DEBUG]" in line for line in lines)
    assert any("[INFO]" in line for line in lines)


@pytest.mark.parametrize(("env", "application", "ssh_library"), [
    ({}, "INFO", "WARNING"),
    ({"HP_LOG_LEVEL": "debug"}, "DEBUG", "WARNING"),
    ({"HP_LOG_LEVEL": "WARNING"}, "WARNING", "WARNING"),
    ({"HP_LOG_LEVEL": "ERROR"}, "ERROR", "ERROR"),
    ({"HP_LOG_LEVEL": "ERROR", "HP_ASYNCSSH_LOG_LEVEL": "info"}, "ERROR", "INFO"),
    ({"HP_LOG_LEVEL": "", "HP_ASYNCSSH_LOG_LEVEL": ""}, "INFO", "WARNING"),
])
def test_log_levels(env, application, ssh_library):
    lines = log_lines(
        "for name in ('honeypot', 'asyncssh'):\n"
        "    for level in (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR):\n"
        "        logging.getLogger(name).log(level, '%s %s', name, logging.getLevelName(level))\n",
        **env,
    )

    order = ["DEBUG", "INFO", "WARNING", "ERROR"]
    written = [line.split("] ", 2)[2] for line in lines]
    assert written == [f"{name} {level}"
                       for name, lowest in (("honeypot", application), ("asyncssh", ssh_library))
                       for level in order[order.index(lowest):]]


@pytest.mark.parametrize("name", ["HP_LOG_LEVEL", "HP_ASYNCSSH_LOG_LEVEL"])
def test_an_unknown_log_level_stops_startup(name):
    done = run_logging("", **{name: "verbose"})

    assert done.returncode != 0
    assert f"{name} ('verbose') must be one of" in done.stderr


def test_a_message_cannot_start_a_new_line():
    lines = log_lines(
        "for name in ('honeypot', 'asyncssh'):\n"
        "    logging.getLogger(name).warning('user %s', 'root\\r\\n[INFO] forged\\x1b[2J\\u2028x')\n"
    )

    assert len(lines) == 2
    assert all(line.endswith("user root\\r\\n[INFO] forged\\x1b[2J\\u2028x") for line in lines)


def test_no_line_of_a_traceback_looks_like_a_log_record():
    lines = log_lines(
        "try:\n"
        "    raise ValueError('bad\\n[INFO] forged\\x1b[2J')\n"
        "except ValueError:\n"
        "    logging.getLogger('honeypot').error('failed', exc_info=True)\n"
    )

    assert lines[0].endswith("failed")
    assert "    Traceback (most recent call last):" in lines
    assert "    [INFO] forged\\x1b[2J" in lines
    assert all(line.startswith("    ") for line in lines[1:])


@pytest.mark.parametrize("username", [
    # Looks like a login to the classifier, so that the alarm names it too.
    "x' or '1'='1",
    """x' or '1'="1" pass='<redacted>""",
])
async def test_a_username_cannot_close_its_quotes(ssh_service, caplog, username):
    caplog.set_level(logging.INFO, logger="honeypot")
    server = HoneySSHServer(service=ssh_service, limiter=ConnectionLimiter.from_config("SSH"))
    client = ssh_service.open(Peer("192.0.2.1", 40000, 2222))

    server.begin_auth(username)
    await client.password_attempt(username, "secret")
    await client.public_key_attempt(username, "SHA256:fingerprint")

    named = [message for message in caplog.messages if "x' or" in message or "x\\' or" in message]
    # begin_auth, then an alarm and an attempt line for each of the two logins.
    assert len(named) == 5
    assert all(repr(username) in message for message in named)


async def test_the_telnet_server_start_is_logged_once(telnet_service, caplog, monkeypatch):
    start = HoneyTelnetServer.start

    async def start_on_loopback(server, host, port):
        return await start(server, host="127.0.0.1", port=port)

    # start_telnet_honeypot listens on every interface, which a test must not do.
    monkeypatch.setattr(HoneyTelnetServer, "start", start_on_loopback)
    caplog.set_level(logging.INFO, logger="honeypot")

    server = await start_telnet_honeypot(telnet_service, ConnectionLimiter.from_config("TELNET"), port=0)
    await server.stop()

    assert len([message for message in caplog.messages if "Starting fake Telnet server" in message]) == 1
