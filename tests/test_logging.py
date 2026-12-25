"""The console log, set up as the application sets it up."""
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from app.limits import ConnectionLimiter
from app.session import Peer
from app.ssh.ssh_server import HoneySSHServer

ROOT = Path(__file__).resolve().parent.parent


def log_lines(script):
    """Run script in a new interpreter, as pytest adds log handlers of its own to this one."""
    done = subprocess.run([sys.executable, "-c", "import logging, app.utils\n" + script], cwd=ROOT,
                          capture_output=True, text=True, check=True, timeout=60)
    return done.stderr.splitlines()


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
