"""The console log, set up as the application sets it up."""
import subprocess
import sys
from pathlib import Path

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
