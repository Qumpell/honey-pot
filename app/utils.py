import asyncio
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from app.config import ASYNCSSH_LOG_LEVEL, LOG_LEVEL

# Seconds that shutdown waits for tasks that may still be storing events.
SHUTDOWN_GRACE = 2


class EventType(Enum):
    AUTH_ATTEMPT = "auth_attempt"
    AUTH_ATTEMPT_PUBKEY = "auth_attempt_pubkey"
    AUTH_GRANTED = "auth_granted"
    AUTH_GRANTED_PUBKEY = "auth_granted_pubkey"
    COMMAND = "command"
    CONNECTION_CLOSED = "connection_lost"


class Classification(Enum):
    PASSWORD_GUESS = "password_guess"
    PUBKEY_GUESS = "pubkey_guess"
    HONEYPOT_GRANT = "honeypot_grant"
    COMMAND_EXEC = "command_exec"
    SCANNING = "scanning"
    EXPLOIT_ATTEMPT = "exploit_attempt"
    BOT_HARVESTING = "bot_harvesting"
    USERNAME_SWEEP = "username_sweep"
    MALWARE_DOWNLOAD = "malware_download"
    RECONNAISSANCE = "reconnaissance"
    CRITICAL_ACTIVITY = "critical_activity"
    UNKNOWN = "unknown"


class SupportedProtocols(Enum):
    SSH = "ssh"
    TELNET = "telnet"


UNKNOWN = "unknown"


@dataclass(frozen=True, kw_only=True)
class Event:
    """One row of the logs table, as it is handed down to the database."""
    timestamp: str
    src_ip: str
    src_port: int
    dst_port: int
    protocol: SupportedProtocols
    event_type: EventType
    raw: str
    parsed: str = ""
    classification: Classification = Classification.UNKNOWN
    confidence: float = 0.0
    details: str = "{}"
    headers: str = "{}"
    # The connection the event belongs to. None for a row that covers more than one.
    session_id: str | None = None


_ANSI_ESCAPE_RE = re.compile(
    r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])'
)


def _escape_unprintable(text: str) -> str:
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


class _EscapingFormatter(logging.Formatter):
    """Messages carry attacker text, which AsyncSSH logs as received. It must not forge log lines."""

    def formatMessage(self, record):
        record.message = _escape_unprintable(record.message)
        return super().formatMessage(record)

    def formatException(self, ei):
        # An exception may quote the attacker too, so no line of a traceback may start like a record.
        lines = super().formatException(ei).splitlines()
        return "\n".join("    " + _escape_unprintable(line) for line in lines)


def setup_logging() -> logging.Logger:
    handler = logging.StreamHandler()
    handler.setFormatter(_EscapingFormatter('[%(asctime)s] [%(levelname)s] %(message)s'))
    logging.basicConfig(level=LOG_LEVEL, handlers=[handler])
    logging.getLogger("asyncssh").setLevel(ASYNCSSH_LOG_LEVEL)
    return logging.getLogger("honeypot")


log = setup_logging()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_blank(s: str) -> bool:
    return s is None or s.strip() == ""


def to_json(data):
    try:
        return json.dumps(data, ensure_ascii=False)
    except (TypeError, ValueError):
        log.error("Should never happen. Failed to convert {} to JSON".format(data))
        return "{}"


def sanitize_input(value: str, max_len: int = 1024) -> str:
    value = normalize_str(value)
    value = value[:max_len]
    value = value.replace('\x00', '')
    value = _ANSI_ESCAPE_RE.sub("", value)
    return "".join(c if c.isprintable() else " " for c in value)


def normalize_str(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def hash_secret(value: str) -> str:
    if not value:
        return UNKNOWN
    return hashlib.blake2b(
        value.encode("utf-8", errors="ignore"),
        digest_size=16
    ).hexdigest()


def sanitize_identity(value: str, max_len=64) -> str:
    if not value:
        return UNKNOWN
    value = value[:max_len]
    value = value.replace("\x00", "")
    return "".join(c if c.isprintable() else "_" for c in value)


# Real injection structure only: ordinary passwords are full of ";", "--" and words like "union".
# These run on passwords of any length, so no two parts of a pattern may be able to match the same text in
# many ways. A comment ends at its first "*/" and is searched only so far.
_SQL_GAP = r"(?:\s|\+|/\*(?:[^*]|\*(?!/)){0,64}\*/)+"
_EXPLOIT_PATTERNS = (
    ("log4shell", r"\$\{(jndi|ctx):"),
    ("sql_injection", rf"\bunion\b{_SQL_GAP}(?:all{_SQL_GAP})?select\b|\bor\s+(\d+)\s*=\s*\1\b"),
    ("web_shell", r"(<\?php|base64_decode|eval\(|passthru|shell_exec)"),
    ("binary_payload", r"(\\x[0-9a-f]{2}){4,}"),
)
# Not applied to commands, where quoted arguments and system paths are normal.
_LOGIN_ONLY_PATTERNS = (
    # ' or '1'='1
    ("sql_injection", r"""['"][\s)]*\b(?:or|and)\b[\s(]*(?:(?:['"]\w*['"]?|\w+['"]?)\s*)?="""),
    # ' or true
    ("sql_injection", r"""['"][\s)]*\bor\s+true\b"""),
    # admin'--
    ("sql_injection", r"""['"][\s)]*(?:--(?:\s|$)|#\s*$)"""),
    ("sql_injection", r"(?:\b(?:or|and)|;\s*select)\s+(?:pg_)?sleep\s*\("),
    # '; drop table
    ("sql_injection",
     r"""['";]\s*(?:drop\s+(?:table|database)\b|delete\s+from\b|insert\s+into\b|waitfor\s+delay\b|exec\s+xp_)"""),
    ("path_traversal", r"(\.\./|\.\.\\|/etc/passwd|/windows/system32)"),
)

# How much of a username or password is searched. SSH clients may send far more.
_MAX_CLASSIFIED_LOGIN = 255


def _find_pattern(patterns, *values: str) -> str | None:
    for name, pattern in patterns:
        if any(re.search(pattern, value, re.IGNORECASE) for value in values):
            return name
    return None


def find_command_exploit(line: str) -> str | None:
    return _find_pattern(_EXPLOIT_PATTERNS, line)


def _is_exploit_login(username: str, *secrets: str) -> bool:
    values = [value[:_MAX_CLASSIFIED_LOGIN] for value in (username, *secrets)]
    name = _find_pattern(_EXPLOIT_PATTERNS + _LOGIN_ONLY_PATTERNS, *values)
    if name:
        log.warning("[ALARM] Detect %s in auth attempt from %r", name, sanitize_identity(username))
    return name is not None


def classify_attempt(username, password, start_time, username_sweep) -> Classification:
    duration = time.time() - start_time

    if _is_exploit_login(username or "", password or ""):
        return Classification.EXPLOIT_ATTEMPT

    if username_sweep:
        return Classification.USERNAME_SWEEP

    if duration < 0.5:
        return Classification.BOT_HARVESTING

    return Classification.PASSWORD_GUESS


def classify_pubkey_attempt(username, username_sweep) -> Classification:
    if _is_exploit_login(username or ""):
        return Classification.EXPLOIT_ATTEMPT

    if username_sweep:
        return Classification.USERNAME_SWEEP

    return Classification.PUBKEY_GUESS


async def finish_or_cancel(tasks: set[asyncio.Task]):
    """Wait for tasks and cancel those still running after SHUTDOWN_GRACE.

    One that outlived the database could not store its event.
    """
    if not tasks:
        return
    _, running = await asyncio.wait(tasks, timeout=SHUTDOWN_GRACE)
    if running:
        log.warning("[SHUTDOWN] Cancelling %d tasks that did not finish in time", len(running))
        for task in running:
            task.cancel()
        await asyncio.wait(running)
