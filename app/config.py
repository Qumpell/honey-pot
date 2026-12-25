import os

_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _log_level(name: str, default: str) -> str:
    value = os.environ.get(name) or default
    if value.upper() not in _LOG_LEVELS:
        raise ValueError(f"{name} ({value!r}) must be one of {', '.join(_LOG_LEVELS)}")
    return value.upper()


LOG_LEVEL = _log_level("HP_LOG_LEVEL", "INFO")
# AsyncSSH writes several lines for every connection, so unless it is set it stays at WARNING or above.
ASYNCSSH_LOG_LEVEL = _log_level("HP_ASYNCSSH_LOG_LEVEL",
                                max("WARNING", LOG_LEVEL, key=_LOG_LEVELS.index))


HOST_KEY_PATH = os.environ.get("HP_SSH_HOST_KEY", "data/ssh_host_key")
MAX_CONCURRENT_SESSIONS = int(os.environ.get("HP_MAX_CONNS", "50"))
# Per protocol, like HP_MAX_CONNS. 0 turns a per-IP limit off.
MAX_CONNS_PER_IP = int(os.environ.get("HP_MAX_CONNS_PER_IP", "10"))
if MAX_CONNS_PER_IP < 0:
    raise ValueError(f"HP_MAX_CONNS_PER_IP ({MAX_CONNS_PER_IP}) must not be negative")
CONN_RATE_MAX = int(os.environ.get("HP_CONN_RATE_MAX", "120"))
if CONN_RATE_MAX < 0:
    raise ValueError(f"HP_CONN_RATE_MAX ({CONN_RATE_MAX}) must not be negative")
CONN_RATE_WINDOW = int(os.environ.get("HP_CONN_RATE_WINDOW", "60"))
if CONN_RATE_WINDOW < 1:
    raise ValueError(f"HP_CONN_RATE_WINDOW ({CONN_RATE_WINDOW}) must be at least 1")
MAX_COMMANDS_PER_SESSION = int(os.environ.get("HP_MAX_CMDS", "50"))
HISTORY_LIMIT = int(os.environ.get("HP_HISTORY_LIMIT", "20"))
MAX_COMMAND_LENGTH = int(os.environ.get("HP_MAX_CMD_LEN", "256"))
SESSION_IDLE_TIMEOUT = int(os.environ.get("HP_SESSION_TIMEOUT", "300"))
MAX_SESSION_DURATION = int(os.environ.get("HP_MAX_SESSION_DURATION", "600"))
if MAX_SESSION_DURATION < 1:
    raise ValueError(f"HP_MAX_SESSION_DURATION ({MAX_SESSION_DURATION}) must be at least 1")
BRUTE_MIN = int(os.environ.get("HP_BRUTE_MIN", "3"))
BRUTE_MAX = int(os.environ.get("HP_BRUTE_MAX", "7"))
AUTH_RETENTION_PERIOD = int(os.environ.get("HP_AUTH_RETENTION", "3600"))
if BRUTE_MIN > BRUTE_MAX:
    raise ValueError(f"HP_BRUTE_MIN ({BRUTE_MIN}) must not be greater than HP_BRUTE_MAX ({BRUTE_MAX})")
MAX_TRACKED_IPS = int(os.environ.get("HP_MAX_TRACKED_IPS", "10000"))
if MAX_TRACKED_IPS < 1:
    raise ValueError(f"HP_MAX_TRACKED_IPS ({MAX_TRACKED_IPS}) must be at least 1")



def _at_least_one(name: str, default: int) -> int:
    value = int(os.environ.get(name, default))
    if value < 1:
        raise ValueError(f"{name} ({value}) must be at least 1")
    return value


# Detection over both protocols (app/detection.py): thresholds, and windows in seconds.
DETECT_BRUTE_ATTEMPTS = _at_least_one("HP_DETECT_BRUTE_ATTEMPTS", 5)
DETECT_BRUTE_WINDOW = _at_least_one("HP_DETECT_BRUTE_WINDOW", 60)
DETECT_SPRAY_USERS = _at_least_one("HP_DETECT_SPRAY_USERS", 5)
DETECT_SWEEP_USERS = _at_least_one("HP_DETECT_SWEEP_USERS", 4)
DETECT_DISTRIBUTED_IPS = _at_least_one("HP_DETECT_DISTRIBUTED_IPS", 5)
# The window of the three rules above.
DETECT_WINDOW = _at_least_one("HP_DETECT_WINDOW", 600)
DETECT_SEQUENCE_COMMANDS = _at_least_one("HP_DETECT_SEQUENCE_COMMANDS", 3)
DETECT_SEQUENCE_IPS = _at_least_one("HP_DETECT_SEQUENCE_IPS", 2)
DETECT_SEQUENCE_WINDOW = _at_least_one("HP_DETECT_SEQUENCE_WINDOW", 3600)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("HP_DB_PATH", os.path.join(BASE_DIR, "..", "data", "honeypot.db"))
# DB_PATH = os.environ.get("HP_DB_PATH", "/app/data/honeypot.db")
SCHEMA_FILE = os.path.join(os.path.dirname(__file__), "..", "schema.sql")