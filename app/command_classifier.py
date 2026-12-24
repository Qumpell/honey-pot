"""Tag a command line with what it tries to do. The line is only read, never run."""
import re
import shlex
from dataclasses import dataclass

from app.utils import Classification, find_command_exploit

# Most severe first.
_SEVERITIES = {
    Classification.CRITICAL_ACTIVITY: "critical",
    Classification.MALWARE_DOWNLOAD: "high",
    Classification.EXPLOIT_ATTEMPT: "medium",
    Classification.RECONNAISSANCE: "low",
    Classification.COMMAND_EXEC: "info",
}

_DOWNLOADERS = {"wget", "curl", "tftp", "ftp", "ftpget", "scp", "sftp"}
_URL_PREFIXES = ("http://", "https://", "ftp://")
_RECON_COMMANDS = {"uname", "id", "whoami", "ifconfig", "ip", "df", "free", "lsb_release", "netstat", "ps"}
_RECON_FILES = ("/etc/shadow", "/etc/passwd", "/etc/issue", "/proc/cpuinfo", "/proc/mounts")
_MINER_MARKERS = ("mine.sh", "cryptonight", "xmrig")

_SHELLS = {"sh", "bash", "ash", "dash", "zsh", "ksh"}
_INTERPRETER_RE = re.compile(r"(python|perl|php)[\d.]*")
# +x in any spelling, or a mode that lets everyone run the file.
_EXECUTABLE_MODE_RE = re.compile(r"[ugoa]*\+[rwst]*x[rwxst]*|0?(777|755)")
_NETCAT_RUN_FLAG_RE = re.compile(r"-[a-zA-Z]*[ec]")

# Commands that run the command in their arguments, with those of their options that take a value.
_WRAPPERS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k"},
    "xargs": {"-n", "-I", "-P", "-L", "-d", "-E", "-s"},
    "watch": {"-n"},
    "flock": {"-w", "-E"},
    "chroot": set(),
    "nohup": set(),
    "setsid": set(),
    "time": set(),
    "exec": set(),
    "command": set(),
}
# Wrappers with an argument of their own ahead of the command: a duration, a lock file, a directory.
_TAKES_ARGUMENT = {"timeout", "flock", "chroot"}
# BusyBox runs these. Any other name is how bots such as Mirai check what kind of shell they are in.
_BUSYBOX_APPLETS = _SHELLS | _DOWNLOADERS | _RECON_COMMANDS | set(_WRAPPERS) | {
    "awk", "base64", "cat", "cd", "chmod", "cp", "crontab", "cut", "dd", "echo", "find", "ftpput", "grep",
    "halt", "head", "hexdump", "hostname", "iptables", "kill", "killall", "ln", "ls", "md5sum", "mkdir",
    "mount", "mv", "nc", "od", "pidof", "ping", "pkill", "poweroff", "printf", "reboot", "rm", "sed",
    "sleep", "sort", "tail", "telnet", "test", "top", "touch", "tr", "umount", "uniq", "vi", "wc", "which",
}

_KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}"}
_ASSIGNMENT_RE = re.compile(r"[A-Za-z_]\w*=")
_PUNCTUATION = ";|&()<>`"
# How deep "sh -c" and eval are followed. Each level is another pass over attacker input.
_MAX_NESTING = 4


@dataclass(frozen=True)
class CommandVerdict:
    tags: tuple[Classification, ...]  # most severe first, never empty

    @property
    def classification(self) -> Classification:
        return self.tags[0]

    @property
    def severity(self) -> str:
        return _SEVERITIES[self.classification]

    def details(self) -> dict:
        return {"severity": self.severity, "tags": [tag.value for tag in self.tags]}


def classify_command(line: str) -> CommandVerdict:
    lowered = line.lower()
    found = _tag_commands(line, 0)

    # These mean the same wherever they appear in the line.
    if any(prefix in lowered for prefix in _URL_PREFIXES):
        found.add(Classification.MALWARE_DOWNLOAD)
    if any(marker in lowered for marker in _MINER_MARKERS):
        found.add(Classification.CRITICAL_ACTIVITY)
    if find_command_exploit(line):
        found.add(Classification.EXPLOIT_ATTEMPT)

    tags = tuple(tag for tag in _SEVERITIES if tag in found)
    return CommandVerdict(tags or (Classification.COMMAND_EXEC,))


def _tag_commands(line: str, depth: int) -> set[Classification]:
    found: set[Classification] = set()
    printed = ""  # what the previous command writes, in case it is piped into a shell
    for words, redirects, piped in _split_commands(line):
        output = ""
        for name, args in _command_chain(words):
            found |= _tag_command(name, args, redirects)
            script = _nested_script(name, args)
            if piped and name in _SHELLS and all(arg.startswith("-") for arg in args):
                script = printed
            if script and depth < _MAX_NESTING:
                found |= _tag_commands(script, depth + 1)
            if name in ("echo", "printf"):
                output = " ".join(_skip_options(args, set()))
        printed = output
    return found


def _split_commands(line: str) -> list[tuple[list[str], list[str], bool]]:
    """Split chains, pipes and substitutions, keeping quoted text whole.

    Each command is (words, redirect targets, whether the previous command is piped into it).
    """
    lexer = shlex.shlex(line, posix=True, punctuation_chars=_PUNCTUATION)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        # An unclosed quote: split without regard to quoting.
        tokens = re.findall(r"[;|&()<>`]+|[^\s;|&()<>`]+", line)

    commands: list[tuple[list[str], list[str], bool]] = [([], [], False)]
    redirected = False
    for token in tokens:
        words, redirects, _ = commands[-1]
        if token and all(char in _PUNCTUATION for char in token):
            # ">&" and "&>" redirect; any other run of punctuation starts a new command.
            redirected = ("<" in token or ">" in token) and not any(char in ";(`" for char in token)
            if not redirected:
                commands.append(([], [], token in ("|", "|&")))
        else:
            (redirects if redirected else words).append(token)
            redirected = False
    return commands


def _basename(word: str) -> str:
    return word.rstrip("/").rsplit("/", 1)[-1].lower()


def _command_chain(words: list[str]):
    """Yield (name, arguments) for a command and for each command it is asked to run."""
    while words:
        if words[0] in _KEYWORDS or _ASSIGNMENT_RE.match(words[0]):
            words = words[1:]
            continue

        name, args = _basename(words[0]), words[1:]
        yield name, args

        if name == "command" and ("-v" in args or "-V" in args):
            return  # only looks the name up
        if name in _WRAPPERS:
            words = _skip_options(args, _WRAPPERS[name])
            if name in _TAKES_ARGUMENT:
                words = words[1:]
        elif name == "busybox" and args and _basename(args[0]) in _BUSYBOX_APPLETS:
            words = args
        elif name == "find":
            words = next((args[i + 1:] for i, arg in enumerate(args) if arg in ("-exec", "-execdir")), [])
        else:
            return


def _skip_options(args: list[str], with_value: set[str]) -> list[str]:
    index = 0
    while index < len(args) and args[index].startswith("-"):
        index += 2 if _takes_next(args[index], with_value) else 1
    return args[index:]


def _takes_next(option: str, with_value: set[str]) -> bool:
    """Whether the option's value is the next argument, as in "-u root" or "-iu root" but not "-uroot"."""
    if option.startswith("--"):
        return option in with_value
    for position, letter in enumerate(option[1:], start=1):
        if "-" + letter in with_value:
            return position == len(option) - 1
    return False


def _nested_script(name: str, args: list[str]) -> str:
    """The command line passed to another shell, if there is one."""
    if name == "eval":
        return " ".join(args)
    if name in _SHELLS or name == "su":
        for flag, script in zip(args, args[1:]):
            if re.fullmatch(r"-[a-z]*c", flag):
                return script
    return ""


def _tag_command(name: str, args: list[str], redirects: list[str]) -> set[Classification]:
    found = set()
    if name in _DOWNLOADERS:
        found.add(Classification.MALWARE_DOWNLOAD)
    if name in _RECON_COMMANDS or any(file in word for word in args + redirects for file in _RECON_FILES):
        found.add(Classification.RECONNAISSANCE)
    if name == "busybox" and not (args and _basename(args[0]) in _BUSYBOX_APPLETS):
        found.add(Classification.RECONNAISSANCE)
    if _is_critical(name, args, redirects):
        found.add(Classification.CRITICAL_ACTIVITY)
    return found


def _is_critical(name: str, args: list[str], redirects: list[str]) -> bool:
    if name == "nohup" or any("/dev/tcp/" in word for word in args + redirects):
        return True
    if name == "rm":
        return _is_destructive_rm(args)
    if name == "chmod":
        return any(_EXECUTABLE_MODE_RE.fullmatch(arg) for arg in args)
    if name in _SHELLS:
        return "-i" in args
    if name in ("nc", "ncat", "netcat"):
        return any(_NETCAT_RUN_FLAG_RE.fullmatch(arg) for arg in args)

    interpreter = _INTERPRETER_RE.fullmatch(name)
    if not interpreter:
        return False
    if interpreter[1] == "python":
        return any(part in arg.lower() for arg in args for part in ("socket", "http", "exec", "subprocess"))
    return ("-e" if interpreter[1] == "perl" else "-r") in args


def _is_destructive_rm(args: list[str]) -> bool:
    flags = [arg for arg in args if arg.startswith("-")]
    targets = [arg for arg in args if not arg.startswith("-")]
    letters = "".join(flag[1:] for flag in flags if not flag.startswith("--")).lower()
    recursive = "r" in letters or "--recursive" in flags
    force = "f" in letters or "--force" in flags
    if recursive and (force or any(target.startswith("/") for target in targets)):
        return True
    return force and any("/" in target for target in targets)
