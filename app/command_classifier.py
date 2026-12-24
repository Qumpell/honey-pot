"""Tag a command line with what it tries to do. The line is only read, never run."""
import re
from dataclasses import dataclass, field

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
# A word keeps its quotes here. A quote that is never closed matches on its own.
_TOKEN_RE = re.compile(
    r"""(?P<punct>[;|&()<>`]+)"""
    r"""|(?P<word>(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.?|[^\s;|&()<>`'"\\])+)"""
    r"""|(?P<quote>['"])"""
)
_PLAIN_TOKEN_RE = re.compile(r"(?P<punct>[;|&()<>`]+)|(?P<word>[^\s;|&()<>`]+)")
_QUOTING_RE = re.compile(r"""'([^']*)'|"((?:\\.|[^"\\])*)"|\\(.)""")
# $(...) and `...`, with one level of parentheses inside.
_SUBSTITUTION_RE = re.compile(r"\$\(((?:[^()]|\([^()]*\))*)\)|`([^`]*)`")
# A program name with one of these is only known once the shell has run: variables, $(...) and wildcards.
_HIDDEN_NAME_CHARS = "$*?"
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


@dataclass
class _Command:
    piped: bool = False  # the previous command is piped into this one
    words: list[str] = field(default_factory=list)
    spans: list[tuple[int, int]] = field(default_factory=list)  # where each word is in the line
    redirects: list[str] = field(default_factory=list)
    substitutions: list[str] = field(default_factory=list)  # commands inside double quotes
    here_text: str | None = None  # given to standard input with << or <<<
    writes: bool = False  # output is redirected
    hidden: bool = False  # the program is whatever a backtick substitution prints


def classify_command(line: str) -> CommandVerdict:
    found = _scan(line, 0)
    tags = tuple(tag for tag in _SEVERITIES if tag in found)
    return CommandVerdict(tags or (Classification.COMMAND_EXEC,))


def _scan(line: str, depth: int) -> set[Classification]:
    commands, comment_start = _split_commands(line)
    found: set[Classification] = set()
    unused = [(comment_start, len(line))]  # parts of the line that have no effect
    printed = ""  # what the previous command writes, in case it is piped into a shell

    for command, following in zip(commands, commands[1:] + [_Command()]):
        if command.hidden:
            found.add(Classification.CRITICAL_ACTIVITY)
        scripts = list(command.substitutions)
        fed = command.piped or command.here_text is not None
        output = ""
        chain = list(_command_chain(command.words))

        for position, (program, args) in enumerate(chain):
            name = _basename(program)
            last = position == len(chain) - 1
            if name in ("echo", "printf"):
                output = " ".join(_skip_options(args, set()))

            # What is only printed or searched for, and goes nowhere, is not something the command does.
            if last and not (following.piped or command.writes):
                text = _text_arguments(name, args)
                offset = len(command.words) - len(args)
                unused += [command.spans[offset + index] for index in text]
                args = [arg for index, arg in enumerate(args) if index not in text]

            # A wrapper's arguments are the next command in the chain, apart from what find searches.
            files = command.redirects + (args if last or name == "find" else [])
            found |= _tag_command(name, args, files)
            if any(char in program for char in _HIDDEN_NAME_CHARS):
                found.add(Classification.CRITICAL_ACTIVITY)

            scripts.append(_nested_script(name, args))
            if fed and _runs_standard_input(name, args):
                found.add(Classification.CRITICAL_ACTIVITY)
                if name in _SHELLS:
                    scripts.append(printed if command.here_text is None else command.here_text)

        if depth < _MAX_NESTING:
            for script in filter(None, scripts):
                found |= _scan(script, depth + 1)
        printed = output

    # These mean the same wherever they take effect.
    effective = _blank(line, unused)
    lowered = effective.lower()
    if any(prefix in lowered for prefix in _URL_PREFIXES):
        found.add(Classification.MALWARE_DOWNLOAD)
    if any(marker in lowered for marker in _MINER_MARKERS):
        found.add(Classification.CRITICAL_ACTIVITY)
    if find_command_exploit(effective):
        found.add(Classification.EXPLOIT_ATTEMPT)
    return found


def _blank(line: str, spans: list[tuple[int, int]]) -> str:
    chars = list(line)
    for start, end in spans:
        chars[start:end] = " " * (end - start)
    return "".join(chars)


def _tokenize(line: str) -> tuple[list[re.Match], int]:
    """Return the tokens of the line and where its comment starts."""
    tokens: list[re.Match] = []
    for token in _TOKEN_RE.finditer(line):
        if token.lastgroup == "quote":
            # An unclosed quote: split without regard to quoting.
            return list(_PLAIN_TOKEN_RE.finditer(line)), len(line)
        if token.lastgroup == "word" and token.group().startswith("#"):
            return tokens, token.start()
        tokens.append(token)
    return tokens, len(line)


def _unquote(word: str) -> tuple[str, list[str]]:
    """Return the word as the program receives it, and the commands substituted inside double quotes."""
    substitutions: list[str] = []

    def plain(match: re.Match) -> str:
        single, double, escaped = match.groups()
        if double is None:
            return escaped if single is None else single
        unescaped = re.sub(r"\\.", "", double)
        substitutions.extend(first or second for first, second in _SUBSTITUTION_RE.findall(unescaped))
        return re.sub(r"""\\(["\\$`])""", r"\1", double)

    return _QUOTING_RE.sub(plain, word), substitutions


def split_chain(line: str) -> list[str]:
    """The commands of a chain one by one, split at ";", "&&", "||" and "&". A pipeline stays whole.

    Words keep their quotes and redirects. The spacing between them and any comment are dropped.
    """
    commands: list[str] = []
    words: list[str] = []
    for token in _tokenize(line)[0]:
        text = token.group()
        if token.lastgroup == "punct" and (";" in text or "&&" in text or "||" in text or text == "&"):
            commands.append(" ".join(words))
            words = []
        else:
            words.append(text)
    commands.append(" ".join(words))
    return [command for command in commands if command]


def _split_commands(line: str) -> tuple[list[_Command], int]:
    """Split chains, pipes and substitutions, keeping quoted text whole."""
    tokens, comment_start = _tokenize(line)
    commands = [_Command()]
    redirect = ""
    backticks = 0
    for token in tokens:
        command = commands[-1]
        text = token.group()
        if token.lastgroup == "punct":
            # ">&" and "&>" redirect; any other run of punctuation starts a new command.
            if ("<" in text or ">" in text) and not any(char in ";(`" for char in text):
                redirect = text
                command.writes = command.writes or ">" in text
                continue
            redirect = ""
            if "`" in text:
                if backticks % 2 == 0 and (not command.words or any(char in ";|&(" for char in text)):
                    command.hidden = True
                backticks += text.count("`")
            piped = text == "|&" or (text.endswith("|") and not text.endswith("||"))
            commands.append(_Command(piped=piped))
            continue

        word, substitutions = _unquote(text)
        command.substitutions += substitutions
        if redirect.startswith("<<"):
            command.here_text = word if redirect == "<<<" else ""
        elif redirect:
            command.redirects.append(word)
        else:
            command.words.append(word)
            command.spans.append(token.span())
        redirect = ""
    return commands, comment_start


def _basename(word: str) -> str:
    return word.rstrip("/").rsplit("/", 1)[-1].lower()


def _command_chain(words: list[str]):
    """Yield (program, arguments) for a command and for each command it is asked to run."""
    while words:
        if words[0] in _KEYWORDS or _ASSIGNMENT_RE.match(words[0]):
            words = words[1:]
            continue

        name, args = _basename(words[0]), words[1:]
        yield words[0], args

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


def _runs_standard_input(name: str, args: list[str]) -> bool:
    """Whether a shell or interpreter started like this takes its program from standard input."""
    if name in _SHELLS:
        if "-s" in args:
            return True
    elif not _INTERPRETER_RE.fullmatch(name):
        return False
    # A script file, or code given with -c, -e or -m, would be an argument that is not an option.
    return all(arg.startswith("-") for arg in args)


def _text_arguments(name: str, args: list[str]) -> set[int]:
    """Positions of the arguments that are text to print or to search for."""
    if name in ("echo", "printf"):
        return set(range(len(args)))
    if name not in ("grep", "egrep", "fgrep") or any(_takes_next(arg, {"-f"}) for arg in args):
        return set()
    patterns = {index + 1 for index, arg in enumerate(args[:-1]) if _takes_next(arg, {"-e"})}
    if patterns:
        return patterns
    first = len(args) - len(_skip_options(args, {"-m", "-A", "-B", "-C", "-d", "-D"}))
    return {first} if first < len(args) else set()


def _tag_command(name: str, args: list[str], files: list[str]) -> set[Classification]:
    found = set()
    if name in _DOWNLOADERS:
        found.add(Classification.MALWARE_DOWNLOAD)
    if name in _RECON_COMMANDS or any(file in word for word in files for file in _RECON_FILES):
        found.add(Classification.RECONNAISSANCE)
    if name == "busybox" and not (args and _basename(args[0]) in _BUSYBOX_APPLETS):
        found.add(Classification.RECONNAISSANCE)
    if _is_critical(name, args, files):
        found.add(Classification.CRITICAL_ACTIVITY)
    return found


def _is_critical(name: str, args: list[str], files: list[str]) -> bool:
    if name == "nohup" or any("/dev/tcp/" in word for word in files):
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
