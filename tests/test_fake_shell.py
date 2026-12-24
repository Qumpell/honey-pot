import pytest

from app.fake_shell import FakeShell
from app.utils import log


@pytest.fixture
def shell():
    return FakeShell(log, username="admin")


def test_starts_in_the_home_directory(shell):
    assert shell.handle_line("pwd") == "/home/admin\n"
    assert shell.handle_line("whoami") == "admin\n"
    assert "admin@ubuntu" in shell.get_prompt()
    assert "~" in shell.get_prompt()


def test_cd_changes_the_directory_and_prompt(shell):
    assert shell.handle_line("cd /etc") == ""
    assert shell.handle_line("pwd") == "/etc\n"
    assert "/etc" in shell.get_prompt()

    assert shell.handle_line("cd ..") == ""
    assert shell.handle_line("pwd") == "/\n"

    assert shell.handle_line("cd") == ""
    assert shell.handle_line("pwd") == "/home/admin\n"


def test_cd_to_a_missing_directory_fails(shell):
    assert shell.handle_line("cd /nope") == "bash: cd: /nope: No such file or directory\n"
    assert shell.handle_line("pwd") == "/home/admin\n"


@pytest.mark.parametrize("path", [
    "/tmp", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/sbin", "/usr/share",
])
def test_cd_into_a_directory_that_ls_lists(shell, path):
    assert shell.handle_line(f"cd {path}") == ""
    assert shell.handle_line("pwd") == f"{path}\n"


def test_an_empty_directory_lists_nothing(shell):
    assert shell.handle_line("ls /tmp") == ""
    assert shell.handle_line("ls -l /tmp") == ""


def test_tmp_is_writable(shell):
    shell.handle_line("cd /tmp")

    assert shell.handle_line("mkdir work") == ""
    assert shell.handle_line("ls") == "work\n"


@pytest.mark.parametrize("command, status", [
    ("whoami", 0),
    ("cd /tmp", 0),
    ("frobnicate", 127),
    ("cd /nope", 1),
    ("cat nope", 1),
    ("cat /etc", 1),
    ("ls /nope", 2),
    ("mkdir", 1),
    ("mkdir /nope/work", 1),
    ("sudo", 1),
    ("sudo su", 1),
])
def test_status_of_the_last_command(shell, command, status):
    shell.handle_line(command)

    assert shell.status == status


@pytest.mark.parametrize("lines, status", [
    (["exit"], 0),
    (["frobnicate", "exit"], 127),
    (["exit 3"], 3),
    (["frobnicate", "exit 0"], 0),
    (["exit 256"], 0),
    (["exit nope"], 2),
    (["exit -1"], 255),
])
def test_exit_status(shell, lines, status):
    results = [shell.handle_line(line) for line in lines]

    assert results[-1] == "__EXIT__"
    assert shell.status == status


def test_ls_lists_a_directory(shell):
    assert "README.txt" in shell.handle_line("ls").split()
    assert {".", "..", ".ssh"} <= set(shell.handle_line("ls -a").split())
    assert "passwd" in shell.handle_line("ls /etc").split()
    assert shell.handle_line("ls /nope") == "ls: cannot access '/nope': No such file or directory\n"


def test_cat_reads_files_and_reports_errors(shell):
    assert shell.handle_line("cat /etc/hostname") == "ubuntu\n"
    assert "Ubuntu 22.04" in shell.handle_line("cat /etc/os-release")
    assert shell.handle_line("cat /etc") == "cat: /etc: Is a directory\n"
    assert shell.handle_line("cat nope") == "cat: nope: No such file or directory\n"


def test_mkdir_creates_a_directory(shell):
    assert shell.handle_line("mkdir work") == ""
    assert "work" in shell.handle_line("ls").split()
    assert shell.handle_line("cd work") == ""
    assert shell.handle_line("pwd") == "/home/admin/work\n"


def test_mkdir_reports_errors(shell):
    assert shell.handle_line("mkdir") == "mkdir: missing operand\n"
    assert shell.handle_line("mkdir /nope/work").endswith("No such file or directory\n")


def test_changes_stay_within_one_session(shell):
    shell.handle_line("mkdir work")

    other = FakeShell(log, username="admin")

    assert "work" not in other.handle_line("ls").split()


def test_uname(shell):
    assert shell.handle_line("uname") == "Linux\n"
    assert "x86_64" in shell.handle_line("uname -a")


def test_sudo_refuses(shell):
    assert "sorry, try again" in shell.handle_line("sudo su")


def test_history_lists_entered_commands(shell):
    shell.handle_line("pwd")

    assert shell.handle_line("history") == " 1  pwd\n 2  history\n"


def test_unknown_command(shell):
    assert shell.handle_line("frobnicate") == "bash: frobnicate: command not found\n"


def test_empty_line_prints_nothing(shell):
    assert shell.handle_line("   ") == ""


@pytest.mark.parametrize("command", ["exit", "logout", "quit"])
def test_exit_commands(shell, command):
    assert shell.handle_line(command) == "__EXIT__"
