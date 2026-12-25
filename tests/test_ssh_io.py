"""What the SSH server accepts from a client and sends back, byte for byte."""
import asyncio
import re

import pytest

from tests.helpers import TIMEOUT, connect_ssh, logged_commands


@pytest.mark.parametrize("term_type", [None, "xterm"], ids=["no terminal", "terminal"])
async def test_bytes_that_are_not_utf8_do_not_drop_the_connection(start_server, database, term_type):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type=term_type, encoding=None)
        process.stdin.write(b"echo \xff\xfe hi\nwhoami\nexit\n")
        await asyncio.wait_for(process.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["echo \\xff\\xfe hi", "whoami", "exit"]


@pytest.mark.parametrize("options, line_end", [
    ({}, "\n"),
    ({"term_type": "xterm"}, "\r\n"),
    # A terminal whose type has no name.
    ({"request_pty": "force", "term_type": ""}, "\r\n"),
], ids=["no terminal", "terminal", "unnamed terminal"])
async def test_shell_line_endings(start_server, options, line_end):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(**options)

        async def read_to_prompt():
            return await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)

        output = await read_to_prompt()
        process.stdin.write("ls -a\n")
        output += await read_to_prompt()
        process.stdin.write("exit\n")
        output += await asyncio.wait_for(process.stdout.read(), TIMEOUT)

    assert "Welcome to Ubuntu" in output and "logout" in output
    assert set(re.findall(r"\r*\n", output)) == {line_end}


@pytest.mark.parametrize("command, status", [("exit", 0), ("logout", 0), ("exit 3", 3)])
async def test_exit_ends_the_shell_and_not_the_connection(start_server, database, command, status):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type="xterm")
        process.stdin.write(f"{command}\n")
        result = await asyncio.wait_for(process.wait(), TIMEOUT)
        again = await asyncio.wait_for(conn.run("whoami"), TIMEOUT)

    assert "logout" in result.stdout
    assert result.exit_status == status
    assert again.stdout == "admin\n"
    assert await logged_commands(database) == [command, "whoami"]


async def test_ctrl_c_at_a_terminal_drops_the_line_being_typed(start_server, database):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type="xterm")

        async def read_to_prompt():
            return await asyncio.wait_for(process.stdout.readuntil("$ "), TIMEOUT)

        await read_to_prompt()
        process.stdin.write("rm -rf /tmp/x\x03")
        # What was typed stays on the screen, followed by ^C and a new prompt.
        assert "rm -rf /tmp/x^C\r\n" in await read_to_prompt()

        # The dropped text must not end up in front of the next line, also when both arrive at once.
        process.stdin.write("uname\x03pwd\n")
        await read_to_prompt()
        await read_to_prompt()

    assert await logged_commands(database) == ["pwd"]


@pytest.mark.parametrize("term_type", [None, "xterm"], ids=["no terminal", "terminal"])
@pytest.mark.parametrize("sent, commands, status", [
    ("whoami\n", ["whoami"], 0),
    # A shell also runs a last line that has no newline.
    ("whoami\nnope", ["whoami", "nope"], 127),
    ("", [], 0),
    ("exit 3\n", ["exit 3"], 3),
], ids=["one line", "unfinished last line", "nothing", "exit"])
async def test_the_end_of_piped_input_ends_the_shell(start_server, database, term_type, sent, commands, status):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type=term_type)
        process.stdin.write(sent)
        process.stdin.write_eof()
        result = await asyncio.wait_for(process.wait(), TIMEOUT)
        again = await asyncio.wait_for(conn.run("whoami"), TIMEOUT)

    assert result.exit_status == status
    # Only exit says goodbye: a real shell says nothing when its input just ends.
    assert result.stdout.count("logout") == (1 if sent.startswith("exit") else 0)
    assert again.stdout == "admin\n"
    assert await logged_commands(database) == commands + ["whoami"]


@pytest.mark.parametrize("typed, commands, status", [
    ("\x04", [], 0),
    ("nope\n\x04", ["nope"], 127),
    # Nothing that follows the Ctrl-D is run.
    ("whoami\n\x04pwd\n", ["whoami"], 0),
    # With something typed, Ctrl-D does not log out.
    ("who\x04ami\n\x04", ["whoami"], 0),
], ids=["empty prompt", "after a failed command", "more typed after it", "in the middle of a line"])
async def test_ctrl_d_at_an_empty_prompt_logs_out(start_server, database, typed, commands, status):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type="xterm")
        process.stdin.write(typed)
        result = await asyncio.wait_for(process.wait(), TIMEOUT)

    assert result.stdout.endswith("$ logout\r\n")
    assert result.exit_status == status
    assert await logged_commands(database) == commands


async def test_the_end_of_input_does_not_cut_off_a_single_command(start_server, database):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process("whoami")
        process.stdin.write_eof()
        result = await asyncio.wait_for(process.wait(), TIMEOUT)

    assert (result.stdout, result.exit_status) == ("admin\n", 0)
    assert await logged_commands(database) == ["whoami"]
