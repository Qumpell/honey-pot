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
