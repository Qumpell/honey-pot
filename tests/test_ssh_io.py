"""What the SSH server accepts from a client and sends back, byte for byte."""
import asyncio

import pytest

from tests.helpers import TIMEOUT, connect_ssh, logged_commands


@pytest.mark.parametrize("term_type", [None, "xterm"], ids=["no terminal", "terminal"])
async def test_bytes_that_are_not_utf8_do_not_drop_the_connection(start_server, database, term_type):
    port = await start_server()

    async with connect_ssh(port) as conn:
        process = await conn.create_process(term_type=term_type, encoding=None)
        process.stdin.write(b"echo \xff\xfe hi\nwhoami\nexit\n")
        await asyncio.wait_for(conn.wait_closed(), TIMEOUT)

    assert await logged_commands(database) == ["echo \\xff\\xfe hi", "whoami", "exit"]
