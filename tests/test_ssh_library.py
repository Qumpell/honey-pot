"""What the honeypot needs from AsyncSSH, whose defaults and limits change between releases."""
import asyncio
import faulthandler

import asyncssh

from app.limits import ConnectionLimiter
from app.ssh.ssh_server import HoneySSHServer
from tests.helpers import LOOPBACK, TIMEOUT, USERNAME, connect_ssh

# Ignore the developer's own SSH setup.
NO_LOCAL_SETUP: dict = {"known_hosts": None, "agent_path": None, "config": None}


async def test_a_channel_with_no_packet_size_does_not_freeze_the_server(start_server):
    port = await start_server()

    # The server used to loop forever writing to such a channel, and no asyncio timeout can end that.
    faulthandler.dump_traceback_later(TIMEOUT, exit=True)
    try:
        async with connect_ssh(port) as conn:
            try:
                await asyncio.wait_for(conn.create_process(max_pktsize=0), TIMEOUT)
            except (asyncssh.Error, OSError):
                pass  # refusing the channel or the connection is fine
            await asyncio.sleep(0.1)

        async with connect_ssh(port) as conn:
            await asyncio.wait_for(conn.run("whoami"), TIMEOUT)
    finally:
        faulthandler.cancel_dump_traceback_later()


async def test_one_connection_can_keep_guessing_until_it_is_granted(start_server, monkeypatch):
    port = await start_server()
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 12)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 12)
    guesses: list[str] = []

    class Guesser(asyncssh.SSHClient):
        def password_auth_requested(self):
            guesses.append(f"guess{len(guesses)}")
            return guesses[-1]

    async with asyncssh.connect(LOOPBACK, port, username=USERNAME, client_factory=Guesser,
                                preferred_auth="password", client_keys=None, **NO_LOCAL_SETUP):
        pass

    assert len(guesses) == 12


async def test_only_the_honeypot_limits_connections_before_login(start_server, open_client):
    limiter = ConnectionLimiter.from_config("SSH")
    limiter.max_per_ip = limiter.rate_max = 0
    port = await start_server(limiter)

    for _ in range(40):
        await open_client(port)

    # AsyncSSH drops a connection after its banner, without the honeypot ever hearing of it.
    assert len(HoneySSHServer._all_connections) == 40


async def test_a_client_that_only_knows_sha1_rsa_can_log_in(start_server):
    """Old clients and bots, which a honeypot is there to record."""
    port = await start_server()

    async with asyncssh.connect(LOOPBACK, port, username=USERNAME, preferred_auth="publickey",
                                client_keys=[asyncssh.generate_private_key("ssh-rsa")],
                                server_host_key_algs=["ssh-rsa"], signature_algs=["ssh-rsa"],
                                **NO_LOCAL_SETUP):
        pass


async def test_a_host_key_of_another_type_can_be_used(start_server, monkeypatch, tmp_path):
    """HP_SSH_HOST_KEY may name any key."""
    path = tmp_path / "ed25519_key"
    asyncssh.generate_private_key("ssh-ed25519").write_private_key(str(path))
    monkeypatch.setattr("app.startup.HOST_KEY_PATH", str(path))
    port = await start_server()

    async with connect_ssh(port):
        pass
