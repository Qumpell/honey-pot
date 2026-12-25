import os
from pathlib import Path

import asyncssh

from app.config import HOST_KEY_PATH
from app.limits import ConnectionLimiter
from app.session import SessionService
from app.ssh.ssh_server import HoneySSHServer
from app.telnet.telnet_server import HoneyTelnetServer
from app.utils import log


async def ensure_host_key():
    path = Path(HOST_KEY_PATH)
    if path.exists():
        log.info(f"[SSH] Using existing host key: {path}")
        return
    log.info(f"[SSH] Generating host key at {path}")
    path.parent.mkdir(parents=True, exist_ok=True)

    key = asyncssh.generate_private_key('ssh-rsa')
    key.write_private_key(str(path))
    try:
        os.chmod(path, 0o600)
    except PermissionError:
        log.warning(f"[SSH] Could not restrict permissions on {path}, skipping chmod")

async def start_ssh_honeypot(service: SessionService, limiter: ConnectionLimiter, port=2222):
    await ensure_host_key()
    log.info(f"[SSH] Starting fake SSH server on port {port}...")
    return await listen_ssh(service, limiter, host="0.0.0.0", port=port)

async def listen_ssh(service: SessionService, limiter: ConnectionLimiter, host: str, port: int):
    """Listen for SSH with the honeypot's settings. The host key has to exist already."""
    return await asyncssh.listen(
        host=host,
        port=port,
        server_factory=lambda: HoneySSHServer(service=service, limiter=limiter),
        server_host_keys=[HOST_KEY_PATH],
        encoding='utf-8',
        # A byte that is not UTF-8 is kept as \\xNN. Strict decoding would drop the connection
        # and lose the input.
        errors='backslashreplace',
        # The honeypot has its own limits, and records what they refuse. AsyncSSH would drop connections
        # it never hears of, and stop a bot after six guesses.
        max_startups=None,
        max_auth_tries=None,
        # SHA-1 RSA is off by default. Old clients and bots know nothing else. For the host key, '*' is every
        # algorithm that its type has; a '+' would replace them all, unlike for client signatures.
        server_host_key_algs='*',
        signature_algs='+ssh-rsa',
    )

async def start_telnet_honeypot(service: SessionService, limiter: ConnectionLimiter, port=23):
    log.info(f"[TELNET] Starting fake Telnet server on port {port}...")
    server = HoneyTelnetServer(service=service, limiter=limiter)
    await server.start(host="0.0.0.0", port=port)
    return server
