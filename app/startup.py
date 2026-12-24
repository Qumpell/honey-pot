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

async def start_ssh_honeypot(service: SessionService, port=2222):
    await ensure_host_key()
    log.info(f"[SSH] Starting fake SSH server on port {port}...")
    # One limiter for all connections: asyncssh makes a HoneySSHServer for each of them.
    limiter = ConnectionLimiter.from_config("SSH")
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
    )

async def start_telnet_honeypot(service: SessionService, port=23):
    log.info(f"[TELNET] Starting fake Telnet server on port {port}...")
    server = HoneyTelnetServer(service=service)
    await server.start(host="0.0.0.0", port=port)
    return server
