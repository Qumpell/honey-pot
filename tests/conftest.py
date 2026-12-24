import asyncio
import os
import shutil
import tempfile

import pytest

# app/config.py reads the environment at import time, so set it up before any import of app.
# HP_* variables from the developer's shell are dropped to keep the defaults.
_TMP = tempfile.mkdtemp(prefix="honeypot-tests-")
for _name in [name for name in os.environ if name.startswith("HP_")]:
    del os.environ[_name]
os.environ["HP_DB_PATH"] = os.path.join(_TMP, "honeypot.db")
os.environ["HP_SSH_HOST_KEY"] = os.path.join(_TMP, "ssh_host_key")

from app import auth_manager as auth_manager_module  # noqa: E402
from app import db  # noqa: E402
from app.detection import Detector  # noqa: E402
from app.limits import ConnectionLimiter  # noqa: E402
from app.recorder import EventRecorder  # noqa: E402
from app.session import SSH_PROFILE, TELNET_PROFILE, SessionService  # noqa: E402
from app.ssh.ssh_server import HoneySSHServer  # noqa: E402
from app.startup import ensure_host_key, listen_ssh  # noqa: E402

# Gives failed asserts in the shared helpers the same detail as asserts in test files.
pytest.register_assert_rewrite("tests.helpers")


def pytest_sessionfinish():
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture
async def database(tmp_path):
    """A fresh database for one test."""
    from tests.helpers import finish_tasks

    database = db.Database(str(tmp_path / "honeypot.db"))
    await database.open()
    yield database
    # A write after close() would open the database again and leave it open.
    await finish_tasks("HoneySSHServer._log_scan_event")
    await database.close()


@pytest.fixture
def recorder(database):
    return EventRecorder(database)


@pytest.fixture
async def auth_manager():
    manager = auth_manager_module.AuthManager()
    yield manager
    await manager.close_cleaning_task()


@pytest.fixture
def detector():
    """Shared by both services, as main() shares it."""
    return Detector.from_config()


@pytest.fixture
async def ssh_service(recorder, auth_manager, detector):
    service = SessionService(recorder, auth_manager, SSH_PROFILE, detector)
    yield service
    await service.close()


@pytest.fixture
async def telnet_service(recorder, auth_manager, detector):
    service = SessionService(recorder, auth_manager, TELNET_PROFILE, detector)
    yield service
    await service.close()


@pytest.fixture
async def start_server(ssh_service, monkeypatch):
    """Start an SSH honeypot on loopback that grants the first password."""
    from tests.helpers import LOOPBACK, TIMEOUT, finish_tasks

    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 1)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 1)
    await ensure_host_key()
    servers = []

    async def start(limiter=None):
        limiter = limiter or ConnectionLimiter.from_config("SSH")
        server = await listen_ssh(ssh_service, limiter, host=LOOPBACK, port=0)
        servers.append(server)
        return server.get_port()

    yield start
    await HoneySSHServer.close_all_sessions()
    for server in servers:
        server.close()
        await asyncio.wait_for(server.wait_closed(), TIMEOUT)
    await finish_tasks("HoneySSHSession._process_buffer")
    await finish_tasks("HoneySSHSession._run_exec")


@pytest.fixture
def grant_on_second_attempt(monkeypatch):
    monkeypatch.setattr(auth_manager_module, "BRUTE_MIN", 2)
    monkeypatch.setattr(auth_manager_module, "BRUTE_MAX", 2)


@pytest.fixture
async def open_client():
    """helpers.open_client, with the clients closed after the test."""
    from tests import helpers

    clients = []

    async def connect(port):
        clients.append(await helpers.open_client(port))
        return clients[-1]

    yield connect
    for client in clients:
        client.writer.close()
