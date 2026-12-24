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

# Gives failed asserts in the shared helpers the same detail as asserts in test files.
pytest.register_assert_rewrite("tests.helpers")


def pytest_sessionfinish():
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture
async def database(tmp_path, monkeypatch):
    """A fresh database for one test."""
    # Each test has its own event loop, and a module-level lock can stay bound to an old one.
    monkeypatch.setattr(db, "_DB_LOCK", asyncio.Lock())
    await db.init_db(str(tmp_path / "honeypot.db"))
    yield db
    await db.close_db()


@pytest.fixture
async def auth_manager():
    manager = auth_manager_module.AuthManager()
    yield manager
    await manager.close_cleaning_task()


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
