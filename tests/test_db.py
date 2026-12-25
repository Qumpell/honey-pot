import asyncio
import sqlite3
from datetime import datetime

import aiosqlite
import pytest

from app import db
from app.recorder import EventRecorder
from app.session import Peer
from app.stats import StatsManager
from app.utils import Event, EventType, SupportedProtocols

# The logs table as earlier versions created it: from schema.sql, or without it from the copy in db.py.
OLD_SCHEMAS = {
    "schema file": """
        CREATE TABLE logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, day TEXT NOT NULL,
            src_ip TEXT, src_port INTEGER, dst_port INTEGER, protocol TEXT, event_type TEXT,
            raw TEXT, parsed TEXT, classification TEXT, confidence REAL, details TEXT, headers TEXT
        );
        CREATE INDEX idx_logs_day ON logs (day);
    """,
    "built in": """
        CREATE TABLE logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, day TEXT,
            src_ip TEXT, src_port INTEGER, dst_port INTEGER, protocol TEXT, event_type TEXT,
            raw TEXT, parsed TEXT, classification TEXT, confidence REAL, details TEXT, headers TEXT
        );
    """,
}
# How earlier versions wrote a row, which has to keep working in case one is run again.
OLD_INSERT = """
    INSERT INTO logs (timestamp, day, src_ip, src_port, dst_port, protocol, event_type,
                      raw, parsed, classification, confidence, details, headers)
    VALUES ('2026-01-01T00:00:00+00:00', '2026-01-01', '192.0.2.1', 4000, 2222, 'ssh', 'command',
            ?, '{}', 'command_exec', 1.0, '{}', '{}')
"""


def event(raw, session_id=None):
    return Event(timestamp="2026-01-02T00:00:00+00:00", src_ip="192.0.2.1", src_port=4000, dst_port=2222,
                 protocol=SupportedProtocols.SSH, event_type=EventType.COMMAND, raw=raw, session_id=session_id)


def write(path, script, *inserted):
    connection = sqlite3.connect(path)
    try:
        connection.executescript(script)
        for raw in inserted:
            connection.execute(OLD_INSERT, (raw,))
        connection.commit()
    finally:
        connection.close()


def session_columns_and_indexes(path):
    connection = sqlite3.connect(path)
    try:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(logs)")]
        indexes = [row[1] for row in connection.execute("PRAGMA index_list(logs)")]
    finally:
        connection.close()
    return columns.count("session_id"), indexes.count("idx_logs_session")


async def stored(database):
    return [(row["raw"], row["session_id"]) for row in reversed(await database.query_recent_logs())]


async def test_database_path_may_be_a_bare_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    database = db.Database("honeypot.db")
    try:
        await database.open()
        assert await database.query_recent_logs() == []
    finally:
        await database.close()

    assert (tmp_path / "honeypot.db").is_file()


@pytest.mark.parametrize("schema", OLD_SCHEMAS)
async def test_an_existing_database_gets_the_session_column(tmp_path, schema):
    path = str(tmp_path / "old.db")
    write(path, OLD_SCHEMAS[schema], "before")

    database = db.Database(path)
    try:
        await database.open()
        await database.log_event(event("after", "abc"))
        await database.close()
        # Opening it again must not try to add the column a second time.
        await database.open()
        assert await stored(database) == [("before", None), ("after", "abc")]
    finally:
        await database.close()

    write(path, "", "older version")
    assert session_columns_and_indexes(path) == (1, 1)


@pytest.mark.parametrize("schema_file", [db.SCHEMA_FILE, "no-such-file.sql"])
async def test_a_new_database_has_the_session_column(tmp_path, monkeypatch, schema_file):
    monkeypatch.setattr(db, "SCHEMA_FILE", schema_file)
    path = str(tmp_path / "new.db")

    database = db.Database(path)
    try:
        await database.open()
        await database.log_event(event("first", "abc"))
        assert await stored(database) == [("first", "abc")]
    finally:
        await database.close()

    assert session_columns_and_indexes(path) == (1, 1)


@pytest.fixture
async def connections(monkeypatch):
    """Every connection the database makes. Those left open are closed, or pytest would never exit."""
    made = []
    connect = aiosqlite.connect

    async def record(*args, **kwargs):
        made.append(await connect(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(db.aiosqlite, "connect", record)
    yield made
    for connection in made:
        await connection.close()


async def assert_closed(connection):
    with pytest.raises(ValueError, match="no active connection"):
        await connection.execute("SELECT 1")


async def test_opening_twice_at_once_makes_one_connection(tmp_path, connections):
    path = str(tmp_path / "old.db")
    write(path, OLD_SCHEMAS["schema file"])
    database = db.Database(path)

    first, second = await asyncio.gather(database.open(), database.open())

    assert first is second
    assert len(connections) == 1
    await database.close()


async def test_closing_while_opening_leaves_nothing_open(tmp_path, connections):
    database = db.Database(str(tmp_path / "honeypot.db"))

    await asyncio.gather(database.open(), database.close())

    await assert_closed(connections[0])


async def test_a_failed_open_closes_its_connection(tmp_path, connections, monkeypatch):
    async def fail(connection):
        raise sqlite3.OperationalError("cannot migrate")

    monkeypatch.setattr(db, "_migrate", fail)
    database = db.Database(str(tmp_path / "honeypot.db"))

    with pytest.raises(sqlite3.OperationalError, match="cannot migrate"):
        await database.open()

    await assert_closed(connections[0])


async def test_closing_waits_for_a_write_in_progress(tmp_path):
    database = db.Database(str(tmp_path / "honeypot.db"))
    await database.open()
    writing = asyncio.create_task(database.log_event(event("last")))
    await asyncio.sleep(0)  # the write is waiting for SQLite

    await database.close()

    assert await writing == 1
    await database.open()
    try:
        assert await stored(database) == [("last", None)]
    finally:
        await database.close()


async def test_a_closed_database_is_not_opened_by_a_query(tmp_path, connections):
    database = db.Database(str(tmp_path / "honeypot.db"))
    with pytest.raises(RuntimeError, match="not open"):
        await database.log_event(event("too early"))

    await database.open()
    await database.close()
    with pytest.raises(RuntimeError, match="not open"):
        await database.log_event(event("too late"))

    assert len(connections) == 1


async def test_an_event_is_counted_by_the_time_it_is_stored(database):
    stats = StatsManager(database)

    await EventRecorder(database, stats).log_event(event("first"))
    await stats.flush()

    summary = await database.get_daily_summary(datetime.now().strftime("%Y-%m-%d"))
    assert summary and summary["total"] == 1


async def test_the_rows_of_one_connection_share_its_id(ssh_service, database, grant_on_second_attempt):
    first = ssh_service.open(Peer("192.0.2.1", 4000, 2222))
    second = ssh_service.open(Peer("192.0.2.1", 4001, 2222))

    for client in (first, second):
        await client.password_attempt("root", "toor")
        shell = client.open_shell("root")
        if shell:
            await client.run_command(shell, "whoami")
    await ssh_service.open(Peer("192.0.2.2", 4002, 2222)).record_scan(ssh_service.auth_manager.now())

    # A refused login, then a login, its grant and a command, then a scan row.
    assert [session_id for _, session_id in await stored(database)] == [
        first.session_id, second.session_id, second.session_id, second.session_id, None]
    assert first.session_id != second.session_id
