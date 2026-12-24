import asyncio
import json
import os
from typing import Optional, Dict
from prometheus_client import Gauge
import aiosqlite

from app.config import SCHEMA_FILE, DB_PATH
from app.utils import Event

PROM_SESSION_GAUGE = Gauge('honeypot_active_sessions', 'Current active sessions', ['protocol'])

SQLITE_PRAGMAS = [
    ("journal_mode", "WAL"),
    ("synchronous", "NORMAL"),
    ("foreign_keys", "ON"),
    ("busy_timeout", "5000"), 
]

async def _migrate(conn: aiosqlite.Connection):
    """Bring a database made by an earlier version up to date. Older rows keep NULL in new columns."""
    # CREATE TABLE IF NOT EXISTS leaves an existing table as it is.
    async with conn.execute("PRAGMA table_info(logs)") as cursor:
        columns = {row[1] for row in await cursor.fetchall()}
    if "session_id" not in columns:
        await conn.execute("ALTER TABLE logs ADD COLUMN session_id TEXT")
    # Not in the schema file, which runs before the column has been added.
    await conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_session ON logs (session_id)")


async def _apply_pragmas(conn: aiosqlite.Connection):
    for k, v in SQLITE_PRAGMAS:
        await conn.execute(f"PRAGMA {k} = {v}")
    await conn.commit()

class Database:
    """The SQLite file. It is opened on first use, also again after close()."""

    def __init__(self, path: str = DB_PATH):
        self.path = path
        self._conn: Optional[aiosqlite.Connection] = None
        self._lock = asyncio.Lock()
        # Held while the connection is made or closed. Not _lock, which the writes hold.
        self._open_lock = asyncio.Lock()

    async def open(self):
        async with self._open_lock:
            if self._conn is None:
                self._conn = await self._connect()
            return self._conn

    async def _connect(self) -> aiosqlite.Connection:
        db_path = self.path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)

        conn = await aiosqlite.connect(db_path, timeout=5.0)
        try:
            await self._set_up(conn)
        except BaseException:
            # An open connection would keep the process from exiting.
            await conn.close()
            raise
        return conn

    async def _set_up(self, conn: aiosqlite.Connection):
        await _apply_pragmas(conn)

        schema_path = SCHEMA_FILE
        if os.path.exists(schema_path):
            with open(schema_path, "r", encoding="utf-8") as f:
                sql = f.read()
                await conn.executescript(sql)
        else:
             await conn.executescript("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                day TEXT,
                src_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                event_type TEXT,
                raw TEXT,
                parsed TEXT,
                classification TEXT,
                confidence REAL,
                details TEXT,
                headers TEXT,
                session_id TEXT
            );
            CREATE TABLE IF NOT EXISTS daily_summary (
                day TEXT PRIMARY KEY,
                total_events INTEGER,
                by_class TEXT,
                first_seen TEXT,
                last_seen TEXT
            );
            """)
        await _migrate(conn)
        await conn.commit()

    async def close(self):
        # Waits for an open in progress, which would otherwise leave its connection behind.
        async with self._open_lock:
            if self._conn:
                try:
                    await self._conn.close()
                except Exception:
                    pass
                self._conn = None

    async def log_event(self, event: Event) -> int:
        if self._conn is None:
            await self.open()

        timestamp = event.timestamp
        day = timestamp.split("T")[0] if "T" in timestamp else timestamp[:10]
        async with self._lock:
            cursor = await self._conn.execute("""
                INSERT INTO logs
                (timestamp, day, src_ip, src_port, dst_port, protocol, event_type,
                 raw, parsed, classification, confidence, details, headers, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp, day, event.src_ip, event.src_port, event.dst_port, event.protocol.value,
                event.event_type.value, event.raw, event.parsed, event.classification.value, event.confidence,
                event.details, event.headers, event.session_id
            ))
            await self._conn.commit()
            assert cursor.lastrowid is not None  # an INSERT always sets it
            return cursor.lastrowid

    async def update_details(self, row_id: int, details: str):
        """Replace the details of a stored event."""
        if self._conn is None:
            await self.open()
        async with self._lock:
            await self._conn.execute("UPDATE logs SET details = ? WHERE id = ?", (details, row_id))
            await self._conn.commit()

    async def upsert_daily_summary(self, day: str,
                                         counts: Dict[str, int],
                                         first_seen: Optional[str],
                                         last_seen: Optional[str],
                                         total: int):
        if self._conn is None:
            await self.open()

        by_class_json = json.dumps(counts)
        async with self._lock:
            try:
                await self._conn.execute("""
                    INSERT INTO daily_summary (day, total_events, by_class, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(day) DO UPDATE SET
                        total_events = excluded.total_events,
                        by_class = excluded.by_class,
                        first_seen = excluded.first_seen,
                        last_seen = excluded.last_seen
                """, (day, total, by_class_json, first_seen, last_seen))
            except Exception:
                await self._conn.execute("""
                    REPLACE INTO daily_summary (day, total_events, by_class, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                """, (day, total, by_class_json, first_seen, last_seen))
            await self._conn.commit()

    async def query_recent_logs(self, limit: int = 50):
        if self._conn is None:
            await self.open()
        async with self._lock:
            cur = await self._conn.execute("""
                SELECT id, timestamp, day, src_ip, src_port, dst_port, protocol,
                       event_type, raw, parsed, classification, confidence, details, headers, session_id
                FROM logs
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))
            rows = await cur.fetchall()
            cols = [d[0] for d in cur.description]
            result = [dict(zip(cols, row)) for row in rows]
            await cur.close()
            return result

    async def query_logs_by_type(self, event_type: str, limit: int = 100):
        if self._conn is None:
            await self.open()
        async with self._lock:
            cur = await self._conn.execute("""
                SELECT id, timestamp, src_ip, raw, parsed, classification FROM logs
                WHERE event_type = ?
                ORDER BY id DESC LIMIT ?
            """, (event_type, limit))
            rows = await cur.fetchall()
            cols = [d[0] for d in cur.description]
            res = [dict(zip(cols, row)) for row in rows]
            await cur.close()
            return res

    async def get_daily_summary(self, day: str):
        if self._conn is None:
            await self.open()

        async with self._lock:
            async with self._conn.execute(
                    "SELECT total_events, by_class, first_seen, last_seen FROM daily_summary WHERE day = ?",
                    (day,)
            ) as cursor:
                row = await cursor.fetchone()
                if row:
                    return {
                        "total": row[0],
                        "counts": json.loads(row[1]),
                        "first_seen": row[2],
                        "last_seen": row[3]
                    }
        return None
