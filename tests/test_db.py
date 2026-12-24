import asyncio

from app import db


async def test_database_path_may_be_a_bare_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(db, "_DB_LOCK", asyncio.Lock())
    try:
        await db.init_db("honeypot.db")
        assert await db.query_recent_logs() == []
    finally:
        await db.close_db()

    assert (tmp_path / "honeypot.db").is_file()
