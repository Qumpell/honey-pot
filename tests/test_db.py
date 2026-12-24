from app import db


async def test_database_path_may_be_a_bare_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    database = db.Database("honeypot.db")
    try:
        await database.open()
        assert await database.query_recent_logs() == []
    finally:
        await database.close()

    assert (tmp_path / "honeypot.db").is_file()
