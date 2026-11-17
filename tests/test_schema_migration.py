"""Startup migration must not take AccessExclusiveLock on objects that exist."""
import os

import pytest

from core.db import PgConnection, get_db, init_db, schema_statement_action

pytestmark = pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="requiere DATABASE_URL")


def test_second_init_db_does_not_emit_ddl_for_existing_objects(tmp_path, monkeypatch):
    path = tmp_path / "schema.db"
    init_db(path)
    issued = []
    original = PgConnection.execute

    def spy(self, query, params=None):
        compact = " ".join(str(query).split()).upper()
        if compact.startswith(("ALTER TABLE", "CREATE TABLE", "CREATE INDEX", "CREATE UNIQUE INDEX")):
            issued.append(compact)
        return original(self, query, params)

    monkeypatch.setattr(PgConnection, "execute", spy)
    init_db(path)

    assert issued == []


def test_missing_column_is_still_applied(tmp_path):
    path = init_db(tmp_path / "schema.db")
    conn = get_db(path)
    try:
        action = schema_statement_action(
            conn, "ALTER TABLE cves ADD COLUMN IF NOT EXISTS not_yet TEXT;"
        )
        skipped = schema_statement_action(
            conn, "ALTER TABLE cves ADD COLUMN IF NOT EXISTS vendor TEXT;"
        )
    finally:
        conn.close()
    assert action == "apply"
    assert skipped == "skip"
