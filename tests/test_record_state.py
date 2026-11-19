"""Record state: reserved stubs, rejected upserts, and the sync-side repair."""
import json
from pathlib import Path

import pytest

from agents.scoring_agent import score_all
from agents.sync_agent import (
    apply_rejected,
    cve_list_file_path,
    process_cve_file,
    reconcile_record_states,
)
from core.db import ensure_cve_stub, get_db, init_db

REJECTED = "CVE-2026-111565"
STUB = "CVE-2025-71414"
LEGACY = "CVE-2000-5001"


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / "record_state.db"
    init_db(path)
    connection = get_db(path)
    yield connection
    connection.close()


def _rejected_payload(cve_id, published=None):
    meta = {
        "cveId": cve_id,
        "state": "REJECTED",
        "dateReserved": "2026-10-16T12:05:16.859Z",
        "dateUpdated": "2026-11-02T22:18:57.181Z",
        "dateRejected": "2026-11-02T22:18:57.181Z",
    }
    if published:
        meta["datePublished"] = published
    return {
        "dataType": "CVE_RECORD",
        "cveMetadata": meta,
        "containers": {
            "cna": {"rejectedReasons": [{"lang": "en", "value": "Withdrawn by the CNA."}]}
        },
    }


def _write_rejected(path: Path, cve_id, published=None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_rejected_payload(cve_id, published)), encoding="utf-8")
    return path


def test_cve_list_file_path_uses_thousands_folder():
    root = Path("/mirror")
    assert cve_list_file_path(root, "CVE-2005-0153") == root / "cves/2005/0xxx/CVE-2005-0153.json"
    assert cve_list_file_path(root, "CVE-2026-16579") == root / "cves/2026/16xxx/CVE-2026-16579.json"
    assert cve_list_file_path(root, "CVE-2026-111565") == root / "cves/2026/111xxx/CVE-2026-111565.json"
    assert cve_list_file_path(root, "not-a-cve") is None


def test_ensure_cve_stub_is_reserved_and_does_not_overwrite(conn):
    conn.execute(
        "INSERT INTO cves (cve_id, record_state, description) VALUES (?, 'PUBLISHED', 'x')",
        ("CVE-2026-0001",),
    )
    conn.execute("INSERT INTO cves (cve_id, record_state) VALUES (?, 'REJECTED')", ("CVE-2026-0002",))
    ensure_cve_stub(conn, "CVE-2026-0001")
    ensure_cve_stub(conn, "CVE-2026-0002")
    ensure_cve_stub(conn, "CVE-2026-0003")
    rows = {
        row["cve_id"]: row["record_state"]
        for row in conn.execute("SELECT cve_id, record_state FROM cves")
    }
    assert rows == {
        "CVE-2026-0001": "PUBLISHED",
        "CVE-2026-0002": "REJECTED",
        "CVE-2026-0003": "RESERVED",
    }


def test_rejected_file_is_inserted_when_no_row_exists(conn, tmp_path):
    path = _write_rejected(tmp_path / f"{REJECTED}.json", REJECTED)
    assert process_cve_file(path, conn) is False
    row = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (REJECTED,)).fetchone()
    assert row["record_state"] == "REJECTED"
    assert row["last_modified"] == "2026-11-02T22:18:57.181Z"
    assert row["published"] is None
    assert score_all(conn) == 0
    assert conn.execute("SELECT 1 FROM scores WHERE cve_id = ?", (REJECTED,)).fetchone() is None


def test_stub_after_rejected_file_keeps_rejected(conn, tmp_path):
    path = _write_rejected(tmp_path / f"{REJECTED}.json", REJECTED)
    process_cve_file(path, conn)
    ensure_cve_stub(conn, REJECTED)
    row = conn.execute("SELECT record_state FROM cves WHERE cve_id = ?", (REJECTED,)).fetchone()
    assert row["record_state"] == "REJECTED"


def test_legacy_published_stub_is_reconciled_from_mirror(conn, tmp_path):
    # Prod path: rejected file was processed when no row existed (old UPDATE
    # matched 0 rows); intel later created a PUBLISHED stub.
    conn.execute("INSERT INTO cves (cve_id) VALUES (?)", (REJECTED,))
    assert conn.execute("SELECT record_state FROM cves WHERE cve_id = ?", (REJECTED,)).fetchone()[
        "record_state"
    ] == "PUBLISHED"
    mirror = tmp_path / "cvelistV5"
    _write_rejected(cve_list_file_path(mirror, REJECTED), REJECTED)
    stats = reconcile_record_states(conn, mirror)
    assert stats["stubs_from_mirror"] == 1
    row = conn.execute("SELECT record_state, raw_json FROM cves WHERE cve_id = ?", (REJECTED,)).fetchone()
    assert row["record_state"] == "REJECTED"
    assert json.loads(row["raw_json"])["cveMetadata"]["state"] == "REJECTED"
    assert score_all(conn) == 0


def test_published_stub_without_mirror_file_becomes_reserved(conn, tmp_path):
    conn.execute("INSERT INTO cves (cve_id) VALUES (?)", (STUB,))
    stats = reconcile_record_states(conn, tmp_path / "empty-mirror")
    assert stats["stubs_reserved"] == 1
    assert (
        conn.execute("SELECT record_state FROM cves WHERE cve_id = ?", (STUB,)).fetchone()[
            "record_state"
        ]
        == "RESERVED"
    )
    assert score_all(conn) == 0


def test_rejected_raw_json_backfill_marks_and_drops_scores(conn, tmp_path):
    raw = json.dumps(_rejected_payload(LEGACY))
    conn.execute(
        "INSERT INTO cves (cve_id, record_state, raw_json, description) VALUES (?, 'PUBLISHED', ?, '')",
        (LEGACY, raw),
    )
    assert score_all(conn) == 1
    stats = reconcile_record_states(conn, tmp_path / "empty-mirror")
    assert stats["rejected_from_json"] == 1
    assert (
        conn.execute("SELECT record_state FROM cves WHERE cve_id = ?", (LEGACY,)).fetchone()[
            "record_state"
        ]
        == "REJECTED"
    )
    assert conn.execute("SELECT 1 FROM scores WHERE cve_id = ?", (LEGACY,)).fetchone() is None
    # The watermark makes a second pass a no-op even if a new rejected JSON arrives
    # after the flag is set... we only claim idempotence for already-repaired rows.
    stats2 = reconcile_record_states(conn, tmp_path / "empty-mirror")
    assert stats2["rejected_from_json"] == 0
    assert (
        conn.execute("SELECT record_state FROM cves WHERE cve_id = ?", (LEGACY,)).fetchone()[
            "record_state"
        ]
        == "REJECTED"
    )


def test_apply_rejected_keeps_prior_published_date(conn):
    conn.execute(
        "INSERT INTO cves (cve_id, record_state, published, description) "
        "VALUES (?, 'PUBLISHED', '2026-11-12T15:40:01.754Z', 'was published')",
        ("CVE-2026-70641",),
    )
    payload = _rejected_payload("CVE-2026-70641", published="2026-11-12T15:40:01.754Z")
    assert apply_rejected(conn, payload) is True
    row = conn.execute("SELECT * FROM cves WHERE cve_id = 'CVE-2026-70641'").fetchone()
    assert row["record_state"] == "REJECTED"
    assert row["published"] == "2026-11-12T15:40:01.754Z"


def test_published_sync_promotes_reserved_stub_and_scores(conn):
    ensure_cve_stub(conn, "CVE-2026-0001")
    fixture = Path(__file__).parent / "fixtures" / "cvelistV5" / "CVE-2026-0001.json"
    assert process_cve_file(fixture, conn) is True
    row = conn.execute("SELECT record_state, published FROM cves WHERE cve_id = 'CVE-2026-0001'").fetchone()
    assert row["record_state"] == "PUBLISHED"
    assert row["published"]
    assert score_all(conn) == 1
