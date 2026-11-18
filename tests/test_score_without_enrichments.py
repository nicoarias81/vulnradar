"""A synced CVE with no signal yet is scored (Unknown) and rescored when a signal lands."""
import json

import pytest
from agents import enrichment_agent as enrichment
from agents import scoring_agent as scoring
from agents.alert_agent import fired_rules
from agents.sync_agent import process_cve_file
from core.db import init_db, get_db
from dashboard.data import load_score

CVE = 'CVE-2026-123634'


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / 'no_enrichment.db'
    init_db(path)
    conn = get_db(path)
    yield conn
    conn.close()


def sync_new_cve(conn, tmp_path):
    record = {
        'dataType': 'CVE_RECORD',
        'cveMetadata': {'cveId': CVE, 'state': 'PUBLISHED',
                        'datePublished': '2026-11-18T15:23:00.000Z'},
        'containers': {'cna': {
            'descriptions': [{'lang': 'en', 'value': 'Fresh CVE without KEV, EPSS or media yet.'}],
            'metrics': [{'cvssV3_1': {'baseScore': 9.8, 'baseSeverity': 'CRITICAL',
                                      'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}}],
        }},
    }
    path = tmp_path / f'{CVE}.json'
    path.write_text(json.dumps(record))
    assert process_cve_file(path, conn) is not False
    conn.commit()


def test_synced_cve_without_signals_is_scored_unknown_then_rescored(conn, tmp_path):
    sync_new_cve(conn, tmp_path)
    assert conn.execute('SELECT 1 FROM enrichments WHERE cve_id=?', (CVE,)).fetchone() is None

    assert scoring.score_all(conn) == 1
    row = load_score(conn, CVE)
    assert row['category'] == 'Unknown'
    assert fired_rules(row) == []
    # Unchanged inputs are skipped on the next pass.
    assert scoring.score_all(conn) == 0
    # Scoring does not create enrichments rows: PoC/attention queues keep their selection.
    assert conn.execute('SELECT 1 FROM enrichments WHERE cve_id=?', (CVE,)).fetchone() is None

    enrichment.upsert_epss(conn, [{'cve': CVE, 'epss': 0.02, 'percentile': 0.5}])
    assert scoring.score_all(conn) == 1
    row = load_score(conn, CVE)
    assert row['category'] == 'Quiet'
    assert row['reality'] > 0


def test_targeted_rescore_covers_cve_without_enrichments(conn, tmp_path):
    sync_new_cve(conn, tmp_path)
    assert scoring.score_cves(conn, [CVE]) == 1
    conn.commit()
    assert load_score(conn, CVE)['category'] == 'Unknown'
