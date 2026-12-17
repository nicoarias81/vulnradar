"""The CVE detail page shows what the record publisher declared."""
import json

import pytest

from core.db import get_db, init_db
from dashboard import screens
from dashboard.markup import record_block

RECORD = {
    "dataType": "CVE_record",
    "containers": {
        "cna": {
            "providerMetadata": {"shortName": "Linux"},
            "references": [
                {"url": "https://git.kernel.org/stable/c/aaa111"},
                {"url": "https://lore.kernel.org/all/1@e/"},
                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                 "tags": ["Third Party Advisory"]},
            ],
            "affected": [{
                "vendor": "Linux", "product": "Kernel",
                "versions": [
                    {"version": "4.20", "status": "affected"},
                    {"version": "0", "lessThan": "4.20", "status": "unaffected"},
                    {"version": "6.1.195", "lessThanOrEqual": "6.1.*", "status": "unaffected"},
                ],
            }],
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
        }
    },
}


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / "detail.db"
    init_db(path)
    c = get_db(path)
    yield c
    c.close()


def _scored_cve(conn, cve_id="CVE-2026-0001", cvss=None, source=None):
    conn.execute(
        "INSERT INTO cves (cve_id, description, cvss_score, cvss_severity, cvss_source, raw_json) "
        "VALUES (?, 'd', ?, ?, ?, ?)",
        (cve_id, cvss, "HIGH" if cvss else None, source, json.dumps(RECORD)))
    conn.execute(
        "INSERT INTO scores (cve_id, hype, reality, category) VALUES (?, 3.0, 5.0, 'Quiet')",
        (cve_id,))
    conn.commit()


def test_record_block_lists_affected_products_cwes_and_grouped_references():
    from core import cve_record as rec

    html = record_block(
        affected=rec.affected_versions(RECORD),
        references=rec.reference_groups(RECORD),
        cwes=rec.record_cwes(RECORD),
        vendor_notes=rec.vendor_package_status({"package_state": [
            {"product_name": "Red Hat Enterprise Linux 9", "package_name": "kernel", "fix_state": "Affected"},
        ]}),
    )
    assert "Affected products" in html and "4.20 and later" in html and "6.1.195" in html
    assert "Red Hat Enterprise Linux 9" in html
    assert "CWE-787" in html
    assert "Patches and fix commits" in html and "git.kernel.org/stable/c/aaa111" in html
    assert "Analysis, discussion and trackers" in html and "lore.kernel.org" in html
    assert 'rel="noopener"' in html  # external links never leak the page


def test_record_block_is_empty_when_nothing_was_declared():
    assert record_block(affected=[], references=[], cwes=[], vendor_notes=[]) == ""


def test_detail_page_renders_the_record_and_names_the_severity_source(conn, monkeypatch, tmp_path):
    _scored_cve(conn, cvss=7.8, source="redhat-security-data")
    monkeypatch.setattr(screens, "get_db", lambda: get_db(tmp_path / "detail.db"))
    html = screens.detail({"cve": "CVE-2026-0001"})
    assert 'id="affected-products"' in html
    assert 'id="references"' in html
    assert "Severity source: Red Hat" in html


def test_detail_page_without_a_record_still_renders(conn, monkeypatch, tmp_path):
    _scored_cve(conn)
    conn.execute("UPDATE cves SET raw_json = NULL")
    conn.commit()
    monkeypatch.setattr(screens, "get_db", lambda: get_db(tmp_path / "detail.db"))
    html = screens.detail({"cve": "CVE-2026-0001"})
    assert "CVE-2026-0001" in html and 'id="affected-products"' not in html
