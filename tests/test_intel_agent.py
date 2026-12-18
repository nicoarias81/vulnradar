"""Intel Agent: Exploit-DB parsing and signal writes, no network."""
from datetime import datetime, timezone

from agents.intel_agent import (parse_exploitdb, redhat_assessment, run_daily,
                                sync_exploitdb, sync_ghsa, sync_redhat,
                                sync_sightings)
from agents.sync_agent import set_state
from core.db import get_db, init_db

CSV = """id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url
50592,exploits/multiple/webapps/50592.py,"Log4Shell",2021-12-10,x,webapps,multiple,,2021-12-10,2021-12-10,1,CVE-2021-44228;OSVDB-1234,,,,
50000,exploits/linux/local/50000.c,"Otro",2020-01-01,y,local,linux,,2020-01-01,2020-01-01,0,CVE-2021-44228;cve-2020-0001,,,,
"""


class _Resp:
    def __init__(self, payload=None, text=""):
        self._payload = payload
        self.text = text

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


class _Sesion:
    """Stores the requests made and returns fixed responses."""

    def __init__(self, respuestas):
        self.respuestas = list(respuestas)
        self.llamadas = []

    def get(self, url, params=None, timeout=None, headers=None):
        self.llamadas.append({"url": url, "params": params or {}})
        return self.respuestas.pop(0) if len(self.respuestas) > 1 else self.respuestas[0]


def _db(tmp_path):
    path = tmp_path / "intel.db"
    init_db(path)
    return get_db(path)


def test_parse_exploitdb_normalizes_and_drops_non_cve():
    mapa = parse_exploitdb(CSV)
    assert mapa["CVE-2021-44228"] == [50592, 50000]
    assert mapa["CVE-2020-0001"] == [50000]
    assert "OSVDB-1234" not in mapa


def test_sync_exploitdb_does_not_lower_a_higher_poc_count(tmp_path):
    conn = _db(tmp_path)
    try:
        sync_exploitdb(conn, csv_text=CSV)
        assert conn.execute(
            "SELECT poc_count FROM enrichments WHERE cve_id = 'CVE-2021-44228'"
        ).fetchone()[0] == 2

        # The GitHub search had already seen 5: the catalog must not go backwards.
        from agents.enrichment_agent import upsert_poc_count
        upsert_poc_count(conn, "CVE-2021-44228", 5)
        sync_exploitdb(conn, csv_text=CSV)
        assert conn.execute(
            "SELECT poc_count FROM enrichments WHERE cve_id = 'CVE-2021-44228'"
        ).fetchone()[0] == 5
    finally:
        conn.close()


def test_sync_sightings_only_marks_trusted_exploited(tmp_path, monkeypatch):
    monkeypatch.setenv("CIRCL_TRUSTED_AUTHORS", "trusted-reporter")
    conn = _db(tmp_path)
    datos = {"metadata": {"count": 3}, "data": [
        {"type": "exploited", "vulnerability": "CVE-2024-3400", "author":{"uuid":"trusted-reporter"}},
        {"type": "seen", "vulnerability": "CVE-2024-1111"},
        {"type": "seen", "vulnerability": "CVE-2024-2222"},
    ]}
    fake_session = _Sesion([_Resp(payload=datos)])
    try:
        res = sync_sightings(conn, days=3, session=fake_session)
        assert res["cves_explotados"] == 1
        assert conn.execute(
            "SELECT wild_confirmation FROM enrichments WHERE cve_id = 'CVE-2024-3400'"
        ).fetchone()[0] == 1
        # A 'seen' is a mention, not observed exploitation.
        assert conn.execute(
            "SELECT COUNT(*) FROM enrichments WHERE cve_id = 'CVE-2024-1111'"
        ).fetchone()[0] == 0
        assert fake_session.llamadas[0]["params"]["date_from"]
    finally:
        conn.close()


def test_sync_ghsa_fills_cvss_only_when_missing(tmp_path):
    conn = _db(tmp_path)
    conn.execute("INSERT INTO cves (cve_id, cvss_score) VALUES ('CVE-2026-0001', NULL)")
    conn.execute("INSERT INTO cves (cve_id, cvss_score) VALUES ('CVE-2026-0002', 9.9)")
    avisos = [
        {"cve_id": "CVE-2026-0001", "cvss": {"score": 7.5}, "severity": "high"},
        {"cve_id": "CVE-2026-0002", "cvss": {"score": 3.1}, "severity": "low"},
    ]
    fake_session = _Sesion([_Resp(payload=avisos)])
    try:
        res = sync_ghsa(conn, pages=1, session=fake_session)
        assert res["cvss_rellenados"] == 1
        assert conn.execute(
            "SELECT cvss_score FROM cves WHERE cve_id = 'CVE-2026-0001'"
        ).fetchone()[0] == 7.5
        assert conn.execute(
            "SELECT cvss_score FROM cves WHERE cve_id = 'CVE-2026-0002'"
        ).fetchone()[0] == 9.9
    finally:
        conn.close()


def test_run_daily_does_not_repeat_inside_the_window(tmp_path):
    conn = _db(tmp_path)
    try:
        ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
        set_state(conn, "intel_last_run", ahora)
        # No network: if it ignored the window it would try to download the CSV and fail.
        assert run_daily(conn, hours=24)["skipped"] is True
    finally:
        conn.close()


# --- Red Hat Security Data -------------------------------------------------

class _RHResp:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        assert self.status_code < 400


class _RHSession:
    """Answers each URL from a dict keyed by CVE id; records every call."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def get(self, url, timeout=None, headers=None):
        self.calls.append(url)
        key = url.rsplit("/", 1)[-1].replace(".json", "")
        return self.answers.get(key, _RHResp(429, {}))


REDHAT_RECORD = {
    "name": "CVE-2026-0002",
    "threat_severity": "Important",
    "cvss3": {"cvss3_scoring_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
              "cvss_base_score": "7.8", "status": "verified"},
    "cwe": "CWE-787",
    "statement": "A flaw was found in the TLS transmit path.",
    "details": ["Red Hat is aware..."],
    "package_state": [{"product_name": "Red Hat Enterprise Linux 9", "package_name": "kernel",
                       "fix_state": "Affected"}],
    "public_date": "2026-12-16T00:00:00Z",
}


def _cve_without_cvss(conn, cve_id="CVE-2026-0002", published="2026-12-16T15:12:00Z"):
    conn.execute(
        "INSERT INTO cves (cve_id, published, record_state, description) VALUES (?, ?, 'PUBLISHED', 'x')",
        (cve_id, published))


def test_sync_redhat_fills_missing_cvss_and_records_the_vendor_view(tmp_path):
    conn = _db(tmp_path)
    try:
        _cve_without_cvss(conn)
        session = _RHSession({"CVE-2026-0002": _RHResp(200, REDHAT_RECORD)})
        result = sync_redhat(conn, session=session)
        row = conn.execute(
            "SELECT cvss_score, cvss_severity, cvss_source, cvss_vector FROM cves").fetchone()
        assert float(row[0]) == 7.8
        assert row[1] == "HIGH"
        assert row[2] == "redhat-security-data"
        assert row[3].startswith("CVSS:3.1/AV:L")
        assert result == {"consultados": 1, "encontrados": 1, "cvss_rellenados": 1, "throttled": False}
        stored = conn.execute(
            "SELECT payload FROM evidence WHERE source='redhat-security-data'").fetchone()[0]
        assert "kernel" in stored and "Affected" in stored  # package status kept for the page
        # A second pass does not ask again before the recheck window.
        assert sync_redhat(conn, session=_RHSession({}))["consultados"] == 0
    finally:
        conn.close()


def test_sync_redhat_keeps_a_draft_cvss_only_as_evidence(tmp_path):
    conn = _db(tmp_path)
    try:
        _cve_without_cvss(conn)
        draft = dict(REDHAT_RECORD, cvss3=dict(REDHAT_RECORD["cvss3"], status="draft"))
        result = sync_redhat(conn, session=_RHSession({"CVE-2026-0002": _RHResp(200, draft)}))
        row = conn.execute("SELECT cvss_score, cvss_source FROM cves").fetchone()
        assert row[0] is None and row[1] is None
        assert result["cvss_rellenados"] == 0
        stored = conn.execute("SELECT payload FROM evidence WHERE source='redhat-security-data'").fetchone()[0]
        assert '"status": "draft"' in stored
    finally:
        conn.close()


def test_sync_redhat_does_not_override_an_existing_cvss(tmp_path):
    conn = _db(tmp_path)
    try:
        conn.execute(
            "INSERT INTO cves (cve_id, published, record_state, cvss_score, cvss_source) "
            "VALUES ('CVE-2026-0002', '2026-12-16T15:12:00Z', 'PUBLISHED', 9.1, 'CISA-ADP')")
        session = _RHSession({"CVE-2026-0002": _RHResp(200, REDHAT_RECORD)})
        assert sync_redhat(conn, session=session)["consultados"] == 0
        assert session.calls == []
    finally:
        conn.close()


def test_sync_redhat_records_a_404_and_moves_on(tmp_path):
    conn = _db(tmp_path)
    try:
        _cve_without_cvss(conn)
        result = sync_redhat(conn, session=_RHSession({"CVE-2026-0002": _RHResp(404, {})}))
        assert result["encontrados"] == 0 and result["consultados"] == 1
        assert conn.execute("SELECT cvss_score FROM cves").fetchone()[0] is None
        assert sync_redhat(conn, session=_RHSession({}))["consultados"] == 0  # not asked again
    finally:
        conn.close()


def test_sync_redhat_stops_on_throttling(tmp_path):
    conn = _db(tmp_path)
    try:
        for cve in ("CVE-2026-0002", "CVE-2026-0003"):
            _cve_without_cvss(conn, cve)
        session = _RHSession({})  # every answer is a 429
        result = sync_redhat(conn, session=session)
        assert result["throttled"] is True and result["consultados"] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE source='redhat-security-data'").fetchone()[0] == 0
    finally:
        conn.close()
