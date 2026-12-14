"""Hardening from the 2026-12 full review: security headers, login throttle,
single-flight HTML cache, SQL-side alert candidates, EPSS skip and retention."""
from __future__ import annotations

import gzip
import io
import threading
import time
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

import pytest

from agents import enrichment_agent as enrich
from agents import alert_agent as alerts
from core.db import get_db, init_db
from core.evidence import run_source
from core import retention
from core.retention import prune
from dashboard import markup, server
from dashboard.server import DashboardHandler


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / "hardening.db"
    init_db(path)
    connection = get_db(path)
    try:
        yield connection
    finally:
        connection.close()


def _add_cve(conn, cve_id, **score):
    conn.execute(
        "INSERT INTO cves (cve_id, published, description, cvss_score) VALUES (?, ?, ?, ?)",
        (cve_id, "2026-01-06T12:30:00.000Z", "Test description", 9.8),
    )
    conn.execute(
        "INSERT INTO scores (cve_id, hype, reality, category, input_hash) VALUES (?, ?, ?, ?, ?)",
        (cve_id, score.get("hype", 1), score.get("reality", 1), score.get("category", "Unknown"),
         score.get("input_hash", "hash-1")),
    )
    conn.execute(
        "INSERT INTO enrichments (cve_id, tone_score, media_count, in_kev, epss, poc_count, branding, brand_name)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (cve_id, score.get("tone"), score.get("media", 0), score.get("in_kev", 0),
         score.get("epss"), score.get("poc", 0), score.get("branding", 0), score.get("brand_name")),
    )
    conn.commit()


# --- HTML cache -----------------------------------------------------------------

def test_cached_html_renders_a_url_once_under_concurrent_requests():
    calls = []
    started = threading.Event()

    def producer():
        calls.append(1)
        started.set()
        time.sleep(0.25)
        return "<html>" + "x" * 100 + "</html>"

    results = []
    threads = [threading.Thread(target=lambda: results.append(server.cached_html("k", producer)))
               for _ in range(8)]
    for thread in threads:
        thread.start()
    started.wait(2)  # the other seven arrive while the first one is rendering
    for thread in threads:
        thread.join(5)

    assert len(calls) == 1
    assert len(set(results)) == 1


def test_cached_html_does_not_serialize_pages_that_cannot_be_cached(monkeypatch):
    monkeypatch.setattr(server, "_HTML_MAX_BYTES", 10)
    calls = []

    def producer():
        calls.append(1)
        time.sleep(0.05)
        return "x" * 50

    threads = [threading.Thread(target=lambda: server.cached_html("big", producer)) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)

    assert len(calls) == 6  # one render each, in parallel, none queued


# --- security headers -----------------------------------------------------------

@ pytest.fixture
def http(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_USER", "op")
    monkeypatch.setenv("SOC_PASSWORD", "secret")
    db_path = tmp_path / "headers.db"
    init_db(db_path)
    monkeypatch.setattr("core.db.DB_PATH", db_path)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(httpd, path, headers=None):
    conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    try:
        conn.request("GET", path, headers=headers or {})
        res = conn.getresponse()
        return res.status, res.read(), {k.lower(): v for k, v in res.getheaders()}
    finally:
        conn.close()


def test_csp_hash_matches_the_inline_script_of_the_page():
    html = markup.document("<p>hi</p>")
    _, script = html.split("<script>", 1)
    script = script.split("</script>", 1)[0]
    import hashlib
    import base64

    expected = "sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert markup.inline_script_hash() == expected
    assert "'unsafe-inline'" not in server.content_security_policy().split("style-src")[0]


def test_pages_and_health_carry_the_security_headers(http):
    status, _, headers = _get(http, "/soc")
    assert status == 200
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert markup.inline_script_hash() in headers["content-security-policy"]
    assert "strict-transport-security" not in headers  # plain HTTP: ignored by browsers

    status, _, headers = _get(http, "/health/data")
    assert status == 503  # empty database: nothing scored yet
    assert headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" not in headers  # JSON, not HTML


def test_hsts_only_when_the_proxy_terminated_tls(http):
    _, _, headers = _get(http, "/soc", headers={"X-Forwarded-Proto": "https"})
    assert headers["strict-transport-security"].startswith("max-age=")


def test_health_data_does_not_leak_the_exception_text(http, monkeypatch):
    def broken():
        raise RuntimeError("postgresql://user:supersecret@10.0.0.5/vr")

    monkeypatch.setattr(server, "get_db", broken)
    _, body, _ = _get(http, "/health/data")
    assert b"supersecret" not in body
    assert b"RuntimeError" in body


def test_login_throttles_repeated_failures_per_ip(http, monkeypatch):
    monkeypatch.setattr(server, "_LOGIN_LIMITER", server._LoginLimiter(limit=3, window=300))
    conn = HTTPConnection("127.0.0.1", http.server_address[1], timeout=10)

    def attempt(password, ip="203.0.113.9"):
        body = f"user=op&password={password}"
        conn.request("POST", "/soc", body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded",
                              "X-Forwarded-For": ip})
        res = conn.getresponse()
        return res.status, res.read()

    try:
        statuses = [attempt("wrong")[0] for _ in range(3)]
        status, body = attempt("wrong")
        other_ip, _ = attempt("wrong", ip="203.0.113.10")
        assert statuses == [200, 200, 200]
        assert (status, b"Too many failed logins" in body) == (429, True)
        assert other_ip == 200  # one client does not lock everybody out
        server._LOGIN_LIMITER.reset("203.0.113.9")
        assert attempt("secret")[0] == 303
    finally:
        conn.close()


def test_login_limiter_window_expires():
    now = [1000.0]
    limiter = server._LoginLimiter(limit=2, window=60, clock=lambda: now[0])
    limiter.record_failure("a")
    limiter.record_failure("a")
    assert limiter.blocked("a")
    now[0] += 61
    assert not limiter.blocked("a")


# --- alerts ---------------------------------------------------------------------

def test_alert_candidates_are_a_superset_of_the_alerts(conn):
    rows = [
        ("CVE-2026-0001", dict(category="Overhyped", hype=9, reality=2)),
        ("CVE-2026-0002", dict(category="Earned the hype", hype=2, reality=9)),
        ("CVE-2026-0003", dict(category="Sleeper", hype=2, reality=9)),
        ("CVE-2026-0004", dict(category="Unknown", in_kev=1)),
        ("CVE-2026-0005", dict(category="Unknown", tone=8.0)),
        ("CVE-2026-0006", dict(category="Unknown")),
    ]
    for cve_id, score in rows:
        _add_cve(conn, cve_id, **score)

    for watch in (True, False):
        expected = alerts.build_alerts(alerts.load_scored(conn), watch=watch)
        subset = alerts.build_alerts(
            alerts.load_candidates(conn, watch=watch), watch=watch
        )
        assert {(a.cve_id, a.rule) for a in subset} == {(a.cve_id, a.rule) for a in expected}
    assert sorted(row["cve_id"] for row in alerts.load_candidates(conn)) == [
        "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005",
    ]


# --- EPSS -----------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, payload: bytes):
        self.content = payload

    def raise_for_status(self):
        pass


def _epss_file(score_date: str) -> bytes:
    text = (
        f"#model_version:v2024.03.01,score_date:{score_date}\n"
        "cve,epss,percentile\nCVE-2026-0001,0.5000,0.9000\n"
    )
    return gzip.compress(text.encode())


def test_epss_is_not_rewritten_again_for_the_same_score_date(conn, monkeypatch):
    _add_cve(conn, "CVE-2026-0001")
    monkeypatch.setattr(enrich.requests, "get", lambda *a, **k: _FakeResponse(_epss_file("2026-12-13")))
    assert run_source(conn, "epss", lambda: enrich.load_epss(conn)) == 1

    def must_not_run(*args, **kwargs):
        raise AssertionError("the same EPSS file was upserted again")

    monkeypatch.setattr(enrich, "upsert_epss", must_not_run)
    assert run_source(conn, "epss", lambda: enrich.load_epss(conn)) == 1

    monkeypatch.setattr(enrich, "upsert_epss", lambda *a, **k: 1)
    monkeypatch.setattr(enrich.requests, "get", lambda *a, **k: _FakeResponse(_epss_file("2026-12-14")))
    assert enrich.load_epss(conn) == 1  # a new day is loaded


# --- retention ------------------------------------------------------------------

def test_prune_keeps_rows_inside_the_window(conn):
    now = datetime.now(timezone.utc)
    old, recent = now - timedelta(days=120), now - timedelta(days=10)
    conn.execute(
        "INSERT INTO reranked_urls (url, reranked_at) VALUES ('https://old.test/a', ?), ('https://new.test/a', ?)",
        (old, recent),
    )
    conn.execute(
        "INSERT INTO source_runs (source, status, checked_at) VALUES (?, 'SUCCESS', ?)",
        ('feed:x', now - timedelta(days=30)),
    )
    conn.commit()

    assert prune(conn) == {"reranked_urls": 1, "source_runs": 0}
    assert conn.execute("SELECT COUNT(*) FROM reranked_urls WHERE url='https://new.test/a'").fetchone()[0] == 1
    assert prune(conn) == {"reranked_urls": 0, "source_runs": 0}


def test_prune_deletes_in_batches(conn, monkeypatch):
    # 5 stale rows, batches of 2: every row has to go, whatever the batch size.
    at = datetime.now(timezone.utc) - timedelta(days=60)
    conn.executemany(
        "INSERT INTO reranked_urls (url, reranked_at) VALUES (?, ?)", [(f"https://old.test/{i}", at) for i in range(5)]
    )
    conn.commit()
    monkeypatch.setattr(retention, "BATCH_SIZE", 2)
    monkeypatch.setattr(retention, "BATCHES_PER_COMMIT", 2)

    assert retention.prune(conn) == {"reranked_urls": 5, "source_runs": 0}
    assert conn.execute("SELECT COUNT(*) FROM reranked_urls").fetchone()[0] == 0


def test_retention_days_default_and_env_override(monkeypatch):
    assert retention.retention_days() == {"reranked_urls": 30, "source_runs": 90}
    monkeypatch.setenv("RERANKED_URLS_RETENTION_DAYS", "7")
    assert retention.retention_days() == {"reranked_urls": 7, "source_runs": 90}


# --- one evaluation per CVE -------------------------------------------------------


def test_rescore_replaces_the_evaluation(conn):
    # A new input hash used to add a row per CVE per day (435k rows, 650 MB).
    _add_cve(conn, "CVE-2026-0001")
    conn.execute(
        "INSERT INTO score_evaluations (cve_id, input_hash, algorithm_version, input_snapshot, hype, reality, category)"
        " VALUES ('CVE-2026-0001', 'old', 'v6', '{}', 1, 1, 'Unknown')"
    )
    conn.execute(
        "INSERT INTO score_evaluations (cve_id, input_hash, algorithm_version, input_snapshot, hype, reality, category)"
        " VALUES ('CVE-2026-0001', 'new', 'v6', '{}', 2, 1, 'Unknown')"
        " ON CONFLICT(cve_id) DO UPDATE SET input_hash=excluded.input_hash"
    )
    conn.commit()
    row = conn.execute("SELECT input_hash FROM score_evaluations WHERE cve_id='CVE-2026-0001'").fetchone()
    assert row["input_hash"] == "new"
    assert conn.execute("SELECT COUNT(*) FROM score_evaluations").fetchone()[0] == 1


def test_migration_collapses_legacy_evaluations_to_one_per_cve(conn):
    from core.db import _one_evaluation_per_cve

    now = datetime.now(timezone.utc)
    _add_cve(conn, "CVE-2026-0001", input_hash="current")
    _add_cve(conn, "CVE-2026-0002")
    rows = [("CVE-2026-0001", "stale-1", 5), ("CVE-2026-0001", "current", 3), ("CVE-2026-0001", "stale-2", 1),
            ("CVE-2026-0002", "older", 5), ("CVE-2026-0002", "newest", 1)]
    # The test database starts with the new key: rebuild the old shape first.
    conn.execute("ALTER TABLE score_evaluations DROP CONSTRAINT score_evaluations_pkey")
    conn.execute("ALTER TABLE score_evaluations ADD PRIMARY KEY (cve_id, input_hash)")
    conn.executemany(
        "INSERT INTO score_evaluations (cve_id, input_hash, algorithm_version, evaluated_at, input_snapshot, hype, reality, category)"
        " VALUES (?, ?, 'v6', ?, '{}', 1, 1, 'Unknown')",
        [(c, h, now - timedelta(days=d)) for c, h, d in rows],
    )
    conn.commit()

    _one_evaluation_per_cve(conn)

    left = conn.execute("SELECT cve_id, input_hash FROM score_evaluations ORDER BY cve_id").fetchall()
    assert [(r["cve_id"], r["input_hash"]) for r in left] == [("CVE-2026-0001", "current"), ("CVE-2026-0002", "newest")]
    _one_evaluation_per_cve(conn)  # second run: nothing to do, no error


# --- feeds behind a bot wall ------------------------------------------------------

import requests  # noqa: E402
from agents import enrichment_agent as enrich  # noqa: E402


class _Response:
    def __init__(self, status, text):
        self.status_code, self.text, self.content = status, text, text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Client Error", response=self)


class _Session:
    """403 for the direct URL, the reader payload for r.jina.ai."""
    def __init__(self, calls):
        self.calls = calls

    def get(self, url, **kwargs):
        self.calls.append(url)
        if url.startswith(enrich.READER_PREFIX):
            return _Response(200, "Title: Horizon3\n\nURL Source: https://www.horizon3.ai/feed/\n\nMarkdown Content:\n"
                                  '<?xml version="1.0"?><rss version="2.0"><channel><title>Horizon3</title></channel></rss>')
        return _Response(403, "<html>Access denied</html>")


def test_blocked_feed_is_fetched_through_the_reader(conn, monkeypatch):
    calls = []
    monkeypatch.setattr(enrich, "requests", _Session(calls))
    feed = "https://www.horizon3.ai/feed/"

    assert enrich.load_rss(conn, [feed], session=_Session(calls), rerank=False) == {}

    assert calls == [feed, enrich.READER_PREFIX + feed]
    run = conn.execute("SELECT status, details FROM source_runs WHERE source=? ORDER BY id DESC LIMIT 1", ("feed:" + feed,)).fetchone()
    assert run["status"] == "SUCCESS" and '"via": "reader"' in run["details"].replace("'", '"')


def test_other_errors_do_not_go_through_the_reader(conn, monkeypatch):
    calls = []
    monkeypatch.setattr(enrich, "requests", _Session(calls))
    feed = "https://example.test/rss"

    enrich.load_rss(conn, [feed], session=_Session(calls), rerank=False)

    assert calls == [feed]
    status = conn.execute("SELECT status FROM source_runs WHERE source=?", ("feed:" + feed,)).fetchone()[0]
    assert status == "ERROR"


def test_kev_tries_the_mirror_before_cisa_gov(monkeypatch):
    calls = []
    monkeypatch.setattr(enrich, "load_sources_config", lambda: {"kev": {"url": enrich.KEV_URL}})

    def get(url, **kwargs):
        calls.append(url)
        return _Response(200, '{"vulnerabilities": [], "catalogVersion": "x"}') if len(calls) < 3 else _Response(200, '{"vulnerabilities": [{"cveID": "CVE-2026-1234"}], "catalogVersion": "x"}')

    monkeypatch.setattr(enrich.requests, "get", get)
    monkeypatch.setattr(enrich, "upsert_kev", lambda c, v: 1)
    monkeypatch.setattr(enrich, "record_run", lambda *a, **k: None)
    try:
        enrich.load_kev(None)
    except Exception:
        pass
    assert calls[0] == enrich.KEV_MIRROR_URL
