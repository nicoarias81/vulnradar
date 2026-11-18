"""Failed LLM work is requeued with backoff; the heuristic only comes after the
last allowed attempt. The queue lives in Postgres and survives restarts."""
import json
from pathlib import Path

import pytest

from agents import enrichment_agent as agent
from core import llm, llm_queue
from core.db import get_db, init_db
from scripts.run_worker import _has_errors

FEEDS = Path(__file__).parent / "fixtures" / "feeds"


@pytest.fixture(autouse=True)
def _fresh_state(monkeypatch):
    for name in ("LLM_RETRY_MAX_ATTEMPTS", "LLM_RETRY_BASE_SECONDS", "LLM_RETRY_MAX_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(agent, "_LLM_UNREACHABLE", False)
    agent.reset_llm_breaker()
    agent._LLM_METRICS.clear()
    yield
    agent.reset_llm_breaker()


@pytest.fixture
def db_file(tmp_path):
    path = tmp_path / "queue.db"
    init_db(path)
    return path


@pytest.fixture
def conn(db_file):
    connection = get_db(db_file)
    yield connection
    connection.close()


def _queue(conn, kind=None):
    sql = "SELECT task_kind, item_key, attempts, last_error_kind, payload, " \
          "EXTRACT(EPOCH FROM next_attempt_at - CURRENT_TIMESTAMP) AS wait FROM llm_retry_queue"
    rows = conn.execute(sql + (" WHERE task_kind = ?" if kind else "") + " ORDER BY item_key",
                        (kind,) if kind else None).fetchall()
    return rows


def _make_due(conn):
    conn.execute("UPDATE llm_retry_queue SET next_attempt_at = CURRENT_TIMESTAMP - INTERVAL '1 second'")


def _mention(conn, cve_id, title="Log4Shell apocalypse!!!"):
    agent.upsert_media_mentions(conn, [{"cve_id": cve_id, "url": f"https://example.com/{cve_id}",
                                        "title": title, "source": "Example",
                                        "published": "2026-01-05"}])


def _tone_row(conn, cve_id):
    return conn.execute("SELECT tone_score, tone_method FROM enrichments WHERE cve_id = ?",
                        (cve_id,)).fetchone()


def _raiser(exc):
    def complete(prompt, *, system=None, config=None, session=None):
        raise exc
    return complete


def _answer_all(prompt, *, system=None, config=None, session=None):
    ids = [line.split("cve_id=")[1].split()[0] for line in prompt.splitlines() if "cve_id=" in line]
    return json.dumps([{"cve_id": c, "tone_score": 4, "branding": False, "brand_name": None} for c in ids])


# -- backoff ------------------------------------------------------------------
def test_backoff_doubles_with_equal_jitter_and_cap():
    low = [llm_queue.backoff_seconds(n, base=300, cap=21600, rng=lambda: 0.0) for n in range(1, 8)]
    high = [llm_queue.backoff_seconds(n, base=300, cap=21600, rng=lambda: 1.0) for n in range(1, 8)]
    assert high == [300, 600, 1200, 2400, 4800, 9600, 19200]
    assert low == [h / 2 for h in high]
    assert llm_queue.backoff_seconds(20, base=300, cap=21600, rng=lambda: 1.0) == 21600


def test_backoff_respects_a_longer_retry_after_but_not_past_the_cap():
    assert llm_queue.backoff_seconds(1, retry_after=900, base=300, cap=21600, rng=lambda: 0.0) == 900
    assert llm_queue.backoff_seconds(1, retry_after=5, base=300, cap=21600, rng=lambda: 0.0) == 150
    assert llm_queue.backoff_seconds(1, retry_after=10 ** 6, base=300, cap=3600, rng=lambda: 0.0) == 3600


# -- queue primitives -----------------------------------------------------------
def test_failures_accumulate_until_exhausted_then_the_row_goes(conn, monkeypatch):
    monkeypatch.setenv("LLM_RETRY_MAX_ATTEMPTS", "3")
    first = llm_queue.record_failure(conn, "tone", "CVE-2026-0001", error_kind="timeout", rng=lambda: 1.0)
    assert first == {"attempts": 1, "exhausted": False, "delay": 300}
    row = _queue(conn)[0]
    assert row["last_error_kind"] == "timeout" and 290 < float(row["wait"]) <= 300

    second = llm_queue.record_failure(conn, "tone", "CVE-2026-0001", error_kind="rate_limit",
                                      retry_after=1000, rng=lambda: 0.0)
    assert second["attempts"] == 2 and second["delay"] == 1000
    assert _queue(conn)[0]["last_error_kind"] == "rate_limit"

    third = llm_queue.record_failure(conn, "tone", "CVE-2026-0001", error_kind="empty")
    assert third["exhausted"] is True
    assert _queue(conn) == []


def test_success_clears_and_reports_retries(conn):
    llm_queue.record_failure(conn, "tone", "CVE-2026-0001", error_kind="timeout")
    assert llm_queue.record_success(conn, "tone", ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0001"]) == 1
    assert llm_queue.record_success(conn, "tone", ["CVE-2026-0001"]) == 0  # idempotent
    assert _queue(conn) == []


def test_queue_survives_a_new_connection(db_file):
    first = get_db(db_file)
    llm_queue.record_failure(first, "tone", "CVE-2026-0001", error_kind="timeout")
    first.commit()
    first.close()
    second = get_db(db_file)
    try:
        assert llm_queue.pending_counts(second) == {"tone": 1}
    finally:
        second.close()


# -- tone -----------------------------------------------------------------------
def test_rate_limited_tone_is_requeued_not_heuristic(conn):
    _mention(conn, "CVE-2026-0001")
    err = llm.LlmCallError("LLM HTTP 429", kind="rate_limit", retry_after=1200, status=429)

    assert agent.load_tone(conn, completer=_raiser(err)) == 0

    assert _tone_row(conn, "CVE-2026-0001")["tone_score"] is None
    row = _queue(conn, "tone")[0]
    assert (row["item_key"], row["attempts"], row["last_error_kind"]) == ("CVE-2026-0001", 1, "rate_limit")
    assert float(row["wait"]) > 1100  # Retry-After honoured
    assert agent._LLM_METRICS["tone.requeued"] == 1
    assert agent._LLM_METRICS["tone.fallback"] == 0


def test_waiting_cve_is_not_resent_and_due_one_succeeds(conn):
    _mention(conn, "CVE-2026-0001")
    agent.load_tone(conn, completer=_raiser(llm.LlmCallError("empty", kind="empty")))

    calls = []

    def spy(prompt, **kw):
        calls.append(prompt)
        return _answer_all(prompt, **kw)

    assert agent.load_tone(conn, completer=spy) == 0  # still in backoff
    assert calls == []

    _make_due(conn)
    assert agent.load_tone(conn, completer=spy) == 1
    assert _tone_row(conn, "CVE-2026-0001")["tone_method"] == "llm"
    assert _queue(conn) == []
    assert agent._LLM_METRICS["tone.retried_ok"] == 1


def test_heuristic_only_after_the_last_attempt(conn, monkeypatch):
    monkeypatch.setenv("LLM_RETRY_MAX_ATTEMPTS", "3")
    _mention(conn, "CVE-2026-0001")
    timeout = _raiser(llm.LlmCallError("timeout", kind="timeout"))
    for attempt in (1, 2):
        agent.reset_llm_breaker()
        assert agent.load_tone(conn, completer=timeout) == 0
        assert _queue(conn)[0]["attempts"] == attempt
        _make_due(conn)
    agent.reset_llm_breaker()
    assert agent.load_tone(conn, completer=timeout) == 1
    assert _tone_row(conn, "CVE-2026-0001")["tone_method"] == "heuristic"
    assert _queue(conn) == []
    assert agent._LLM_METRICS["tone.fallback"] == 1


def test_due_retries_go_first(conn):
    for n in range(1, 4):
        _mention(conn, f"CVE-2026-000{n}")
    llm_queue.record_failure(conn, "tone", "CVE-2026-0001", error_kind="timeout")
    _make_due(conn)
    targets = agent.select_tone_targets(conn, limit=2)
    assert targets[0]["cve_id"] == "CVE-2026-0001"


def test_saturation_opens_the_breaker_and_leaves_the_rest_untouched(conn):
    for n in range(1, 6):
        _mention(conn, f"CVE-2026-000{n}")
    calls = []

    def saturated(prompt, **kw):
        calls.append(prompt)
        raise llm.LlmCallError("qwen3.6 concurrency limit: max 5 simultaneous requests", kind="rate_limit")

    agent.load_tone(conn, batch_size=1, completer=saturated)

    assert len(calls) == agent.RERANK_MAX_FAILURES
    assert len(_queue(conn)) == agent.RERANK_MAX_FAILURES  # only the ones actually sent
    assert agent._LLM_METRICS["tone.skipped_breaker"] == 5 - agent.RERANK_MAX_FAILURES


def test_bad_json_does_not_open_the_breaker(conn):
    for n in range(1, 4):
        _mention(conn, f"CVE-2026-000{n}")
    calls = []

    def prose(prompt, **kw):
        calls.append(prompt)
        return "Sorry, no JSON today"

    agent.load_tone(conn, batch_size=1, completer=prose)
    assert len(calls) == 3
    assert {row["last_error_kind"] for row in _queue(conn)} == {"invalid_json"}


# -- rerank ---------------------------------------------------------------------
class _Session:
    def __init__(self, content):
        self.content = content

    def get(self, url, params=None, headers=None, timeout=None):
        class R:
            status_code = 200
            content = self.content

            def raise_for_status(self):
                return None
        return R()


def _rerank_ok(prompt):
    n = sum(1 for line in prompt.splitlines() if line.strip()[:2].rstrip(".").isdigit())
    return json.dumps([{"i": i + 1, "cve_id": "CVE-2026-9001", "relevant": True} for i in range(n)])


def test_failed_rerank_is_queued_with_its_entry_and_no_regex_fallback(conn):
    session = _Session((FEEDS / "example_rss.xml").read_bytes())

    def down(prompt):
        raise llm.LlmCallError("timeout", kind="timeout")

    nuevas = agent.load_rss(conn, ["https://feeds.example.com/rss"], session=session,
                            rerank=True, completer=down)

    assert nuevas == {}  # no immediate regex fallback any more
    rows = _queue(conn, "rerank")
    assert rows and all(r["last_error_kind"] == "timeout" for r in rows)
    payload = rows[0]["payload"]
    payload = json.loads(payload) if isinstance(payload, str) else payload
    assert payload["feed"] == "https://feeds.example.com/rss" and payload["url"] == rows[0]["item_key"]


def test_queued_rerank_is_drained_after_it_left_the_feed(conn):
    session = _Session((FEEDS / "example_rss.xml").read_bytes())
    agent.load_rss(conn, ["https://feeds.example.com/rss"], session=session, rerank=True,
                   completer=lambda p: (_ for _ in ()).throw(llm.LlmCallError("x", kind="empty")))
    queued = {r["item_key"] for r in _queue(conn, "rerank")}
    assert queued
    _make_due(conn)
    agent.reset_llm_breaker()

    nuevas = agent.load_rss(conn, [], session=session, rerank=True, completer=_rerank_ok)

    assert nuevas.get("CVE-2026-9001")
    assert _queue(conn) == []
    marked = {r["url"] for r in conn.execute("SELECT url FROM reranked_urls").fetchall()}
    assert queued <= marked
    kinds = {r["kind"] for r in conn.execute("SELECT kind FROM media_mentions").fetchall()}
    assert kinds == {"press"}


def test_exhausted_rerank_falls_back_to_regex_and_is_marked(conn, monkeypatch):
    monkeypatch.setenv("LLM_RETRY_MAX_ATTEMPTS", "1")
    session = _Session((FEEDS / "example_rss.xml").read_bytes())

    def down(prompt):
        raise llm.LlmCallError("timeout", kind="timeout")

    nuevas = agent.load_rss(conn, ["https://feeds.example.com/rss"], session=session,
                            rerank=True, completer=down)
    assert nuevas  # the regex found the explicit CVE ids
    assert _queue(conn) == []
    assert conn.execute("SELECT count(*) c FROM reranked_urls").fetchone()["c"] > 0
    assert agent._LLM_METRICS["rerank.fallback"] > 0


# -- metrics --------------------------------------------------------------------
def test_run_reports_llm_metrics_without_flagging_the_cycle(db_file, tmp_path, monkeypatch):
    sources = tmp_path / "sources.yaml"
    sources.write_text("sources:\n  rss: []\n  attention:\n    enabled: false\n", encoding="utf-8")
    conn = get_db(db_file)
    _mention(conn, "CVE-2026-0001")
    conn.commit()
    conn.close()

    summary = agent.run(skip_kev=True, skip_epss=True, skip_github=True, skip_attention=True,
                        db_path=db_file, sources_path=sources,
                        completer=_raiser(llm.LlmCallError("429", kind="rate_limit")))

    assert summary["llm"]["tone.requeued"] == 1
    assert summary["llm"]["tone.fail.rate_limit"] == 1
    assert summary["llm"]["queue.tone"] == 1
    assert not _has_errors(summary["llm"])
