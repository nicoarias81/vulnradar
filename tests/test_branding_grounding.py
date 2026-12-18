"""Grounded brand attribution, search hit filtering, and idempotent repair."""
from agents.enrichment_agent import (
    apply_mention_brands,
    brand_is_grounded,
    contains_cve,
    entry_refers_to_cve,
    mentions_from_rerank,
    repair_ungrounded_mentions_and_brands,
    upsert_media_mentions,
    _heuristic_tone_result,
    _llm_tone_result,
)
from core.db import init_db, get_db, ensure_cve_stub


AXIS = "CVE-2026-90436"
LOG4J = "CVE-2021-44228"

def test_contains_cve_does_not_match_a_longer_neighbour_id():
    assert contains_cve("see CVE-2026-90436 today", AXIS)
    assert not contains_cve("Nginx overflow (CVE-2026-90439)", AXIS)
    assert not contains_cve("CVE-2026-904360", AXIS)


def test_brand_is_grounded_rejects_roundup_spillover_and_outlet_names():
    roundup = (
        "CISA Warns of 4 Exploited Flaws Linked to Ransomware, "
        "Cryptomining, and LLMjacking Attacks - The Hacker News"
    )
    assert not brand_is_grounded(AXIS, "LLMJacking", roundup)
    assert not brand_is_grounded(
        AXIS, "LLMJacking", "The Rise of LLMJacking: Stolen AI Compute",
        vendor="Apache Software Foundation", product="Apache Axis 1.x (EOL)",
    )
    assert brand_is_grounded(
        LOG4J, "Log4Shell",
        "CVE-2021-44228: Log4Shell (Apache Log4j RCE) Vulnerability - Huntress",
    )
    assert brand_is_grounded(LOG4J, "Log4Shell", "Log4Shell apocalypse!!!")
    assert not brand_is_grounded(
        "CVE-2017-5638", "BleepingComputer",
        "Apache Struts issue patched - BleepingComputer",
        source="BleepingComputer",
        vendor="Apache Software Foundation", product="Apache Struts",
    )
    # Brand next to this CVE is ok; the other CVE's brand is not.
    multi = "CVE-2026-90436 Axis RCE and CVE-2021-44228 Log4Shell in one briefing"
    assert not brand_is_grounded(AXIS, "Log4Shell", multi)
    assert brand_is_grounded(LOG4J, "Log4Shell", multi)


def test_entry_refers_to_cve_requires_the_id_in_the_hit():
    assert entry_refers_to_cve(AXIS, {
        "title": "Apache Axis 1.x, active exploit on CVE-2026-90436",
        "summary": "",
        "url": "https://example.com/axis",
    })
    assert not entry_refers_to_cve(AXIS, {
        "title": "The Rise of LLMJacking: Stolen AI Compute",
        "summary": "Cloud bills go up.",
        "url": "https://example.com/llmjacking",
    })
    assert not entry_refers_to_cve(AXIS, {
        "title": "Nginx 1.30.5 fix (CVE-2026-90439)",
        "summary": "",
        "url": "https://nginx.org/cve-2026-90439",
    })
    assert entry_refers_to_cve(AXIS, {
        "title": "CISA adds four flaws to KEV",
        "summary": "The list includes CVE-2026-90436 in Apache Axis.",
        "url": "https://example.com/kev",
    })


def test_tone_does_not_copy_a_brand_from_a_concatenated_roundup():
    item = {
        "cve_id": AXIS,
        "title": (
            "CISA Warns of 4 Exploited Flaws Linked to Ransomware, "
            "Cryptomining, and LLMjacking Attacks - The Hacker News\n"
            "Apache Axis 1.x, active exploit on CVE-2026-90436 - Meteora Web"
        ),
    }
    llm = _llm_tone_result(
        item,
        {"cve_id": AXIS, "tone_score": 7, "branding": True, "brand_name": "LLMJacking"},
        config=None,
    )
    assert llm["branding"] is False
    assert llm["brand_name"] is None
    assert llm["tone_score"] == 7.0

    heuristic = _heuristic_tone_result(item)
    assert heuristic["branding"] is False
    assert heuristic["brand_name"] is None


def test_mentions_from_rerank_does_not_attach_roundup_brand_to_the_wrong_cve():
    entries = [{
        "title": "CISA Warns of 4 Exploited Flaws Linked to Ransomware, Cryptomining, and LLMjacking Attacks",
        "summary": f"{AXIS} in Apache Axis. {LOG4J} mentioned in passing.",
        "url": "https://example.com/cisa-kev",
        "source": "The Hacker News",
    }]
    reranked = [{"cve_id": AXIS, "brand_name": "LLMJacking", "relevant": True}]
    mentions = mentions_from_rerank(entries, reranked)
    by_id = {m["cve_id"]: m for m in mentions}
    assert AXIS in by_id
    assert by_id[AXIS]["brand_name"] is None


def test_repair_drops_foreign_and_unrelated_mentions_and_clears_bad_brands(tmp_path):
    init_db(tmp_path)
    conn = get_db(tmp_path)
    ensure_cve_stub(conn, AXIS)
    ensure_cve_stub(conn, LOG4J)
    conn.execute(
        "UPDATE cves SET vendor=?, product=? WHERE cve_id=?",
        ("Apache Software Foundation", "Apache Axis 1.x (EOL)", AXIS),
    )
    conn.execute(
        "UPDATE cves SET vendor=?, product=? WHERE cve_id=?",
        ("Apache Software Foundation", "Apache Log4j2", LOG4J),
    )
    upsert_media_mentions(conn, [
        {"cve_id": AXIS, "url": "https://ex/axis", "title": "Apache Axis 1.x, active exploit on CVE-2026-90436", "source": "Meteora Web"},
        {"cve_id": AXIS, "url": "https://ex/axis-short", "title": "Critical Axis Flaw Under Active Exploitation", "source": "Wisevoter"},
        {"cve_id": AXIS, "url": "https://ex/nginx", "title": "Nginx overflow (CVE-2026-90439)", "source": "Hacker News"},
        {"cve_id": AXIS, "url": "https://ex/llm1", "title": "CISA Warns of 4 Exploited Flaws Linked to Ransomware, Cryptomining, and LLMjacking Attacks", "source": "The Hacker News"},
        {"cve_id": AXIS, "url": "https://ex/llm2", "title": "The Rise of LLMJacking: Stolen AI Compute", "source": "Google Cloud"},
        {"cve_id": AXIS, "url": "https://ex/ncentral", "title": "N-able Disables Cloud Services Following Disclosure of Able2Shell", "source": "Huntress"},
        {"cve_id": LOG4J, "url": "https://ex/l4j", "title": "CVE-2021-44228: Log4Shell (Apache Log4j RCE) Vulnerability", "source": "Huntress"},
        {"cve_id": LOG4J, "url": "https://ex/l4j2", "title": "Log4Shell: Wrap all your Log4j fixes before the holidays", "source": "wiz.io"},
        {"cve_id": LOG4J, "url": "https://ex/unrelated", "title": "OpenAI raises usage limits", "source": "BleepingComputer"},
    ])
    conn.execute(
        "UPDATE enrichments SET branding=1, brand_name=? WHERE cve_id=?",
        ("LLMJacking", AXIS),
    )
    conn.execute(
        "UPDATE enrichments SET branding=1, brand_name=? WHERE cve_id=?",
        ("Log4Shell", LOG4J),
    )
    conn.commit()

    first = repair_ungrounded_mentions_and_brands(conn)
    conn.commit()
    assert first["mentions_dropped"] >= 4

    axis_titles = [r["title"] for r in conn.execute(
        "SELECT title FROM media_mentions WHERE cve_id=? ORDER BY title", (AXIS,)
    ).fetchall()]
    assert axis_titles == [
        "Apache Axis 1.x, active exploit on CVE-2026-90436",
        "Critical Axis Flaw Under Active Exploitation",
    ]
    log_titles = {r["title"] for r in conn.execute(
        "SELECT title FROM media_mentions WHERE cve_id=?", (LOG4J,)
    ).fetchall()}
    assert "CVE-2021-44228: Log4Shell (Apache Log4j RCE) Vulnerability" in log_titles
    assert "Log4Shell: Wrap all your Log4j fixes before the holidays" in log_titles
    assert "OpenAI raises usage limits" not in log_titles

    axis = conn.execute("SELECT branding, brand_name, media_count FROM enrichments WHERE cve_id=?", (AXIS,)).fetchone()
    log4j = conn.execute("SELECT branding, brand_name, media_count FROM enrichments WHERE cve_id=?", (LOG4J,)).fetchone()
    assert axis["branding"] == 0
    assert axis["brand_name"] is None
    assert axis["media_count"] == 2
    assert log4j["brand_name"] == "Log4Shell"
    assert log4j["branding"] == 1
    assert log4j["media_count"] == 2

    second = repair_ungrounded_mentions_and_brands(conn)
    conn.commit()
    assert second["mentions_dropped"] == 0
    assert second["brands_cleared"] == 0
    conn.close()


def test_repair_preserves_single_cve_summary_attribution_but_drops_multi_topic(tmp_path):
    init_db(tmp_path)
    conn = get_db(tmp_path)
    try:
        ensure_cve_stub(conn, AXIS)
        conn.execute("UPDATE cves SET vendor=?, product=? WHERE cve_id=?",
                     ("Acme", "SecretServer", AXIS))
        upsert_media_mentions(conn, [
            {"cve_id": AXIS, "url": "https://example.com/single", "title": "Weekly roundup",
             "summary": f"Exploitation details for {AXIS}", "source": "Example"},
            {"cve_id": AXIS, "url": "https://example.com/multi", "title": "Weekly roundup",
             "summary": f"Stories about {AXIS} and {LOG4J}", "source": "Example"},
        ])
        stats = repair_ungrounded_mentions_and_brands(conn)
        urls = {r["url"] for r in conn.execute("SELECT url FROM media_mentions")}
        assert urls == {"https://example.com/single"}
        assert stats["mentions_dropped"] == 1
        assert stats["dropped_sample"][0]["url"] == "https://example.com/multi"
    finally:
        conn.close()


def test_apply_mention_brands_ignores_ungrounded_roundup_names(tmp_path):
    init_db(tmp_path)
    conn = get_db(tmp_path)
    written = apply_mention_brands(conn, [
        {
            "cve_id": AXIS,
            "title": "CISA Warns of 4 Exploited Flaws Linked to Ransomware, Cryptomining, and LLMjacking Attacks",
            "brand_name": "LLMJacking",
            "source": "The Hacker News",
        },
        {
            "cve_id": LOG4J,
            "title": "CVE-2021-44228: Log4Shell (Apache Log4j RCE) Vulnerability",
            "brand_name": "Log4Shell",
            "source": "Huntress",
        },
    ])
    assert written == 1
    row = conn.execute("SELECT brand_name FROM enrichments WHERE cve_id=?", (LOG4J,)).fetchone()
    assert row["brand_name"] == "Log4Shell"
    missing = conn.execute("SELECT brand_name FROM enrichments WHERE cve_id=?", (AXIS,)).fetchone()
    assert missing is None or not (missing["brand_name"] or "").strip()
    conn.close()
