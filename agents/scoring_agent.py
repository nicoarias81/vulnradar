"""
Scoring Agent — computes Hype and Reality for enriched CVEs
"""
import sys
import json
import hashlib
from contextlib import contextmanager
from functools import wraps
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.db import get_db
from core.models import Score
from core.normalizer import build_signals
from core.scoring import score_cve, exploitation_state, evidence_assessment, priority_assessment, PRIORITY_POLICY
from core.evidence import EVIDENCE_JOIN_SQL, run_source

SCORE_BATCH_SIZE = 2000


@contextmanager
def scoring_lock(conn):
    """Session mutex shared by the regular scorer and targeted backfill writes."""
    conn.execute("SELECT pg_advisory_lock(hashtext(current_schema()||'.vulnradar.scoring'))")
    try:
        yield
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.execute("SELECT pg_advisory_unlock(hashtext(current_schema()||'.vulnradar.scoring'))")


def serialized(fn):
    @wraps(fn)
    def call(conn,*args,**kwargs):
        with scoring_lock(conn):
            return fn(conn,*args,**kwargs)
    return call
# Bump whenever formulas, normalization or category thresholds change.
SCORING_VERSION = PRIORITY_POLICY
INPUT_HASH_SQL = f"""md5(jsonb_build_array(
    '{SCORING_VERSION}', c.cvss_score, c.cvss_vector,
    e.in_kev, CASE WHEN left(e.epss_date,10) >= to_char(CURRENT_TIMESTAMP - INTERVAL '7 days','YYYY-MM-DD') AND left(e.epss_date,10) <= to_char(CURRENT_TIMESTAMP,'YYYY-MM-DD') THEN e.epss ELSE NULL END,
    e.wild_confirmation, e.ransomware_use, e.exploitdb_poc_count, e.validated_poc_count, e.poc_count,
    COALESCE(active_media.media_count,0),
    CASE WHEN active_media.media_count>0 THEN e.tone_score ELSE 0 END,
    CASE WHEN active_media.media_count>0 THEN e.branding ELSE 0 END,
    e.epss_date, e.epss_model, e.tone_method, e.tone_model,
    COALESCE(evidence_features.corroborated_exploit_count,0),
    COALESCE(evidence_features.independent_confirmations,0),
    COALESCE(evidence_features.recent_exploitation,false),
    COALESCE(evidence_features.documented_campaign,false),
    evidence_features.latest_activity_date, evidence_features.evidence_fingerprint,
    COALESCE(evidence_features.trusted_exploitation,false)
)::text)"""

# LEFT JOIN enrichments: a PUBLISHED CVE with no signal yet (no enrichments row,
# e.g. published after the day's EPSS file) is scored right away as Unknown and
# rescored when a signal lands, instead of staying out of the dashboard.
SELECT_ENRICHED = f"""
    SELECT c.cve_id, c.cvss_score, c.cvss_vector, c.cvss_source,
           e.in_kev,
           CASE WHEN left(e.epss_date,10) >= to_char(CURRENT_TIMESTAMP - INTERVAL '7 days','YYYY-MM-DD') AND left(e.epss_date,10) <= to_char(CURRENT_TIMESTAMP,'YYYY-MM-DD') THEN e.epss ELSE NULL END AS epss,
           e.epss_date, e.epss_model, e.wild_confirmation, e.ransomware_use,
           e.exploitdb_poc_count, e.validated_poc_count, e.poc_count,
           COALESCE(active_media.media_count,0) AS media_count,
           CASE WHEN active_media.media_count>0 THEN e.tone_score ELSE 0 END AS tone_score,
           CASE WHEN active_media.media_count>0 THEN e.branding ELSE 0 END AS branding,
           e.tone_method, e.tone_model,
           evidence_features.corroborated_exploit_count, evidence_features.independent_confirmations, evidence_features.trusted_exploitation,
           evidence_features.recent_exploitation, evidence_features.documented_campaign,
           evidence_features.latest_activity_date, evidence_features.evidence_fingerprint, evidence_features.reviewed_reports,
           {INPUT_HASH_SQL} AS new_input_hash,
           s.hype AS previous_hype, s.reality AS previous_reality,
           s.category AS previous_category, s.cve_id AS previous_id,
           s.algorithm_version AS previous_algorithm_version
    FROM cves c
    LEFT JOIN enrichments e ON e.cve_id=c.cve_id
    LEFT JOIN scores s ON s.cve_id=c.cve_id
    LEFT JOIN (
        SELECT cve_id, count(DISTINCT COALESCE(story_key,url)) AS media_count
        FROM media_mentions
        WHERE kind='press' AND published >= to_char(CURRENT_TIMESTAMP-INTERVAL '30 days','YYYY-MM-DD')
          AND left(published,10) <= to_char(CURRENT_TIMESTAMP,'YYYY-MM-DD')
        GROUP BY cve_id
    ) active_media ON active_media.cve_id=c.cve_id
    {EVIDENCE_JOIN_SQL}
    WHERE c.record_state='PUBLISHED'
      AND (c.raw_json IS NOT NULL OR c.published IS NOT NULL OR c.description IS NOT NULL OR c.cvss_score IS NOT NULL)
      AND (s.input_hash IS DISTINCT FROM {INPUT_HASH_SQL} OR NOT EXISTS (
          SELECT 1 FROM score_evaluations se WHERE se.cve_id=c.cve_id AND se.input_hash={INPUT_HASH_SQL}))
"""

UPSERT_SQL = """
    INSERT INTO scores (cve_id, hype, reality, category, input_hash, exploitation_state, completeness, algorithm_version, priority_available)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(cve_id) DO UPDATE SET
        hype = excluded.hype,
        reality = excluded.reality,
        category = excluded.category,
        input_hash = excluded.input_hash,
        exploitation_state = excluded.exploitation_state,
        completeness = excluded.completeness,
        algorithm_version = excluded.algorithm_version,
        priority_available = excluded.priority_available,
        calculated_at = CURRENT_TIMESTAMP
"""


INSERT_HISTORY_SQL = """
    INSERT INTO score_history (cve_id, hype, reality, category, algorithm_version, input_snapshot, input_hash, exploitation_state)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
"""


def _changed(prev, score) -> bool:
    """True when the current score differs from the new one.

    Within a policy version, history is written when hype, reality or category changes: recording every
    identical recalculation would fill the table with 398k rows per cycle.
    """
    if prev is None:
        return True
    return (abs(float(prev[0] or 0) - score.hype) > 1e-9
            or abs(float(prev[1] or 0) - score.reality) > 1e-9
            or prev[2] != score.category)


def _flush_history(conn, rows) -> None:
    if rows:
        conn.executemany(INSERT_HISTORY_SQL, rows)


@serialized
def score_all(conn) -> int:
    """Score changed inputs only, with keyset pagination and bounded bulk writes.

    SQL compares versioned input fingerprints; unchanged rows never enter Python.
    A formula version bump invalidates previous fingerprints on the next pass.
    Returns the number of recalculated CVEs.
    """
    _prepare_scoring_queue(conn)
    last = ""
    count = 0
    while True:
        queued = conn.execute("""
            SELECT cve_id FROM scoring_queue WHERE cve_id > ? ORDER BY cve_id LIMIT ?
        """, (last, SCORE_BATCH_SIZE)).fetchall()
        if not queued:
            break
        ids = [r["cve_id"] for r in queued]
        # Delete in the scoring transaction. A concurrent source trigger waits
        # and re-inserts after commit, so an input change cannot be lost.
        conn.execute("DELETE FROM scoring_queue WHERE cve_id = ANY(?)", (ids,))
        rows = conn.execute(
            SELECT_ENRICHED + " AND c.cve_id = ANY(?) ORDER BY c.cve_id", (ids,)
        ).fetchall()
        _score_rows(conn, rows)
        conn.commit()
        count += len(rows)
        last = ids[-1]
    conn.commit()
    return count


def _score_rows(conn, rows) -> None:
    history, current, evaluations = [], [], []
    for row in rows:
        signals = build_signals(row, row)
        score = Score(cve_id=row["cve_id"], **score_cve(signals))
        previous = None if row["previous_id"] is None else (
            row["previous_hype"], row["previous_reality"], row["previous_category"]
        )
        values = (score.cve_id, score.hype, score.reality, score.category)
        state = exploitation_state(signals)
        completeness = round(1-len(signals.get('missing_fields',[]))/3,3)
        snapshot = {'signals':signals,'assessment':evidence_assessment(signals),'priority':priority_assessment(signals),'reviewed_reports':row['reviewed_reports'] or [],'epss_date':row['epss_date'],'epss_model':row['epss_model'],
                        'cvss_source':row['cvss_source'],'tone_method':row['tone_method'], 'tone_model':row['tone_model']}
        # Kept on its own column so the daily-average chart does not parse every
        # evaluation snapshot (measured on 300k rows: aggregate 2.2 s -> 0.3 s).
        current.append((*values, row["new_input_hash"], state, completeness, SCORING_VERSION,
                        bool(snapshot['priority']['available'])))
        evaluations.append((score.cve_id,row['new_input_hash'],SCORING_VERSION,json.dumps(snapshot,default=str),score.hype,score.reality,score.category))
        if _changed(previous, score) or row.get('previous_algorithm_version')!=SCORING_VERSION:
            history.append((*values, SCORING_VERSION, json.dumps(snapshot,default=str), row['new_input_hash'], state))
    if current:
        conn.executemany(UPSERT_SQL, current)
        # One evaluation per CVE: the rescore replaces the snapshot of the
        # previous inputs. Nothing reads an evaluation whose hash is not the
        # current one, and the time series lives in `score_history`.
        conn.executemany('''INSERT INTO score_evaluations(cve_id,input_hash,algorithm_version,input_snapshot,hype,reality,category)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                input_hash=excluded.input_hash, algorithm_version=excluded.algorithm_version,
                evaluated_at=CURRENT_TIMESTAMP, input_snapshot=excluded.input_snapshot,
                hype=excluded.hype, reality=excluded.reality, category=excluded.category''', evaluations)
    _flush_history(conn, history)


def _set_scoring_state(conn, key, value):
    conn.execute("""
        INSERT INTO sync_state(key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP
    """, (key, value))


def _prepare_scoring_queue(conn):
    """Initialize formula changes and refresh rolling windows once per day."""
    states = {r["key"]: r["value"] for r in conn.execute(
        "SELECT key, value FROM sync_state WHERE key IN ('scoring.query_hash', 'scoring.daily_sweep')")}
    query_hash = hashlib.sha256(SELECT_ENRICHED.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    daily = states.get("scoring.daily_sweep")
    daily_due = True
    if daily:
        try:
            daily_due = now - datetime.fromisoformat(daily) >= timedelta(hours=24)
        except ValueError:
            pass
    if states.get("scoring.query_hash") != query_hash or daily_due:
        conn.execute("""
            INSERT INTO scoring_queue(cve_id)
            SELECT cve_id FROM cves WHERE record_state='PUBLISHED'
            ON CONFLICT(cve_id) DO NOTHING
        """)
        # Move the marker only when the sweep was actually enqueued: resetting
        # it every cycle would keep pushing the 24h window forward and the
        # daily sweep would never run again.
        _set_scoring_state(conn, "scoring.daily_sweep", now.isoformat())
    _set_scoring_state(conn, "scoring.query_hash", query_hash)
    conn.commit()


@serialized
def score_cves(conn, cve_ids: list) -> int:
    """Recomputes only the given CVEs: 398k rows per run is not viable."""
    ids = sorted({i for i in (cve_ids or []) if i})
    if not ids:
        return 0
    count = 0
    for start in range(0, len(ids), SCORE_BATCH_SIZE):
        rows = conn.execute(
            SELECT_ENRICHED + " AND c.cve_id = ANY(?) ORDER BY c.cve_id",
            (ids[start:start + SCORE_BATCH_SIZE],),
        ).fetchall()
        _score_rows(conn, rows)
        count += len(rows)
    return count


def run(db_path=None):
    conn = get_db(db_path)
    try:
        from agents.reviewed_reports import sync_reviewed_reports
        reviewed = run_source(conn, 'reviewed-public-report', lambda: sync_reviewed_reports(conn))
        print('Reviewed public reports:', reviewed)
        count = score_all(conn)
        conn.commit()
    finally:
        conn.close()
    print(f"Scoring completado: {count} CVEs.")
    return {'recalculated': count, 'reviewed_reports': reviewed}


if __name__ == "__main__":
    from core.db import init_db

    init_db()
    run()
