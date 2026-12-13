"""Retention for tables that only grow and that nothing reads back after a while.

The worker calls `prune` once per cycle. With the indexes below the deletes are
cheap when there is nothing to remove.

- `score_evaluations`: one row per (CVE, input hash). Every rescore adds one and
  nothing ever deleted them. Only the row matching the current `scores.input_hash`
  is read (dashboard detail), so older rows are kept for RETENTION days and then
  dropped. `score_history` is the real time series and is never pruned here.
- `reranked_urls`: the "already reranked" cache for feed entries. Feeds rotate,
  so URLs older than their window never come back.
- `source_runs`: per-source run log.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

RETENTION_DAYS = {
    "score_evaluations": 90,
    "reranked_urls": 30,
    "source_runs": 90,
}

DELETE_STATEMENTS = {
    "score_evaluations": """
        DELETE FROM score_evaluations se
        WHERE se.evaluated_at < ?
          AND NOT EXISTS (
              SELECT 1 FROM scores s
              WHERE s.cve_id = se.cve_id AND s.input_hash = se.input_hash
          )
    """,
    "reranked_urls": "DELETE FROM reranked_urls WHERE reranked_at < ?",
    "source_runs": "DELETE FROM source_runs WHERE checked_at < ?",
}


def prune(conn, *, days=None, now=None) -> dict:
    """Delete rows older than their retention window. Returns rows deleted per table."""
    windows = dict(RETENTION_DAYS)
    if days:
        windows.update(days)
    now = now or datetime.now(timezone.utc)
    deleted = {}
    try:
        for table, statement in DELETE_STATEMENTS.items():
            cutoff = now - timedelta(days=windows[table])
            cursor = conn.execute(statement, (cutoff,))
            deleted[table] = max(cursor.rowcount, 0)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return deleted
