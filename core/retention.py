"""Retention for tables that only grow and that nothing reads back after a while.

The worker calls `prune` once per cycle. With the indexes below the deletes are
cheap when there is nothing to remove, and they run in batches so the first run
on a large table does not hold one long transaction.

- `score_evaluations`: one row per (CVE, input hash). Every rescore adds one and
  nothing ever deleted them. In production this was the whole database: 14.4M
  rows, 21 GB, in 33 days (~435k rows and ~650 MB per day, measured 2026-12-13),
  and it filled the server disk. Only the row matching the current
  `scores.input_hash` is read (dashboard detail, scoring cache), so older rows
  are kept for their window and then dropped; losing a cache row only costs one
  rescore if those exact inputs ever come back. `score_history` is the real time
  series and is never pruned here.
- `reranked_urls`: the "already reranked" cache for feed entries. Feeds rotate,
  so URLs older than their window never come back.
- `source_runs`: per-source run log.

Days per table can be overridden with `<TABLE>_RETENTION_DAYS` (for example
`SCORE_EVALUATIONS_RETENTION_DAYS=30`). Deleting marks space reusable inside the
table file but does not shrink it; `VACUUM FULL score_evaluations` returns it to
the disk, once, after a large first prune.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

RETENTION_DAYS = {
    "score_evaluations": 14,
    "reranked_urls": 30,
    "source_runs": 90,
}
BATCH_SIZE = 5000
BATCHES_PER_COMMIT = 40

# Candidates per table. `prune` deletes `ctid IN (<this>)`, LIMIT included, so
# the two halves share a snapshot.
CANDIDATE_SELECTS = {
    "score_evaluations": """
        SELECT se.ctid FROM score_evaluations se
        WHERE se.evaluated_at < ?
          AND NOT EXISTS (
              SELECT 1 FROM scores s
              WHERE s.cve_id = se.cve_id AND s.input_hash = se.input_hash
          )
        LIMIT ?
    """,
    "reranked_urls": "SELECT ctid FROM reranked_urls WHERE reranked_at < ? LIMIT ?",
    "source_runs": "SELECT ctid FROM source_runs WHERE checked_at < ? LIMIT ?",
}


def retention_days(environ=None) -> dict:
    """Default windows, with `<TABLE>_RETENTION_DAYS` overrides."""
    environ = os.environ if environ is None else environ
    windows = dict(RETENTION_DAYS)
    for table, default in RETENTION_DAYS.items():
        raw = (environ.get(f"{table.upper()}_RETENTION_DAYS") or "").strip()
        if raw:
            windows[table] = int(raw)
    return windows


def _prune_table(conn, table, cutoff) -> int:
    # One statement per batch: the candidate ctids and the delete share a snapshot,
    # so a row that moves (only VACUUM FULL moves rows) cannot be hit by mistake.
    statement = f"DELETE FROM {table} WHERE ctid IN ({CANDIDATE_SELECTS[table]})"
    deleted, batches = 0, 0
    while True:
        removed = max(conn.execute(statement, (cutoff, BATCH_SIZE)).rowcount, 0)
        deleted += removed
        batches += 1
        if batches % BATCHES_PER_COMMIT == 0:
            conn.commit()
        if removed < BATCH_SIZE:
            break
    return deleted


def prune(conn, *, days=None, now=None) -> dict:
    """Delete rows older than their retention window. Returns rows deleted per table."""
    windows = retention_days()
    if days:
        windows.update(days)
    now = now or datetime.now(timezone.utc)
    deleted = {}
    try:
        for table in CANDIDATE_SELECTS:
            cutoff = now - timedelta(days=windows[table])
            deleted[table] = _prune_table(conn, table, cutoff)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return deleted
