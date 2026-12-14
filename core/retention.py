"""Retention for tables that only grow and that nothing reads back after a while.

The worker calls `prune` once per cycle. With the indexes below the deletes are
cheap when there is nothing to remove, and they run in batches so the first run
on a large table does not hold one long transaction.

- `reranked_urls`: the "already reranked" cache for feed entries. Feeds rotate,
  so URLs older than their window never come back.
- `source_runs`: per-source run log.

`score_evaluations` is not here any more. It used to keep one row per (CVE,
input hash): every rescore added one and nothing deleted them, which made it
the whole database (14.4M rows, 21 GB in 33 days, ~650 MB per day, measured
2026-12-13) and filled the server disk. A time window only capped it at
14 days of growth. Since one row per CVE is kept and a rescore replaces it
(`core.db._one_evaluation_per_cve`), the table has a fixed size.

`score_history` is the time series and is never pruned here.

Days per table can be overridden with `<TABLE>_RETENTION_DAYS` (for example
`RERANKED_URLS_RETENTION_DAYS=7`). Deleting marks space reusable inside the
table but does not shrink it; `VACUUM FULL <table>` returns it to the disk, once,
after a large first prune.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

RETENTION_DAYS = {
    "reranked_urls": 30,
    "source_runs": 90,
}
BATCH_SIZE = 5000
BATCHES_PER_COMMIT = 40

# Candidates per table: an index scan on the timestamp column, oldest first,
# with no join. The planner will not use that index once an anti-join against
# another table is in the same statement (it prefers the primary key and
# materialises the whole other index for every batch), which made a batch take
# about a second on 14M rows instead of a few milliseconds.
CANDIDATE_SELECTS = {
    "reranked_urls": "SELECT ctid FROM reranked_urls WHERE reranked_at < ? LIMIT ?",
    "source_runs": "SELECT ctid FROM source_runs WHERE checked_at < ? LIMIT ?",
}

# The delete repeats the age test on the row itself, so a ctid that was recycled
# into a newer row between the two statements cannot delete that row. Only
# VACUUM FULL moves rows, and it takes an exclusive lock while it does.
DELETE_CONDITIONS = {
    "reranked_urls": "t.reranked_at < ?",
    "source_runs": "t.checked_at < ?",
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
    select = CANDIDATE_SELECTS[table]
    delete = f"DELETE FROM {table} t WHERE t.ctid = ANY(?::tid[]) AND {DELETE_CONDITIONS[table]}"
    deleted, batches = 0, 0
    while True:
        rows = conn.execute(select, (cutoff, BATCH_SIZE)).fetchall()
        if not rows:
            break
        # psycopg returns ctid as text like "(0,12)".
        ctids = "{" + ",".join(f'"{row[0]}"' for row in rows) + "}"
        deleted += max(conn.execute(delete, (ctids, cutoff)).rowcount, 0)
        batches += 1
        if batches % BATCHES_PER_COMMIT == 0:
            conn.commit()
        if len(rows) < BATCH_SIZE:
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
