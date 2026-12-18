"""Persistent retry queue for LLM work (tone batches and the feed rerank).

A failed LLM call (429, timeout, empty reply, cut or invalid JSON) no longer
falls back to the heuristic on the spot. The item goes into `llm_retry_queue`
with exponential backoff plus jitter (or the server's Retry-After when it is
longer) and is retried in a later cycle. Only after LLM_RETRY_MAX_ATTEMPTS
failures does the caller apply the heuristic, and the row is deleted.

The table lives in Postgres, so the queue survives restarts. Every write is an
upsert keyed by (task_kind, item_key): running a cycle twice or crashing in the
middle (the enrich transaction rolls back) leaves it consistent. Only rows of
this table are touched, never with DDL, so it adds no lock on the hot tables.

Env:
    LLM_RETRY_MAX_ATTEMPTS  failures before the heuristic (default 6)
    LLM_RETRY_BASE_SECONDS  first backoff (default 300)
    LLM_RETRY_MAX_SECONDS   backoff ceiling (default 21600 = 6 h)

With the defaults the waits after failures 1..5 are up to 5, 10, 20, 40 and
80 min (jitter picks 50-100 % of each): the 6th and last attempt comes
~1.3-2.6 h after the first, rounded up to the 15-minute worker cycle.
"""
from __future__ import annotations

import json
import os
import random
from typing import Callable, Iterable, Optional

TONE = "tone"
RERANK = "rerank"

DEFAULT_MAX_ATTEMPTS = 6
DEFAULT_BASE_SECONDS = 300.0
DEFAULT_MAX_SECONDS = 21600.0


def _env_number(name: str, default, cast):
    try:
        value = cast(os.environ.get(name) or default)
    except ValueError:
        return default
    return value if value > 0 else default


def max_attempts() -> int:
    return _env_number("LLM_RETRY_MAX_ATTEMPTS", DEFAULT_MAX_ATTEMPTS, int)


def backoff_seconds(attempts: int, *, retry_after: Optional[float] = None,
                    base: Optional[float] = None, cap: Optional[float] = None,
                    rng: Callable[[], float] = random.random) -> float:
    """Wait after the `attempts`-th failure: equal jitter over base * 2^(n-1),
    capped, never shorter than Retry-After (which is itself capped too)."""
    base = base if base is not None else _env_number("LLM_RETRY_BASE_SECONDS", DEFAULT_BASE_SECONDS, float)
    cap = cap if cap is not None else _env_number("LLM_RETRY_MAX_SECONDS", DEFAULT_MAX_SECONDS, float)
    exp = min(cap, base * (2 ** max(0, int(attempts) - 1)))
    delay = exp / 2 + rng() * exp / 2
    if retry_after is not None and retry_after > delay:
        delay = min(cap, float(retry_after))
    return round(delay, 3)


def record_failure(conn, task_kind: str, item_key: str, *, error_kind: str,
                   message: str = "", retry_after: Optional[float] = None,
                   payload: Optional[dict] = None,
                   rng: Callable[[], float] = random.random) -> dict:
    """One more failed attempt. Returns {attempts, exhausted, delay}.

    When the item reaches max_attempts the row is deleted and `exhausted` is
    True: the caller applies the heuristic. Otherwise it is rescheduled.
    """
    row = conn.execute(
        """
        INSERT INTO llm_retry_queue
            (task_kind, item_key, attempts, last_error_kind, last_error, payload)
        VALUES (?, ?, 1, ?, ?, ?)
        ON CONFLICT (task_kind, item_key) DO UPDATE SET
            attempts = llm_retry_queue.attempts + 1,
            last_error_kind = excluded.last_error_kind,
            last_error = excluded.last_error,
            payload = COALESCE(excluded.payload, llm_retry_queue.payload),
            updated_at = CURRENT_TIMESTAMP
        RETURNING attempts
        """,
        (task_kind, item_key, error_kind, (message or "")[:500],
         json.dumps(payload, default=str) if payload is not None else None),
    ).fetchone()
    attempts = int(row["attempts"])
    if attempts >= max_attempts() or error_kind == "length":
        # core.llm already expanded a truncated response once. Apply the
        # heuristic instead of repeating the same doomed request for 6 cycles.
        conn.execute("DELETE FROM llm_retry_queue WHERE task_kind = ? AND item_key = ?",
                     (task_kind, item_key))
        return {"attempts": attempts, "exhausted": True, "delay": None}
    delay = backoff_seconds(attempts, retry_after=retry_after, rng=rng)
    conn.execute(
        "UPDATE llm_retry_queue SET next_attempt_at = CURRENT_TIMESTAMP + make_interval(secs => ?) "
        "WHERE task_kind = ? AND item_key = ?",
        (delay, task_kind, item_key),
    )
    return {"attempts": attempts, "exhausted": False, "delay": delay}


def record_success(conn, task_kind: str, item_keys: Iterable[str]) -> int:
    """Drops the rows of items the LLM answered. Returns how many had been
    queued (successful retries)."""
    keys = [key for key in dict.fromkeys(item_keys) if key]
    if not keys:
        return 0
    rows = conn.execute(
        "DELETE FROM llm_retry_queue WHERE task_kind = ? AND item_key = ANY(?) RETURNING item_key",
        (task_kind, keys),
    ).fetchall()
    return len(rows)


def waiting_keys(conn, task_kind: str, item_keys: Iterable[str]) -> set:
    """Keys still inside their backoff window: not to be sent this cycle."""
    keys = [key for key in dict.fromkeys(item_keys) if key]
    if not keys:
        return set()
    rows = conn.execute(
        "SELECT item_key FROM llm_retry_queue WHERE task_kind = ? AND item_key = ANY(?) "
        "AND next_attempt_at > CURRENT_TIMESTAMP",
        (task_kind, keys),
    ).fetchall()
    return {row["item_key"] for row in rows}


def due_items(conn, task_kind: str, limit: int, exclude: Iterable[str] = ()) -> list:
    """Due rows, oldest first: [{item_key, attempts, payload}]."""
    rows = conn.execute(
        """
        SELECT item_key, attempts, payload FROM llm_retry_queue
        WHERE task_kind = ? AND next_attempt_at <= CURRENT_TIMESTAMP
          AND NOT (item_key = ANY(?))
        ORDER BY next_attempt_at, item_key
        LIMIT ?
        """,
        (task_kind, list(exclude or ()), max(0, int(limit))),
    ).fetchall()
    out = []
    for row in rows:
        payload = row["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        out.append({"item_key": row["item_key"], "attempts": row["attempts"], "payload": payload})
    return out


def pending_counts(conn) -> dict:
    rows = conn.execute(
        "SELECT task_kind, count(*) AS n FROM llm_retry_queue GROUP BY task_kind"
    ).fetchall()
    return {row["task_kind"]: int(row["n"]) for row in rows}
