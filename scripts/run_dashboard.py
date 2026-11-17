"""Starts the dashboard: init the DB, seed the demo if needed, HTML server."""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.db import get_db, has_table
from scripts.seed_demo import seed


def _score_count() -> int:
    conn = get_db()
    try:
        row = conn.execute("SELECT COUNT(*) FROM scores").fetchone()
        return int(row[0])
    finally:
        conn.close()


def main() -> int:
    # Dashboards never run DDL. The worker (or `python -m core.db`) applies
    # schema.sql once; replaying it here deadlocks with score queries.
    conn = get_db()
    try:
        ready = has_table(conn, "cves") and has_table(conn, "scores")
    finally:
        conn.close()
    if not ready:
        print(
            "Database schema is not installed. Apply it once with: python -m core.db",
            file=sys.stderr,
        )
        return 1
    if os.getenv("SEED_DEMO", "1") != "0":
        print("Loading / updating demo CVEs...")
        seed()
        print(f"scores en DB: {_score_count()}")

    from dashboard.server import serve

    serve(host="0.0.0.0", port=8501)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
