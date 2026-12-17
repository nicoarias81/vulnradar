"""
Autonomous worker: sync → enrich → intel → score → alert, in a loop.

It needs no manual commands. Interval: SYNC_INTERVAL_MINUTES (default 15).
Usage:
    python scripts/run_worker.py
    python scripts/run_worker.py --once
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.db import get_db, init_db

DEFAULT_INTERVAL = 15
KEEP_EVENTS = 400


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_event(agent: str, event_type: str, details: str, status: str = "SUCCESS") -> None:
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO agent_events (agent, event_type, details, status)
            VALUES (?, ?, ?, ?)
            """,
            (agent, event_type, details[:2000], status),
        )
        conn.execute(
            """
            DELETE FROM agent_events WHERE id NOT IN (
                SELECT id FROM (
                    SELECT id FROM agent_events ORDER BY id DESC LIMIT ?
                ) keep
            )
            """,
            (KEEP_EVENTS,),
        )
        conn.commit()
    finally:
        conn.close()
    print(f"[{_now()}] {agent} {event_type} {status} {details}", flush=True)


def _safe_log(agent: str, event_type: str, details: str, status: str = "SUCCESS") -> None:
    """Logging must not take down the process when the database is briefly down."""
    try:
        log_event(agent, event_type, details, status)
    except Exception as exc:
        print(f"[{_now()}] {agent} {event_type} {status} (log failed: {exc}) {details}", flush=True)


def _step(agent: str, event_type: str, fn):
    _safe_log(agent, event_type, "start", "RUNNING")
    try:
        result = fn()
        _safe_log(agent, event_type, str(result)[:1500], "PARTIAL" if _has_errors(result) else "SUCCESS")
        return result
    except Exception as exc:
        _safe_log(agent, event_type, f"{exc}\n{traceback.format_exc()[-800:]}", "ERROR")
        print(traceback.format_exc(), flush=True)
        return None


def _has_errors(result):
    if not isinstance(result, dict):
        return False
    return bool(result.get('error') or result.get('errors') or result.get('paginas_fallidas') or result.get('truncated')
                or any(_has_errors(value) for value in result.values() if isinstance(value, dict)))


def run_cycle() -> dict:
    """A full pass. Each step logs; one failure does not cancel the next ones.

    Schema migration is not done here. Replaying schema.sql takes
    AccessExclusiveLock on hot tables and deadlocks with dashboard reads.
    """
    summary = {}

    def do_sync():
        from agents.sync_agent import sync

        return sync(full=False)

    def do_enrich():
        from agents.enrichment_agent import run as enrich

        # Each cycle loads PoCs from a bounded batch (the GitHub API allows
        # 30 searches/min with a token). With the queue filtering out the loaded ones,
        # 100 per cycle covers the CVEs with press in under a day.
        try:
            limit = int(os.getenv("POC_BATCH", "100"))
        except ValueError:
            limit = 100
        return enrich(github_limit=limit)

    def do_score():
        from agents.scoring_agent import run as score

        result = score()
        return result if isinstance(result, dict) else "ok"

    def do_intel():
        from agents.intel_agent import run_daily, run_redhat

        conn = get_db()
        try:
            cycle_summary = run_daily(conn, hours=int(os.getenv("INTEL_INTERVAL_HOURS", "24")))
            # Red Hat runs every cycle: a CVE published this morning gets a
            # vendor severity within 15 minutes instead of tomorrow.
            if isinstance(cycle_summary, dict):
                cycle_summary["redhat"] = run_redhat(
                    conn, limit=int(os.getenv("REDHAT_LIMIT", "60")))
            conn.commit()
            return cycle_summary
        finally:
            conn.close()

    def do_alert():
        from agents.alert_agent import run as alert

        return alert()

    def do_prune():
        from core.db import get_db as connect
        from core.retention import prune

        conn = connect()
        try:
            return prune(conn)
        finally:
            conn.close()

    try:
        summary["sync"] = _step("sync", "SYNC", do_sync)
        summary["enrich"] = _step("enrich", "ENRICH", do_enrich)
        summary["intel"] = _step("intel", "INTEL", do_intel)
        summary["score"] = _step("score", "SCORE", do_score)
        summary["alert"] = _step("alert", "ALERT", do_alert)
        summary["prune"] = _step("worker", "PRUNE", do_prune)
        failed = [name for name, value in summary.items() if value is None or _has_errors(value)]
        if failed:
            _safe_log("worker", "CYCLE", "failed: " + ",".join(failed), "ERROR")
        else:
            _safe_log("worker", "CYCLE", "ciclo completo", "SUCCESS")
    except Exception as exc:
        # A transient database error at the cycle boundary used to kill the
        # process (init_db sat outside the per-step handler). Stay up and retry.
        _safe_log("worker", "CYCLE", f"{exc}\n{traceback.format_exc()[-800:]}", "ERROR")
        print(traceback.format_exc(), flush=True)
    return summary


def interval_seconds() -> int:
    raw = os.getenv("SYNC_INTERVAL_MINUTES", str(DEFAULT_INTERVAL))
    try:
        minutes = float(raw)
    except ValueError:
        minutes = DEFAULT_INTERVAL
    return max(60, int(minutes * 60))


def _migrate_at_startup() -> None:
    """Schema once per process. Lock errors retry inside init_db; other
    outages wait here so a blip does not exit the container."""
    delay = 15
    while True:
        try:
            init_db()
            return
        except Exception as exc:
            print(f"[{_now()}] schema migration failed: {exc}", flush=True)
            print(traceback.format_exc(), flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 120)


def loop() -> int:
    _migrate_at_startup()
    wait = interval_seconds()
    _safe_log("worker", "START", f"intervalo {wait}s", "INFO")
    while True:
        try:
            run_cycle()
        except Exception:
            print(traceback.format_exc(), flush=True)
        print(f"[{_now()}] sleep {wait}s", flush=True)
        time.sleep(wait)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="VulnRadar autonomous worker")
    parser.add_argument("--once", action="store_true", help="Un ciclo y sale (tests / debug)")
    args = parser.parse_args(argv)
    if args.once:
        init_db()
        run_cycle()
        return 0
    return loop()


if __name__ == "__main__":
    raise SystemExit(main())
