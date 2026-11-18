"""Global cap on simultaneous LLM calls (chat completions and the feed rerank).

The upstream behind LiteLLM (NaN) answers 429 once an account has more than a
handful of requests in flight ("concurrency limit: max 5 simultaneous
requests"). Every call from this repo goes through `slot()`.

Two layers:
- a `threading.BoundedSemaphore`, so threads of one process share the cap;
- Postgres session advisory locks (one lock per slot), so every process that
  talks to the same database shares it too: the worker, a manual
  `python agents/enrichment_agent.py` run, a second replica. A crashed process
  loses its connection and Postgres frees the slot by itself.

The advisory locks use the two-int form with their own namespace, so they never
meet the table locks of the cycle nor the `hashtext()` lock of init_db. Slots
are taken with `pg_try_advisory_lock` in a polling loop with a deadline: there
is no blocking wait inside Postgres, so this cannot deadlock.

Limit: the cap only covers clients of this repo. Other apps sharing the same
upstream account (llm-gateway, on 17-nov-2026) count against NaN's limit too.

Env:
    LLM_MAX_CONCURRENCY    slots (default 5)
    LLM_SLOT_WAIT_SECONDS  max wait for a slot before failing (default 120)
    LLM_LIMITER            auto | postgres | local   (auto = postgres when
                           DATABASE_URL is set, otherwise local)
"""
from __future__ import annotations

import os
import random
import threading
import time
from contextlib import contextmanager
from typing import Callable, Iterator, Optional

# 'VRLM' as int4: the classid of every slot lock (objid = slot number).
LOCK_NAMESPACE = 0x56524C4D

DEFAULT_MAX_CONCURRENCY = 5
DEFAULT_SLOT_WAIT_SECONDS = 120.0


class SlotTimeout(RuntimeError):
    """No LLM slot freed up before the deadline."""


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.environ.get(name) or default))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return max(0.0, float(os.environ.get(name) or default))
    except ValueError:
        return default


class LlmLimiter:
    def __init__(
        self,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        wait_seconds: float = DEFAULT_SLOT_WAIT_SECONDS,
        backend: str = "local",
        connect: Optional[Callable[[], object]] = None,
        poll_seconds: float = 0.5,
    ):
        self.max_concurrency = max(1, int(max_concurrency))
        self.wait_seconds = float(wait_seconds)
        self.backend = backend
        self._connect = connect
        self._poll = poll_seconds
        self._local = threading.BoundedSemaphore(self.max_concurrency)
        self._warned = False
        self.waits = 0  # times a caller had to wait for a slot

    @contextmanager
    def slot(self) -> Iterator[Optional[int]]:
        deadline = time.monotonic() + self.wait_seconds
        if not self._local.acquire(blocking=False):
            self.waits += 1
            if not self._local.acquire(timeout=max(0.0, deadline - time.monotonic())):
                raise SlotTimeout(
                    f"no LLM slot free in {self.wait_seconds:.0f}s "
                    f"(max {self.max_concurrency} in this process)")
        try:
            conn, number = self._acquire_shared(deadline)
            try:
                yield number
            finally:
                self._release_shared(conn, number)
        finally:
            self._local.release()

    # -- Postgres layer -----------------------------------------------------
    def _acquire_shared(self, deadline: float):
        if self.backend != "postgres" or self._connect is None:
            return None, None
        try:
            conn = self._connect()
        except Exception as exc:
            # The cap in this process still holds; a DB blip must not stop the LLM.
            if not self._warned:
                print(f"llm-limiter: postgres unavailable ({type(exc).__name__}); "
                      f"process-local cap only")
                self._warned = True
            return None, None
        slots = list(range(self.max_concurrency))
        waited = False
        try:
            while True:
                random.shuffle(slots)
                for number in slots:
                    row = conn.execute(
                        "SELECT pg_try_advisory_lock(%s, %s)", (LOCK_NAMESPACE, number)
                    ).fetchone()
                    if row and row[0]:
                        return conn, number
                if not waited:
                    self.waits += 1
                    waited = True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SlotTimeout(
                        f"no LLM slot free in {self.wait_seconds:.0f}s "
                        f"(max {self.max_concurrency} across processes)")
                time.sleep(min(remaining, self._poll * (0.5 + random.random())))
        except BaseException:
            _close(conn)
            raise

    @staticmethod
    def _release_shared(conn, number) -> None:
        if conn is None:
            return
        try:
            conn.execute("SELECT pg_advisory_unlock(%s, %s)", (LOCK_NAMESPACE, number))
        except Exception:
            pass  # closing the session frees the lock anyway
        _close(conn)


def _close(conn) -> None:
    try:
        conn.close()
    except Exception:
        pass


def _pg_connect():
    import psycopg

    from core.db import database_url

    return psycopg.connect(database_url(), autocommit=True, connect_timeout=5)


_LIMITER: Optional[LlmLimiter] = None
_LIMITER_LOCK = threading.Lock()


def get_limiter() -> LlmLimiter:
    """Process-wide limiter built from the env on first use."""
    global _LIMITER
    with _LIMITER_LOCK:
        if _LIMITER is None:
            mode = (os.environ.get("LLM_LIMITER") or "auto").strip().lower()
            if mode == "auto":
                mode = "postgres" if (os.environ.get("DATABASE_URL") or "").strip() else "local"
            _LIMITER = LlmLimiter(
                max_concurrency=_env_int("LLM_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY),
                wait_seconds=_env_float("LLM_SLOT_WAIT_SECONDS", DEFAULT_SLOT_WAIT_SECONDS),
                backend="postgres" if mode == "postgres" else "local",
                connect=_pg_connect if mode == "postgres" else None,
            )
        return _LIMITER


def reset_limiter() -> None:
    """Tests: rebuild from the env on the next call."""
    global _LIMITER
    with _LIMITER_LOCK:
        _LIMITER = None


def slot():
    return get_limiter().slot()
