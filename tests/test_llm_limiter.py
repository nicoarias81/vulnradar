"""Global cap on simultaneous LLM calls: threads of one process and several
processes (one limiter per process, sharing Postgres advisory-lock slots)."""
import threading
import time

import psycopg
import pytest
import requests

from core import llm, llm_limiter
from core.db import database_url
from core.llm_limiter import LOCK_NAMESPACE, LlmLimiter, SlotTimeout


def _pg():
    return psycopg.connect(database_url(), autocommit=True, connect_timeout=5)


def _hammer(limiters, workers=12, hold=0.05):
    """Runs `workers` threads spread over `limiters`; returns the peak in flight."""
    state = {"now": 0, "peak": 0, "done": 0}
    lock = threading.Lock()

    def job(limiter):
        with limiter.slot():
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(hold)
            with lock:
                state["now"] -= 1
                state["done"] += 1

    threads = [threading.Thread(target=job, args=(limiters[i % len(limiters)],))
               for i in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    return state


def test_local_cap_holds_across_threads():
    state = _hammer([LlmLimiter(max_concurrency=3, wait_seconds=10)])
    assert state["done"] == 12
    assert state["peak"] == 3


def test_postgres_cap_is_shared_by_two_processes():
    # Two limiters = two processes, each allowing 2 locally; Postgres caps the total at 2.
    first = LlmLimiter(max_concurrency=2, wait_seconds=20, backend="postgres", connect=_pg, poll_seconds=0.02)
    second = LlmLimiter(max_concurrency=2, wait_seconds=20, backend="postgres", connect=_pg, poll_seconds=0.02)
    state = _hammer([first, second], workers=10)
    assert state["done"] == 10
    assert state["peak"] == 2


def test_waiting_past_the_deadline_raises_slot_timeout():
    holder = LlmLimiter(max_concurrency=1, wait_seconds=5, backend="postgres", connect=_pg)
    other = LlmLimiter(max_concurrency=1, wait_seconds=0.3, backend="postgres", connect=_pg, poll_seconds=0.05)
    with holder.slot():
        started = time.monotonic()
        with pytest.raises(SlotTimeout):
            with other.slot():
                pass
        assert time.monotonic() - started < 3
    with other.slot():  # released on exit
        pass


def test_slot_of_a_dead_process_is_freed_by_postgres():
    dead = _pg()
    dead.execute("SELECT pg_advisory_lock(%s, 0)", (LOCK_NAMESPACE,))
    limiter = LlmLimiter(max_concurrency=1, wait_seconds=0.3, backend="postgres", connect=_pg, poll_seconds=0.05)
    with pytest.raises(SlotTimeout):
        with limiter.slot():
            pass
    dead.close()  # the process dies: its session and its lock go away
    with limiter.slot() as number:
        assert number == 0


def test_postgres_down_degrades_to_the_local_cap():
    def broken():
        raise psycopg.OperationalError("db down")

    limiter = LlmLimiter(max_concurrency=2, wait_seconds=10, backend="postgres", connect=broken)
    state = _hammer([limiter], workers=6)
    assert state["done"] == 6
    assert state["peak"] == 2


def test_env_configures_the_process_limiter(monkeypatch):
    monkeypatch.setenv("LLM_MAX_CONCURRENCY", "4")
    monkeypatch.setenv("LLM_SLOT_WAIT_SECONDS", "9")
    monkeypatch.setenv("LLM_LIMITER", "local")
    llm_limiter.reset_limiter()
    try:
        limiter = llm_limiter.get_limiter()
        assert (limiter.max_concurrency, limiter.wait_seconds, limiter.backend) == (4, 9.0, "local")
    finally:
        llm_limiter.reset_limiter()


def test_every_llm_call_goes_through_the_limiter(monkeypatch):
    seen = []

    class _Spy:
        def slot(self):
            from contextlib import contextmanager

            @contextmanager
            def cm():
                seen.append("in")
                yield 0
                seen.append("out")
            return cm()

    monkeypatch.setattr(llm_limiter, "get_limiter", lambda: _Spy())

    class _Resp:
        status_code = 200
        text = ""
        headers = {}

        def json(self):
            return {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]}

    class _Session:
        def post(self, *a, **k):
            assert seen == ["in"], "the HTTP call must happen while holding a slot"
            return _Resp()

    cfg = llm.LlmConfig("litellm", "m", "http://x/v1", "k", "chat", 5)
    assert llm.complete("hi", config=cfg, session=_Session()) == "OK"
    assert seen == ["in", "out"]


def test_slot_wait_timeout_surfaces_as_retryable_error(monkeypatch):
    class _Full:
        def slot(self):
            raise SlotTimeout("no LLM slot free")

    monkeypatch.setattr(llm_limiter, "get_limiter", lambda: _Full())
    cfg = llm.LlmConfig("litellm", "m", "http://x/v1", "k", "chat", 5)
    with pytest.raises(llm.LlmCallError) as err:
        llm.complete("hi", config=cfg, session=requests.Session())
    assert err.value.kind == "slot_wait"
