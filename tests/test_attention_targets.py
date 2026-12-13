"""Regresion: la cola de atencion arrancaba en el backlog mas viejo.

Medido el 11-nov-2026 en prod: los 15 objetivos del ciclo eran CVE-2007-* sin
una sola mencion en Google ni HN, porque ordenaba por `attention_checks`
(NULLS FIRST) sobre un backlog de 424k CVEs. Nunca llegaba a lo reciente.
"""
import pytest

from datetime import datetime, timedelta, timezone

from agents import enrichment_agent as agent
from core.db import get_db, init_db


@pytest.fixture()
def conn(tmp_path):
    path = init_db(tmp_path / "radar.db")
    db = get_db(path)
    yield db
    db.close()


def _day_ago(days):
    """ISO date `days` back from today: the SQL compares against CURRENT_TIMESTAMP,
    so a fixed date would stop being 'recent' (60/30 day windows) and rot the test."""
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT00:00:00.000Z")


def _cve(db, cve_id, published, *, kev=0, poc=0):
    db.execute("INSERT INTO cves (cve_id, published, description, record_state) "
               "VALUES (?, ?, 'x', 'PUBLISHED')", (cve_id, published))
    db.execute("INSERT INTO enrichments (cve_id, in_kev, poc_count) VALUES (?, ?, ?)",
               (cve_id, kev, poc))
    db.commit()


def test_recientes_antes_que_backlog_viejo(conn):
    # 2007: en KEV y con PoC, pero sin prensa posible.
    for i in range(5):
        _cve(conn, f"CVE-2007-{3500 + i}", "2007-07-05T00:00:00.000Z", kev=1, poc=3)
    # recientes sin KEV ni PoC: igual tienen que entrar primero
    _cve(conn, "CVE-2026-70001", _day_ago(1))
    _cve(conn, "CVE-2026-70002", _day_ago(2))

    targets = [cve for cve, _ in agent.select_attention_targets(conn, 2)]

    assert targets == ["CVE-2026-70001", "CVE-2026-70002"]


def test_kev_viejo_no_desplaza_a_lo_reciente_con_poc(conn):
    _cve(conn, "CVE-2007-3500", "2007-07-05T00:00:00.000Z", kev=1, poc=9)
    _cve(conn, "CVE-2026-71000", _day_ago(3), poc=1)

    targets = [cve for cve, _ in agent.select_attention_targets(conn, 1)]

    assert targets == ["CVE-2026-71000"]


def test_no_devuelve_cves_sin_publicar(conn):
    _cve(conn, "CVE-2026-72000", _day_ago(1))
    conn.execute("UPDATE cves SET record_state='REJECTED' WHERE cve_id='CVE-2026-72000'")
    conn.commit()

    assert agent.select_attention_targets(conn, 5) == []


def test_marca_rechequeo_de_6_horas(conn):
    _cve(conn, "CVE-2026-73000", _day_ago(1))
    conn.commit()

    class _Resp:
        status_code = 200

        def json(self):
            return {"hits": []}

    class _Http:
        def get(self, *a, **k):
            return _Resp()

    agent.load_attention(conn, 1, session=_Http())
    conn.commit()

    row = conn.execute("SELECT next_check_at FROM attention_checks "
                       "WHERE cve_id='CVE-2026-73000'").fetchone()
    espera = conn.execute(
        "SELECT extract(epoch FROM (next_check_at - checked_at)) / 3600.0 AS h "
        "FROM attention_checks WHERE cve_id='CVE-2026-73000'").fetchone()
    assert row is not None
    assert 5.9 <= float(espera["h"]) <= 6.1


def test_probe_marca_inalcanzable_sin_gastar_timeouts(monkeypatch):
    class _Boom:
        def get(self, *a, **k):
            raise ConnectionError("unreachable")

    monkeypatch.setattr(agent.llm_client, "load_llm_config",
                        lambda: type("C", (), {"base_url": "http://10.255.255.1:4000",
                                               "api_key": None})())

    try:
        assert agent.probe_llm(session=_Boom()) is False
        assert agent.llm_available() is False
    finally:
        # probe_llm latches the process; later rerank tests share this interpreter.
        agent._LLM_UNREACHABLE = False
        agent.reset_llm_breaker()
