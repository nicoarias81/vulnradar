"""El probe de frescura distingue 'arriba' de 'al dia'.

El 6-nov-2026 el worker murio y el dashboard siguio sirviendo datos de cinco
dias como si fueran actuales: /health respondia 200 porque solo prueba que el
proceso vive.
"""
from datetime import datetime, timedelta, timezone

import pytest

from dashboard.server import DashboardHandler


class _Recorder:
    def __init__(self, when):
        self.when = when
        self.sent = []

    def execute(self, sql, params=None):
        class _Row(dict):
            pass

        row = _Row(scored=self.when, captured=self.when,
                   age=(datetime.now(timezone.utc) - self.when).total_seconds())
        return self

    def fetchone(self):
        return self.__dict__.get("row")

    def close(self):
        pass


def _call(monkeypatch, when):
    sent = []

    class _Conn:
        def execute(self, sql, params=None):
            age = (datetime.now(timezone.utc) - when).total_seconds()

            class _Cur:
                def fetchone(self_inner):
                    return {"scored": when, "captured": when, "age": age}

            return _Cur()

        def close(self):
            pass

    monkeypatch.setattr("dashboard.server.get_db", lambda: _Conn())
    handler = DashboardHandler.__new__(DashboardHandler)
    handler._send = lambda code, body, ctype: sent.append((code, body))
    handler._health_data()
    return sent[0]


def test_fresh_catalog_reports_200(monkeypatch):
    import json
    code, body = _call(monkeypatch, datetime.now(timezone.utc) - timedelta(minutes=5))
    assert code == 200
    assert json.loads(body)["status"] == "fresh"


def test_stale_catalog_reports_503(monkeypatch):
    import json
    code, body = _call(monkeypatch, datetime.now(timezone.utc) - timedelta(days=5))
    assert code == 503
    payload = json.loads(body)
    assert payload["status"] == "stale"
    assert payload["age_seconds"] > payload["stale_after_seconds"]


def test_database_failure_is_reported_not_crashed(monkeypatch):
    import json
    monkeypatch.setattr("dashboard.server.get_db", lambda: (_ for _ in ()).throw(RuntimeError("no db")))
    handler = DashboardHandler.__new__(DashboardHandler)
    sent = []
    handler._send = lambda code, body, ctype: sent.append((code, body))
    handler._health_data()
    code, body = sent[0]
    assert code == 503
    assert json.loads(body)["status"] == "database-unavailable"
