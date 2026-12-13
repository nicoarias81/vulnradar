"""The analytics snippet is only injected when ANALYTICS_HOST and
ANALYTICS_WEBSITE_ID are set, and never into views that auto-refresh.

/soc reloads every 8s through `<meta http-equiv="refresh">`: if it tracked, every
reload would add a visit and the site metrics would be inflated (measured: 167 out
of 396 events were panel reloads).
"""
from dashboard.markup import document

SCRIPT = "analytics.example.com/script.js"


def _enable_analytics(monkeypatch):
    monkeypatch.setenv("ANALYTICS_HOST", "analytics.example.com")
    monkeypatch.setenv("ANALYTICS_WEBSITE_ID", "test-website-id")


def _disable_analytics(monkeypatch):
    monkeypatch.delenv("ANALYTICS_HOST", raising=False)
    monkeypatch.delenv("ANALYTICS_WEBSITE_ID", raising=False)


def test_no_analytics_when_not_configured(monkeypatch):
    _disable_analytics(monkeypatch)
    assert "script.js" not in document("<p>x</p>")


def test_normal_page_tracks(monkeypatch):
    _enable_analytics(monkeypatch)
    assert SCRIPT in document("<p>x</p>")


def test_view_with_auto_refresh_does_not_track(monkeypatch):
    _enable_analytics(monkeypatch)
    assert SCRIPT not in document("<p>x</p>", refresh=8)


def test_explicit_track_wins_over_refresh(monkeypatch):
    _enable_analytics(monkeypatch)
    assert SCRIPT in document("<p>x</p>", refresh=8, track=True)
    assert SCRIPT not in document("<p>x</p>", track=False)
