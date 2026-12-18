"""VulnRadar dashboard HTTP server (generated static HTML, port 8501)."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections import deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dashboard import auth, markup
from dashboard.data import find_cve_id, search_products
from dashboard.markup import login_html
from dashboard.screens import agents, detail, overview
from core.db import get_db

SOC_PATHS = {"/soc", "/agentes", "/agents"}


def _search_target(query: str):
    """Exact CVE for the search box (id or nickname): redirects to the card.

    It only covers exact matches; everything else resolves as a filter on the home page.
    """
    text = (query or "").strip()
    if not text:
        return None
    try:
        conn = get_db()
    except Exception:
        return None
    try:
        return find_cve_id(conn, text)
    except Exception:
        return None
    finally:
        conn.close()

# Cache of already rendered HTML: the first request per URL pays the SQL, the
# following ones come from memory while the TTL lasts (the worker rewrites every 15
# min). Pages that depend on the cookie (/soc) are never cached.
_HTML_CACHE: dict[str, tuple[float, str]] = {}
_HTML_TTL = 60.0
_HTML_MAX_ENTRIES = 32
_HTML_MAX_BYTES = 2 * 1024 * 1024
_HTML_LOCK = threading.Lock()
# URL -> event set when the thread that is rendering it finishes.
_HTML_RENDERING: dict[str, threading.Event] = {}


def cached_html(key: str, producer) -> str:
    now = time.monotonic()
    with _HTML_LOCK:
        hit = _HTML_CACHE.get(key)
    if hit and now - hit[0] < _HTML_TTL:
        return hit[1]
    # Single flight: the home page costs seconds of SQL, and every request that
    # arrived while it was being rendered used to run the same SQL in parallel.
    # Others wait for the one render; if that render is not cacheable
    # (`?all=1`), they render on their own instead of queueing behind each other.
    with _HTML_LOCK:
        inflight = _HTML_RENDERING.get(key)
        owner = inflight is None
        if owner:
            inflight = _HTML_RENDERING[key] = threading.Event()
    if not owner:
        inflight.wait(timeout=30)
        with _HTML_LOCK:
            hit = _HTML_CACHE.get(key)
        if hit and time.monotonic() - hit[0] < _HTML_TTL:
            return hit[1]
        return producer()
    try:
        html = producer()
        if len(html) <= _HTML_MAX_BYTES:  # `?all=1` can generate MBs: it is not cached
            with _HTML_LOCK:
                if len(_HTML_CACHE) >= _HTML_MAX_ENTRIES:
                    _HTML_CACHE.clear()
                _HTML_CACHE[key] = (time.monotonic(), html)
        return html
    finally:
        with _HTML_LOCK:
            _HTML_RENDERING.pop(key, None)
        inflight.set()


# Headers sent with every response. The CSP allows the one inline script of the
# page (by hash) plus the optional analytics host; everything else must be same-origin.
_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)


def content_security_policy() -> str:
    directives = [
        "default-src 'self'",
        "script-src 'self' '" + markup.inline_script_hash() + "'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src https://fonts.gstatic.com",
        "img-src 'self' data: https:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ]
    host = (os.environ.get("ANALYTICS_HOST") or "").strip()
    if host:
        directives[1] += f" https://{host}"
        directives[5] += f" https://{host}"
    return "; ".join(directives) + ";"


class _LoginLimiter:
    """Failed SOC logins per client IP: `limit` in `window` seconds, in memory.

    The dashboard only listens behind Caddy (ports bound to 127.0.0.1), which
    sets X-Forwarded-For, so a client cannot pick its own key by spoofing it.
    """

    def __init__(self, *, limit: int = 10, window: float = 300.0, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self._clock = clock
        self._failures: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _recent(self, now: float, failures: deque) -> deque:
        while failures and now - failures[0] >= self.window:
            failures.popleft()
        return failures

    def blocked(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            failures = self._failures.get(key)
            return bool(failures) and len(self._recent(now, failures)) >= self.limit

    def allow(self, key: str) -> bool:
        if self.blocked(key):
            return False
        self.record_failure(key)
        return True

    def record_failure(self, key: str) -> None:
        now = self._clock()
        with self._lock:
            if len(self._failures) >= 10000 and key not in self._failures:
                self._failures.clear()
            self._failures.setdefault(key, deque()).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


_LOGIN_LIMITER = _LoginLimiter()
_PRODUCT_LIMITER = _LoginLimiter(limit=60, window=60.0)
_PRODUCT_CACHE: dict[str, tuple[float, bytes]] = {}
_PRODUCT_CACHE_LOCK = threading.Lock()
_PRODUCT_CACHE_TTL = 60.0


class DashboardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qp = {k: (v[-1] if v else "") for k, v in parse_qs(parsed.query).items()}

        if path in ("/health", "/_stcore/health"):
            self._send(200, b"ok", "text/plain; charset=utf-8")
            return
        if path == "/health/data":
            self._health_data()
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        if path == "/api/products":
            self._products(qp)
            return
        try:
            if path in ("/", "/dashboard"):
                target = _search_target(qp.get("q"))
                if target:
                    self._redirect(f"/cve?cve={target}")
                    return
                html = cached_html(self.path, lambda: overview(qp))
            elif path == "/cve":
                html = cached_html(self.path, lambda: detail(qp))
            elif path in SOC_PATHS:
                html = self._soc(qp)
            else:
                self._send(404, b"Not found", "text/plain; charset=utf-8")
                return
        except Exception as exc:
            sys.stderr.write(f"dashboard error: {exc}\n")
            self._send(500, b"Internal server error", "text/plain; charset=utf-8")
            return

        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path != "/soc/logout" and path not in SOC_PATHS:
            self._send(405, b"Method not allowed", "text/plain; charset=utf-8")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            self._send(400, b"Invalid Content-Length", "text/plain; charset=utf-8")
            return
        if length < 0 or length > 8192 or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._send(413, b"Request body too large or unsupported", "text/plain; charset=utf-8")
            return
        raw = self.rfile.read(length) if length else b""
        if path == "/soc/logout":
            auth.revoke(self.headers.get("Cookie"))
            self._redirect("/soc", extra_headers=[("Set-Cookie", auth.clear_cookie_header())])
            return
        fields = parse_qs(raw.decode("utf-8", "replace"))
        user = (fields.get("user") or [""])[-1]
        password = (fields.get("password") or [""])[-1]
        if auth.check(user, password):
            _LOGIN_LIMITER.reset(self._client_ip())
            self._redirect("/soc", extra_headers=[("Set-Cookie", auth.cookie_header())])
            return
        if not auth.configured():
            error = "SOC panel not configured: set SOC_PASSWORD."
        elif _LOGIN_LIMITER.blocked(self._client_ip()):
            self._send(429, b"Too many failed logins. Try again later.", "text/plain; charset=utf-8")
            return
        else:
            error = "Invalid username or password."
        _LOGIN_LIMITER.record_failure(self._client_ip())
        html = login_html(error=error)
        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")

    def _client_ip(self) -> str:
        # Caddy sets X-Forwarded-For; without a proxy it is the socket peer.
        forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return forwarded or self.client_address[0]

    def _health_data(self) -> None:
        """Freshness probe: 503 when the catalog stopped moving.

        Liveness (`/health`) only proves the process answers. On 2026-11-06 the
        worker died and the dashboard kept serving five-day-old data as if it
        were current; a probe that reads the timestamps is the difference between
        "up" and "up to date". Kept separate from `/health` so a stale catalog
        never restarts the web container.
        """
        stale_after = 3 * 3600  # three worker cycles (900s each) plus slack
        try:
            conn = get_db()
            try:
                row = conn.execute(
                    """
                    SELECT (SELECT max(calculated_at) FROM scores) AS scored,
                           (SELECT max(synced_at) FROM cves) AS captured,
                           extract(epoch FROM (now() - greatest(
                               (SELECT max(calculated_at) FROM scores),
                               (SELECT max(synced_at) FROM cves)))) AS age
                    """
                ).fetchone()
            finally:
                conn.close()
        except Exception as exc:  # DB down is its own failure, reported as such
            # The endpoint is public: the exception text can carry the DSN or table names.
            payload = {"status": "database-unavailable", "error": type(exc).__name__}
            self._send(503, json.dumps(payload).encode(), "application/json")
            return
        age = float(row["age"]) if row and row["age"] is not None else None
        stale = age is None or age > stale_after
        payload = {
            "status": "stale" if stale else "fresh",
            "last_score": row["scored"].isoformat() if row and row["scored"] else None,
            "last_capture": row["captured"].isoformat() if row and row["captured"] else None,
            "age_seconds": int(age) if age is not None else None,
            "stale_after_seconds": stale_after,
        }
        self._send(503 if stale else 200, json.dumps(payload).encode(), "application/json")

    def _products(self, qp: dict) -> None:
        """Product filter autocomplete.

        There are 60k distinct products: only what matches the typed text is sent.
        """
        text = (qp.get("q") or "").strip()
        if len(text) < 2:
            self._send(200, b"[]", "application/json", cache_control="public, max-age=60")
            return
        if len(text) > 80:
            self._send(400, b"Query too long", "text/plain; charset=utf-8")
            return
        if not _PRODUCT_LIMITER.allow(self._client_ip()):
            self._send(429, b"Too many product searches", "text/plain; charset=utf-8")
            return
        key = text.casefold()
        now = time.monotonic()
        with _PRODUCT_CACHE_LOCK:
            hit = _PRODUCT_CACHE.get(key)
        if hit and now - hit[0] < _PRODUCT_CACHE_TTL:
            self._send(200, hit[1], "application/json", cache_control="public, max-age=60")
            return
        conn = None
        try:
            conn = get_db()
            conn.execute("SET statement_timeout = '3s'")
            rows = search_products(conn, text, limit=20)
            payload = json.dumps(
                [{"p": row["product"], "n": row["n"]} for row in rows]
            ).encode("utf-8")
        except Exception as exc:
            sys.stderr.write(f"product search error: {type(exc).__name__}\n")
            self._send(503, b"Product search unavailable", "text/plain; charset=utf-8")
            return
        finally:
            if conn is not None:
                conn.close()
        with _PRODUCT_CACHE_LOCK:
            if len(_PRODUCT_CACHE) >= 256:
                _PRODUCT_CACHE.clear()
            _PRODUCT_CACHE[key] = (time.monotonic(), payload)
        self._send(200, payload, "application/json", cache_control="public, max-age=60")

    def _soc(self, qp: dict) -> str:
        if auth.authorized(self.headers.get("Cookie")):
            return agents(qp)
        if not auth.configured():
            return login_html(error="SOC panel not configured: set SOC_PASSWORD.")
        return login_html()

    def _send(self, code: int, body: bytes, content_type: str,
              cache_control: str = "no-store") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        if content_type.startswith("text/html"):
            self.send_header("Content-Security-Policy", content_security_policy())
        if self.headers.get("X-Forwarded-Proto", "") == "https":
            # Only meaningful over TLS: browsers ignore HSTS received over HTTP.
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location: str, extra_headers: list | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        for name, value in extra_headers or []:
            self.send_header(name, value)
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()


def serve(host: str = "0.0.0.0", port: int = 8501) -> None:
    httpd = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"VulnRadar en http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def main() -> int:
    serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
