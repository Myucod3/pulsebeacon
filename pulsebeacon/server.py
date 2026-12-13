"""HTTP server, WSGI adapter, routing, security headers, and static UI serving."""

from __future__ import annotations

import json
import mimetypes
import re
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .api import PulseBeaconApp
from .auth import AuthContext, AuthError, RateLimiter
from .billing import QuotaError

WEB_DIR = Path(__file__).parent / "web"
SESSION_COOKIE = "pb_session"
MAX_BODY_BYTES = 256 * 1024

RE_MONITOR = re.compile(r"^/api/v1/monitors/(\d+)$")
RE_MONITOR_CHECK = re.compile(r"^/api/v1/monitors/(\d+)/check$")
RE_MONITOR_CSV = re.compile(r"^/api/v1/monitors/(\d+)/export\.csv$")
RE_HEARTBEAT = re.compile(r"^/api/v1/heartbeats/(\d+)$")
RE_INCIDENT = re.compile(r"^/api/v1/incidents/(\d+)$")
RE_CHANNEL = re.compile(r"^/api/v1/alerts/channels/(\d+)$")
RE_CHANNEL_TEST = re.compile(r"^/api/v1/alerts/channels/(\d+)/test$")
RE_API_KEY = re.compile(r"^/api/v1/api-keys/(\d+)$")
RE_PING = re.compile(r"^/ping/([A-Za-z0-9_-]{6,80})$")
RE_PUBLIC_STATUS_PAGE = re.compile(r"^/s/([a-z0-9-]{4,40})$")
RE_PUBLIC_RSS = re.compile(r"^/s/([a-z0-9-]{4,40})/rss\.xml$")
RE_PUBLIC_STATUS_API = re.compile(r"^/api/public/status/([a-z0-9-]{4,40})$")
RE_BADGE = re.compile(r"^/badge/([a-z0-9-]{4,40})\.svg$")


class Response:
    def __init__(
        self,
        status: int = 200,
        body: bytes = b"",
        content_type: str = "application/json; charset=utf-8",
        headers: dict[str, str] | None = None,
        cookies: list[str] | None = None,
    ) -> None:
        self.status = status
        self.body = body
        self.content_type = content_type
        self.headers = headers or {}
        self.cookies = cookies or []

    @classmethod
    def json(cls, data: Any, status: int = 200, cookies: list[str] | None = None) -> "Response":
        raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
        return cls(status=status, body=raw, content_type="application/json; charset=utf-8", cookies=cookies)

    @classmethod
    def error(cls, message: str, status: int = 400) -> "Response":
        return cls.json({"error": message}, status=status)

    @classmethod
    def file(cls, path: Path, content_type: str | None = None, extra_headers: dict[str, str] | None = None) -> "Response":
        if not path.is_file():
            return cls.error("Not found", status=404)
        ctype = content_type or mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if ctype.startswith(("text/", "application/javascript", "application/json")):
            ctype = f"{ctype}; charset=utf-8"
        return cls(status=200, body=path.read_bytes(), content_type=ctype, headers=extra_headers)


class PulseBeaconRouter:
    """Framework-free HTTP router usable from both ThreadingHTTPServer and WSGI."""

    def __init__(self, app: PulseBeaconApp) -> None:
        self.app = app
        self.limiter = RateLimiter()

    def handle(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
        client_ip: str = "127.0.0.1",
    ) -> Response:
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path.rstrip("/") or "/"
        hdrs = {k.lower(): v for k, v in headers.items()}

        try:
            resp = self._dispatch(method.upper(), path, hdrs, body, client_ip)
        except AuthError as exc:
            resp = Response.error(str(exc), status=401)
        except QuotaError as exc:
            resp = Response.error(str(exc), status=402)
        except LookupError as exc:
            resp = Response.error(str(exc), status=404)
        except ValueError as exc:
            resp = Response.error(str(exc), status=400)
        except Exception as exc:
            resp = Response.error(f"Internal server error: {exc}", status=500)

        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if not path.startswith("/badge/"):
            resp.headers.setdefault("X-Frame-Options", "DENY")
        return resp

    def _parse_json(self, body: bytes) -> dict[str, Any]:
        if not body:
            return {}
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid JSON request body.") from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON body must be an object.")
        return obj

    def _extract_cookie(self, hdrs: dict[str, str], name: str) -> str:
        raw = hdrs.get("cookie", "")
        if not raw:
            return ""
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:
            return ""
        return c[name].value if name in c else ""

    def _session_cookie_header(self, token: str, clear: bool = False) -> str:
        attrs = [
            f"{SESSION_COOKIE}={'' if clear else token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0" if clear else "Max-Age=1209600",
        ]
        if self.app.settings.secure_cookies:
            attrs.append("Secure")
        return "; ".join(attrs)

    def _require_auth(self, hdrs: dict[str, str], method: str) -> AuthContext:
        auth_header = hdrs.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            api_key = auth_header[7:].strip()
            ctx = self.app.auth.authenticate_api_key(api_key)
            if not ctx:
                raise AuthError("Invalid API key.")
            return ctx

        session_token = self._extract_cookie(hdrs, SESSION_COOKIE)
        ctx = self.app.auth.authenticate_session(session_token)
        if not ctx:
            raise AuthError("Authentication required.")
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            csrf_hdr = hdrs.get("x-csrf-token", "")
            if not ctx.csrf_token or csrf_hdr != ctx.csrf_token:
                raise AuthError("Missing or invalid CSRF token.")
        return ctx

    def _dispatch(
        self,
        method: str,
        path: str,
        hdrs: dict[str, str],
        body: bytes,
        client_ip: str,
    ) -> Response:
        # Healthcheck & SEO routes
        if path == "/healthz" and method == "GET":
            return Response.json({"status": "ok", "service": "pulsebeacon", "db_backend": self.app.db.backend})
        if path == "/robots.txt" and method == "GET":
            robots = f"User-agent: *\nAllow: /\nDisallow: /api/v1/\nSitemap: {self.app.settings.base_url}/sitemap.xml\n"
            return Response(status=200, body=robots.encode("utf-8"), content_type="text/plain; charset=utf-8")
        if path == "/sitemap.xml" and method == "GET":
            base = self.app.settings.base_url
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                f"  <url><loc>{base}/</loc><priority>1.0</priority></url>\n"
                f"  <url><loc>{base}/s/acme-cloud</loc><priority>0.8</priority></url>\n"
                "</urlset>\n"
            )
            return Response(status=200, body=xml.encode("utf-8"), content_type="application/xml; charset=utf-8")

        # Static UI pages & assets
        if method == "GET":
            if path == "/":
                return Response.file(WEB_DIR / "index.html", "text/html")
            if path in {"/app", "/dashboard", "/login", "/signup"}:
                return Response.file(WEB_DIR / "app.html", "text/html")
            if path == "/assets/styles.css":
                return Response.file(WEB_DIR / "styles.css", "text/css")
            if path == "/assets/app.js":
                return Response.file(WEB_DIR / "app.js", "application/javascript")
            if RE_PUBLIC_STATUS_PAGE.match(path):
                return Response.file(WEB_DIR / "status.html", "text/html")

        # Viral SVG Badge
        m = RE_BADGE.match(path)
        if m and method == "GET":
            svg = self.app.render_public_badge(m.group(1))
            if not svg:
                return Response.error("Status page not found", status=404)
            return Response(
                status=200,
                body=svg.encode("utf-8"),
                content_type="image/svg+xml; charset=utf-8",
                headers={"Cache-Control": "no-cache, max-age=30"},
            )

        # Public RSS feed
        m = RE_PUBLIC_RSS.match(path)
        if m and method == "GET":
            rss = self.app.render_public_rss(m.group(1))
            if not rss:
                return Response.error("Status page not found", status=404)
            return Response(status=200, body=rss.encode("utf-8"), content_type="application/rss+xml; charset=utf-8")

        # Public Status JSON API
        m = RE_PUBLIC_STATUS_API.match(path)
        if m and method == "GET":
            status = self.app.get_public_status(m.group(1))
            if not status:
                return Response.error("Status page not found", status=404)
            return Response.json(status)

        # Cron / Heartbeat dead-man's switch ping endpoint (GET or POST)
        m = RE_PING.match(path)
        if m and method in {"GET", "POST", "HEAD"}:
            if not self.limiter.allow(f"ping:{m.group(1)}", limit=120, window_sec=60):
                return Response.error("Rate limit exceeded", status=429)
            payload_text = body.decode("utf-8", errors="ignore") if body else ""
            hb = self.app.monitor.record_heartbeat_ping(m.group(1), client_ip=client_ip, payload=payload_text)
            if not hb:
                return Response.error("Heartbeat token not found", status=404)
            return Response.json({"ok": True, "heartbeat": hb["name"], "ping_count": hb["ping_count"]})

        # Billing Webhooks (Generic HMAC, Stripe native, LemonSqueezy native)
        if path == "/api/webhooks/billing" and method == "POST":
            sig = hdrs.get("x-pulsebeacon-signature", "")
            if not self.app.billing.verify_webhook_signature(body, sig):
                return Response.error("Invalid webhook signature", status=401)
            result = self.app.billing.process_billing_webhook(self._parse_json(body))
            return Response.json({"ok": True, "updated": result})

        if path == "/api/webhooks/stripe" and method == "POST":
            sig = hdrs.get("stripe-signature", "")
            if not self.app.billing.verify_stripe_signature(body, sig):
                return Response.error("Invalid Stripe webhook signature", status=401)
            result = self.app.billing.process_stripe_webhook(self._parse_json(body))
            return Response.json({"ok": True, "result": result})

        if path == "/api/webhooks/lemonsqueezy" and method == "POST":
            sig = hdrs.get("x-signature", "")
            if not self.app.billing.verify_lemonsqueezy_signature(body, sig):
                return Response.error("Invalid LemonSqueezy webhook signature", status=401)
            result = self.app.billing.process_lemonsqueezy_webhook(self._parse_json(body))
            return Response.json({"ok": True, "result": result})

        # Auth endpoints
        if path == "/api/auth/register" and method == "POST":
            if not self.limiter.allow(f"reg:{client_ip}", limit=15, window_sec=300):
                return Response.error("Too many registration attempts. Please wait.", status=429)
            data = self._parse_json(body)
            user, raw_session, csrf = self.app.auth.register(
                email=str(data.get("email", "")),
                password=str(data.get("password", "")),
                name=str(data.get("name", "")),
                slug=data.get("slug"),
            )
            return Response.json(
                {"user": user, "csrf_token": csrf},
                status=201,
                cookies=[self._session_cookie_header(raw_session)],
            )

        if path == "/api/auth/login" and method == "POST":
            if not self.limiter.allow(f"login:{client_ip}", limit=25, window_sec=300):
                return Response.error("Too many login attempts. Please wait.", status=429)
            data = self._parse_json(body)
            user, raw_session, csrf = self.app.auth.login(
                email=str(data.get("email", "")),
                password=str(data.get("password", "")),
            )
            return Response.json(
                {"user": user, "csrf_token": csrf},
                status=200,
                cookies=[self._session_cookie_header(raw_session)],
            )

        if path == "/api/auth/logout" and method == "POST":
            token = self._extract_cookie(hdrs, SESSION_COOKIE)
            self.app.auth.logout(token)
            return Response.json({"ok": True}, cookies=[self._session_cookie_header("", clear=True)])

        if path == "/api/auth/me" and method == "GET":
            token = self._extract_cookie(hdrs, SESSION_COOKIE)
            ctx = self.app.auth.authenticate_session(token)
            if not ctx:
                return Response.json({"authenticated": False, "user": None})
            return Response.json({"authenticated": True, "user": ctx.user, "csrf_token": ctx.csrf_token})

        # Authenticated API v1 routes
        if path.startswith("/api/v1/"):
            ctx = self._require_auth(hdrs, method)
            user = ctx.user
            uid = int(user["id"])

            if path == "/api/v1/overview" and method == "GET":
                return Response.json(self.app.get_dashboard_overview(user))

            if path == "/api/v1/monitors" and method == "POST":
                mon = self.app.create_monitor(user, self._parse_json(body), run_immediately=True)
                return Response.json(mon, status=201)

            if path == "/api/v1/monitors" and method == "GET":
                return Response.json({"monitors": self.app.get_dashboard_overview(user)["monitors"]})

            m = RE_MONITOR.match(path)
            if m:
                mon_id = int(m.group(1))
                if method in {"PATCH", "PUT"}:
                    return Response.json(self.app.update_monitor(user, mon_id, self._parse_json(body)))
                if method == "DELETE":
                    if not self.app.delete_monitor(uid, mon_id):
                        raise LookupError("Monitor not found.")
                    return Response.json({"deleted": True})

            m = RE_MONITOR_CHECK.match(path)
            if m and method == "POST":
                res = self.app.monitor.check_monitor_by_id(int(m.group(1)), user_id=uid)
                if not res:
                    raise LookupError("Monitor not found.")
                return Response.json(res)

            m = RE_MONITOR_CSV.match(path)
            if m and method == "GET":
                csv_data = self.app.export_monitor_csv(uid, int(m.group(1)))
                return Response(
                    status=200,
                    body=csv_data.encode("utf-8"),
                    content_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="monitor-{m.group(1)}.csv"'},
                )

            if path == "/api/v1/heartbeats" and method == "POST":
                return Response.json(self.app.create_heartbeat(user, self._parse_json(body)), status=201)

            m = RE_HEARTBEAT.match(path)
            if m and method == "DELETE":
                if not self.app.delete_heartbeat(uid, int(m.group(1))):
                    raise LookupError("Heartbeat not found.")
                return Response.json({"deleted": True})

            if path == "/api/v1/incidents" and method == "POST":
                return Response.json(self.app.create_incident(uid, self._parse_json(body)), status=201)

            m = RE_INCIDENT.match(path)
            if m and method in {"PATCH", "PUT"}:
                return Response.json(self.app.update_incident(uid, int(m.group(1)), self._parse_json(body)))

            if path == "/api/v1/alerts/channels" and method == "POST":
                return Response.json(self.app.create_alert_channel(user, self._parse_json(body)), status=201)

            m = RE_CHANNEL.match(path)
            if m and method == "DELETE":
                if not self.app.delete_alert_channel(uid, int(m.group(1))):
                    raise LookupError("Alert channel not found.")
                return Response.json({"deleted": True})

            m = RE_CHANNEL_TEST.match(path)
            if m and method == "POST":
                return Response.json(self.app.test_alert_channel(uid, int(m.group(1))))

            if path == "/api/v1/settings" and method in {"PATCH", "PUT"}:
                return Response.json(self.app.update_workspace_settings(user, self._parse_json(body)))

            if path == "/api/v1/api-keys" and method == "POST":
                data = self._parse_json(body)
                return Response.json(self.app.auth.create_api_key(uid, str(data.get("name", "API Key"))), status=201)

            m = RE_API_KEY.match(path)
            if m and method == "DELETE":
                if not self.app.auth.revoke_api_key(uid, int(m.group(1))):
                    raise LookupError("API key not found.")
                return Response.json({"deleted": True})

            if path == "/api/v1/billing/checkout" and method == "POST":
                data = self._parse_json(body)
                return Response.json(self.app.billing.build_checkout_url(user, str(data.get("plan", "pro"))))

            if path == "/api/v1/billing/request-upgrade" and method == "POST":
                data = self._parse_json(body)
                plan = str(data.get("plan", "pro")).lower()
                if plan not in {"pro", "team"}:
                    raise ValueError("Choose 'pro' or 'team'.")
                now = self.app.db.now()
                with self.app.db.session() as conn:
                    conn.execute(
                        """
                        INSERT INTO billing_events (user_id, provider, event_type, plan, amount_cents, reference_id, created_at)
                        VALUES (?, 'manual_request', 'upgrade.requested', ?, ?, ?, ?)
                        """,
                        (uid, plan, 900 if plan == "pro" else 2900, user["email"], now),
                    )
                return Response.json(
                    {
                        "ok": True,
                        "message": f"Upgrade request for {plan.upper()} recorded for {user['email']}. Payment link will be sent shortly!",
                    }
                )

            if path == "/api/v1/billing/sandbox-plan" and method == "POST":
                if not self.app.settings.enable_sandbox_billing:
                    return Response.error("Sandbox billing is disabled in production.", status=403)
                data = self._parse_json(body)
                updated = self.app.billing.set_user_plan(uid, str(data.get("plan", "pro")), provider="sandbox")
                return Response.json({"ok": True, "user": updated})

        return Response.error("Endpoint not found", status=404)


def make_http_server(app: PulseBeaconApp, host: str, port: int) -> ThreadingHTTPServer:
    router = PulseBeaconRouter(app)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                self._write_response(Response.error("Request payload too large", status=413))
                return
            body = self.rfile.read(length) if length > 0 else b""
            fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            client_ip = fwd or (self.client_address[0] if self.client_address else "127.0.0.1")
            resp = router.handle(self.command, self.path, dict(self.headers.items()), body, client_ip=client_ip)
            self._write_response(resp)

        def _write_response(self, resp: Response) -> None:
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            for k, v in resp.headers.items():
                self.send_header(k, v)
            for cookie in resp.cookies:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp.body)

        def log_message(self, format: str, *args: Any) -> None:
            return

        do_GET = _serve
        do_POST = _serve
        do_PUT = _serve
        do_PATCH = _serve
        do_DELETE = _serve
        do_HEAD = _serve

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    return ReusableThreadingHTTPServer((host, port), Handler)


def make_wsgi_app(app: PulseBeaconApp) -> Callable[..., list[bytes]]:
    router = PulseBeaconRouter(app)

    def wsgi_app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")
        qs = environ.get("QUERY_STRING", "")
        raw_path = f"{path}?{qs}" if qs else path

        hdrs: dict[str, str] = {}
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                hdrs[k[5:].replace("_", "-").lower()] = v
        if "CONTENT_TYPE" in environ:
            hdrs["content-type"] = environ["CONTENT_TYPE"]

        length = int(environ.get("CONTENT_LENGTH") or 0)
        if length > MAX_BODY_BYTES:
            resp = Response.error("Request payload too large", status=413)
        else:
            body = environ["wsgi.input"].read(length) if length > 0 else b""
            client_ip = (
                environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
                or environ.get("REMOTE_ADDR", "127.0.0.1")
            )
            resp = router.handle(method, raw_path, hdrs, body, client_ip=client_ip)

        phrase = HTTPStatus(resp.status).phrase if resp.status in HTTPStatus._value2member_map_ else "OK"
        out_headers: list[tuple[str, str]] = [
            ("Content-Type", resp.content_type),
            ("Content-Length", str(len(resp.body))),
        ]
        for k, v in resp.headers.items():
            out_headers.append((k, v))
        for c in resp.cookies:
            out_headers.append(("Set-Cookie", c))
        start_response(f"{resp.status} {phrase}", out_headers)
        return [b"" if method == "HEAD" else resp.body]

    return wsgi_app
