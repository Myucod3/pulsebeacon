"""Comprehensive end-to-end test suite for PulseBeacon SaaS."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from pulsebeacon.api import PulseBeaconApp
from pulsebeacon.config import Settings
from pulsebeacon.server import PulseBeaconRouter


class _MockTargetState:
    status_code = 200
    body = "service ok healthy"
    received_webhooks: list[dict] = []


class _MockTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(_MockTargetState.status_code)
        self.send_header("Content-Type", "text/plain")
        payload = _MockTargetState.body.encode("utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length)
        _MockTargetState.received_webhooks.append(
            {
                "event": self.headers.get("X-PulseBeacon-Event"),
                "signature": self.headers.get("X-PulseBeacon-Signature"),
                "body": json.loads(raw.decode("utf-8")),
            }
        )
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"received":true}')

    def log_message(self, format: str, *args: object) -> None:
        return


class PulseBeaconEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mock_srv = HTTPServer(("127.0.0.1", 0), _MockTargetHandler)
        cls.mock_port = cls.mock_srv.server_address[1]
        cls.mock_thread = threading.Thread(target=cls.mock_srv.serve_forever, daemon=True)
        cls.mock_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock_srv.shutdown()
        cls.mock_srv.server_close()

    def setUp(self) -> None:
        _MockTargetState.status_code = 200
        _MockTargetState.body = "service ok healthy"
        _MockTargetState.received_webhooks = []

        self.tmp = tempfile.TemporaryDirectory()
        db_path = Path(self.tmp.name) / "test.db"
        self.settings = Settings(
            host="127.0.0.1",
            port=8080,
            base_url="http://127.0.0.1:8080",
            db_path=db_path,
            secret_key="test-secret-key-for-unit-tests-only",
            allow_private_targets=True,
            enable_sandbox_billing=True,
            webhook_signing_secret="test-webhook-secret",
            stripe_checkout_pro_url="",
            stripe_checkout_team_url="",
            billing_webhook_secret="test-billing-secret",
            worker_tick_sec=5.0,
            secure_cookies=False,
        )
        self.app = PulseBeaconApp(self.settings)
        self.router = PulseBeaconRouter(self.app)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _call(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ):
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        return self.router.handle(method, path, headers or {}, raw)

    def _register_and_auth(self, email: str = "alice@example.com", slug: str = "alice-app") -> dict[str, str]:
        resp = self._call(
            "POST",
            "/api/auth/register",
            {"name": "Alice SaaS", "email": email, "password": "SuperPassword123!", "slug": slug},
        )
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.body)
        cookie_val = resp.cookies[0].split(";", 1)[0]
        return {"Cookie": cookie_val, "X-CSRF-Token": data["csrf_token"]}

    def test_landing_health_and_demo_seed(self) -> None:
        self.app.seed_demo_data()
        r_health = self._call("GET", "/healthz")
        self.assertEqual(r_health.status, 200)
        self.assertEqual(json.loads(r_health.body)["status"], "ok")

        r_home = self._call("GET", "/")
        self.assertEqual(r_home.status, 200)
        self.assertIn(b"PulseBeacon", r_home.body)

        r_demo_status = self._call("GET", "/api/public/status/acme-cloud")
        self.assertEqual(r_demo_status.status, 200)
        status_json = json.loads(r_demo_status.body)
        self.assertEqual(status_json["slug"], "acme-cloud")
        self.assertEqual(len(status_json["monitors"]), 3)

        r_badge = self._call("GET", "/badge/acme-cloud.svg")
        self.assertEqual(r_badge.status, 200)
        self.assertIn(b"<svg", r_badge.body)
        self.assertIn(b"operational", r_badge.body)

        r_rss = self._call("GET", "/s/acme-cloud/rss.xml")
        self.assertEqual(r_rss.status, 200)
        self.assertIn(b"<rss", r_rss.body)

    def test_auth_csrf_and_api_key_lifecycle(self) -> None:
        hdrs = self._register_and_auth()

        # CSRF must be enforced on cookie-authenticated mutations
        no_csrf = self._call(
            "POST",
            "/api/v1/api-keys",
            {"name": "Blocked"},
            headers={"Cookie": hdrs["Cookie"]},
        )
        self.assertEqual(no_csrf.status, 401)

        # Create API key with CSRF
        created = self._call("POST", "/api/v1/api-keys", {"name": "CI Key"}, headers=hdrs)
        self.assertEqual(created.status, 201)
        api_key = json.loads(created.body)["api_key"]
        self.assertTrue(api_key.startswith("pb_live_"))

        # Authenticate via Bearer token without cookies or CSRF
        ov = self._call("GET", "/api/v1/overview", headers={"Authorization": f"Bearer {api_key}"})
        self.assertEqual(ov.status, 200)
        self.assertEqual(json.loads(ov.body)["user"]["email"], "alice@example.com")

    def test_monitor_outage_recovery_alerts_and_csv(self) -> None:
        hdrs = self._register_and_auth()
        base = f"http://127.0.0.1:{self.mock_port}"

        # Connect signed webhook alert channel
        ch = self._call(
            "POST",
            "/api/v1/alerts/channels",
            {"name": "Ops Hook", "channel_type": "webhook", "target_url": f"{base}/hook"},
            headers=hdrs,
        )
        self.assertEqual(ch.status, 201)

        # Create monitor (runs initial check -> UP)
        mon = self._call(
            "POST",
            "/api/v1/monitors",
            {
                "name": "API Health",
                "url": f"{base}/health",
                "expected_status": 200,
                "keyword": "healthy",
                "interval_sec": 300,
            },
            headers=hdrs,
        )
        self.assertEqual(mon.status, 201)
        mon_data = json.loads(mon.body)
        self.assertEqual(mon_data["current_status"], "up")
        mon_id = mon_data["id"]

        # Simulate outage (503) -> creates incident & fires monitor.down webhook
        _MockTargetState.status_code = 503
        down_res = self._call("POST", f"/api/v1/monitors/{mon_id}/check", headers=hdrs)
        self.assertEqual(down_res.status, 200)
        self.assertFalse(json.loads(down_res.body)["is_up"])
        self.assertEqual(len(_MockTargetState.received_webhooks), 1)
        self.assertEqual(_MockTargetState.received_webhooks[0]["event"], "monitor.down")

        # Public status page reflects outage
        pub_down = json.loads(self._call("GET", "/api/public/status/alice-app").body)
        self.assertEqual(pub_down["overall_state"], "outage")
        self.assertEqual(len(pub_down["incidents"]), 1)
        self.assertIsNone(pub_down["incidents"][0]["resolved_at"])

        # Recover (200) -> auto-resolves incident & fires monitor.up webhook
        _MockTargetState.status_code = 200
        up_res = self._call("POST", f"/api/v1/monitors/{mon_id}/check", headers=hdrs)
        self.assertTrue(json.loads(up_res.body)["is_up"])
        self.assertEqual(len(_MockTargetState.received_webhooks), 2)
        self.assertEqual(_MockTargetState.received_webhooks[1]["event"], "monitor.up")

        pub_up = json.loads(self._call("GET", "/api/public/status/alice-app").body)
        self.assertEqual(pub_up["overall_state"], "operational")
        self.assertIsNotNone(pub_up["incidents"][0]["resolved_at"])

        # CSV export works
        csv_resp = self._call("GET", f"/api/v1/monitors/{mon_id}/export.csv", headers=hdrs)
        self.assertEqual(csv_resp.status, 200)
        self.assertIn(b"checked_at_unix,is_up,status_code", csv_resp.body)

    def test_cron_heartbeat_dead_mans_switch(self) -> None:
        hdrs = self._register_and_auth(email="cron@example.com", slug="cron-ops")
        hb_resp = self._call(
            "POST",
            "/api/v1/heartbeats",
            {"name": "Nightly Backup", "period_sec": 60, "grace_sec": 10},
            headers=hdrs,
        )
        self.assertEqual(hb_resp.status, 201)
        hb = json.loads(hb_resp.body)
        token = hb["token"]

        # Ping records check-in and sets status UP
        ping_resp = self._call("GET", f"/ping/{token}")
        self.assertEqual(ping_resp.status, 200)
        self.assertEqual(json.loads(ping_resp.body)["ping_count"], 1)

        # Simulate time passing beyond period + grace -> trips dead-man's switch!
        future_ts = self.app.db.now() + 120
        tripped = self.app.monitor.check_overdue_heartbeats(now=future_ts)
        self.assertEqual(tripped, [hb["id"]])

        pub = json.loads(self._call("GET", "/api/public/status/cron-ops").body)
        self.assertEqual(pub["overall_state"], "outage")
        self.assertEqual(pub["heartbeats"][0]["current_status"], "down")

        # Next ping recovers the heartbeat & resolves incident
        self._call("GET", f"/ping/{token}")
        pub2 = json.loads(self._call("GET", "/api/public/status/cron-ops").body)
        self.assertEqual(pub2["overall_state"], "operational")

    def test_plan_quotas_and_hmac_billing_webhook(self) -> None:
        hdrs = self._register_and_auth(email="founder@example.com", slug="founder-hq")
        base = f"http://127.0.0.1:{self.mock_port}"

        # Free tier rejects 60s interval (minimum is 300s)
        too_fast = self._call(
            "POST",
            "/api/v1/monitors",
            {"name": "Fast Check", "url": f"{base}/ok", "interval_sec": 60},
            headers=hdrs,
        )
        self.assertEqual(too_fast.status, 402)

        # Free tier rejects hiding PulseBeacon branding
        hide_denied = self._call(
            "PATCH",
            "/api/v1/settings",
            {"hide_branding": True},
            headers=hdrs,
        )
        self.assertEqual(hide_denied.status, 402)

        # Unsigned billing webhook is rejected
        bad_wh = self._call(
            "POST",
            "/api/webhooks/billing",
            {"email": "founder@example.com", "plan": "pro"},
            headers={"X-PulseBeacon-Signature": "sha256=deadbeef"},
        )
        self.assertEqual(bad_wh.status, 401)

        # Valid HMAC-signed webhook upgrades user to Pro!
        payload = {
            "provider": "stripe",
            "event_type": "subscription.activated",
            "email": "founder@example.com",
            "plan": "pro",
            "reference_id": "sub_test_001",
        }
        raw = json.dumps(payload).encode("utf-8")
        sig = hmac.new(b"test-billing-secret", raw, hashlib.sha256).hexdigest()
        ok_wh = self.router.handle(
            "POST",
            "/api/webhooks/billing",
            {"X-PulseBeacon-Signature": f"sha256={sig}"},
            raw,
        )
        self.assertEqual(ok_wh.status, 200)

        # Now 60s monitor & white-label branding both succeed
        fast_ok = self._call(
            "POST",
            "/api/v1/monitors",
            {"name": "Fast Check", "url": f"{base}/ok", "interval_sec": 60},
            headers=hdrs,
        )
        self.assertEqual(fast_ok.status, 201)

        hide_ok = self._call("PATCH", "/api/v1/settings", {"hide_branding": True}, headers=hdrs)
        self.assertEqual(hide_ok.status, 200)
        pub = json.loads(self._call("GET", "/api/public/status/founder-hq").body)
        self.assertFalse(pub["show_branding"])

    def test_ssrf_protection_blocks_private_targets_when_disabled(self) -> None:
        self.app.settings.allow_private_targets = False
        hdrs = self._register_and_auth(email="sec@example.com", slug="sec-app")
        blocked = self._call(
            "POST",
            "/api/v1/monitors",
            {"name": "Metadata Probe", "url": "http://169.254.169.254/latest/meta-data/"},
            headers=hdrs,
        )
        self.assertEqual(blocked.status, 400)


if __name__ == "__main__":
    unittest.main()
