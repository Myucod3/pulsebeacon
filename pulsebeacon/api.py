"""Core SaaS application service & analytics queries for PulseBeacon."""

from __future__ import annotations

import csv
import html
import io
import re
import secrets
from typing import Any

from .alerts import ALLOWED_CHANNEL_TYPES, AlertDispatcher, validate_outbound_url
from .auth import AuthService, validate_slug
from .badges import render_badge_svg
from .billing import BillingService, QuotaError
from .config import PLANS, Settings
from .db import Database
from .monitor import MonitorEngine

ALLOWED_METHODS = {"GET", "HEAD", "POST"}
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


class PulseBeaconApp:
    """High-level SaaS application container combining all services."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = Database(
            settings.db_path,
            turso_url=settings.turso_database_url,
            turso_token=settings.turso_auth_token,
        )
        self.auth = AuthService(self.db)
        self.alerts = AlertDispatcher(self.db, settings)
        self.billing = BillingService(self.db, settings)
        self.monitor = MonitorEngine(self.db, settings, self.alerts)

    # ------------------------------------------------------------------
    # Dashboard Overview & Analytics
    # ------------------------------------------------------------------
    def get_dashboard_overview(self, user: dict[str, Any]) -> dict[str, Any]:
        uid = int(user["id"])
        now = self.db.now()
        since_24h = now - 86400
        since_30d = now - 30 * 86400

        with self.db.session() as conn:
            monitors = [dict(r) for r in conn.execute("SELECT * FROM monitors WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall()]
            heartbeats = [dict(r) for r in conn.execute("SELECT * FROM heartbeats WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall()]
            incidents = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM incidents WHERE user_id = ? ORDER BY started_at DESC LIMIT 30", (uid,)
                ).fetchall()
            ]
            channels = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alert_channels WHERE user_id = ? ORDER BY id DESC", (uid,)
                ).fetchall()
            ]
            alert_logs = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT l.*, c.name AS channel_name
                    FROM alert_logs l
                    LEFT JOIN alert_channels c ON c.id = l.channel_id
                    WHERE l.user_id = ?
                    ORDER BY l.id DESC
                    LIMIT 25
                    """,
                    (uid,),
                ).fetchall()
            ]

            for mon in monitors:
                stats_24h = conn.execute(
                    """
                    SELECT COUNT(*) AS total, SUM(is_up) AS up_count, AVG(latency_ms) AS avg_lat
                    FROM check_results WHERE monitor_id = ? AND checked_at >= ?
                    """,
                    (int(mon["id"]), since_24h),
                ).fetchone()
                total = int(stats_24h["total"] or 0)
                up_count = int(stats_24h["up_count"] or 0)
                mon["uptime_24h"] = round((up_count / total) * 100, 2) if total > 0 else None
                mon["avg_latency_24h"] = int(round(stats_24h["avg_lat"])) if stats_24h["avg_lat"] is not None else None
                recent = conn.execute(
                    """
                    SELECT checked_at, is_up, status_code, latency_ms, error
                    FROM check_results
                    WHERE monitor_id = ?
                    ORDER BY checked_at DESC
                    LIMIT 30
                    """,
                    (int(mon["id"]),),
                ).fetchall()
                mon["recent_checks"] = [dict(r) for r in reversed(recent)]

            for hb in heartbeats:
                hb["ping_url"] = f"{self.settings.base_url}/ping/{hb['token']}"

            agg = conn.execute(
                """
                SELECT COUNT(*) AS total, SUM(is_up) AS up_count, AVG(latency_ms) AS avg_lat
                FROM check_results
                WHERE monitor_id IN (SELECT id FROM monitors WHERE user_id = ?)
                  AND checked_at >= ?
                """,
                (uid, since_30d),
            ).fetchone()

        total_checks = int(agg["total"] or 0)
        overall_uptime = round((int(agg["up_count"] or 0) / total_checks) * 100, 2) if total_checks else 100.0
        avg_latency = int(round(agg["avg_lat"])) if agg["avg_lat"] is not None else 0
        open_incidents = sum(1 for i in incidents if i["resolved_at"] is None)
        monitors_up = sum(1 for m in monitors if m["current_status"] == "up")
        monitors_down = sum(1 for m in monitors if m["current_status"] == "down")
        expiring_ssl = sum(
            1 for m in monitors if m["ssl_days_left"] is not None and int(m["ssl_days_left"]) <= 14
        )

        return {
            "user": user,
            "kpis": {
                "overall_uptime_30d": overall_uptime,
                "avg_latency_ms": avg_latency,
                "monitors_total": len(monitors),
                "monitors_up": monitors_up,
                "monitors_down": monitors_down,
                "heartbeats_total": len(heartbeats),
                "open_incidents": open_incidents,
                "expiring_ssl": expiring_ssl,
            },
            "monitors": monitors,
            "heartbeats": heartbeats,
            "incidents": incidents,
            "alert_channels": channels,
            "alert_logs": alert_logs,
            "billing": self.billing.summary(user),
            "api_keys": self.auth.list_api_keys(uid),
            "public_urls": {
                "status_page": f"{self.settings.base_url}/s/{user['status_slug']}",
                "status_json": f"{self.settings.base_url}/api/public/status/{user['status_slug']}",
                "badge_svg": f"{self.settings.base_url}/badge/{user['status_slug']}.svg",
                "rss_feed": f"{self.settings.base_url}/s/{user['status_slug']}/rss.xml",
            },
        }

    # ------------------------------------------------------------------
    # Monitors CRUD
    # ------------------------------------------------------------------
    def create_monitor(self, user: dict[str, Any], data: dict[str, Any], run_immediately: bool = True) -> dict[str, Any]:
        name = str(data.get("name", "")).strip()
        if not name or len(name) > 80:
            raise ValueError("Monitor name is required (max 80 chars).")
        url = validate_outbound_url(str(data.get("url", "")), allow_private=self.settings.allow_private_targets)
        method = str(data.get("method", "GET")).upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"HTTP method must be one of {sorted(ALLOWED_METHODS)}.")
        expected_status = int(data.get("expected_status", 200))
        if expected_status < 100 or expected_status > 599:
            raise ValueError("Expected HTTP status must be between 100 and 599.")
        keyword = str(data.get("keyword", "")).strip()[:120]
        interval_sec = int(data.get("interval_sec", 300))
        timeout_sec = max(2, min(30, int(data.get("timeout_sec", 10))))
        is_public = 1 if data.get("is_public", True) else 0

        self.billing.check_monitor_quota(user, interval_sec)

        now = self.db.now()
        with self.db.session() as conn:
            cur = conn.execute(
                """
                INSERT INTO monitors (
                    user_id, name, url, method, expected_status, keyword,
                    interval_sec, timeout_sec, is_public, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (int(user["id"]), name, url, method, expected_status, keyword, interval_sec, timeout_sec, is_public, now),
            )
            mon_id = int(cur.lastrowid)
            mon = dict(conn.execute("SELECT * FROM monitors WHERE id = ?", (mon_id,)).fetchone())

        if run_immediately:
            self.monitor.check_monitor(mon)
            with self.db.session() as conn:
                mon = dict(conn.execute("SELECT * FROM monitors WHERE id = ?", (mon_id,)).fetchone())
        return mon

    def update_monitor(self, user: dict[str, Any], monitor_id: int, data: dict[str, Any]) -> dict[str, Any]:
        uid = int(user["id"])
        spec = self.billing.get_plan(user["plan"])
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM monitors WHERE id = ? AND user_id = ?", (monitor_id, uid)).fetchone()
            if not row:
                raise LookupError("Monitor not found.")
            cur = dict(row)

            name = str(data.get("name", cur["name"])).strip() or cur["name"]
            url = (
                validate_outbound_url(str(data["url"]), allow_private=self.settings.allow_private_targets)
                if "url" in data
                else cur["url"]
            )
            interval_sec = int(data.get("interval_sec", cur["interval_sec"]))
            if interval_sec < spec.min_interval_sec:
                raise QuotaError(f"Minimum interval on {spec.name} is {spec.min_interval_sec}s.")
            paused = 1 if data.get("paused", bool(cur["paused"])) else 0
            is_public = 1 if data.get("is_public", bool(cur["is_public"])) else 0
            keyword = str(data.get("keyword", cur["keyword"])).strip()[:120]
            expected_status = int(data.get("expected_status", cur["expected_status"]))

            conn.execute(
                """
                UPDATE monitors
                SET name = ?, url = ?, interval_sec = ?, paused = ?, is_public = ?, keyword = ?, expected_status = ?
                WHERE id = ? AND user_id = ?
                """,
                (name[:80], url, interval_sec, paused, is_public, keyword, expected_status, monitor_id, uid),
            )
            return dict(conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone())

    def delete_monitor(self, user_id: int, monitor_id: int) -> bool:
        with self.db.session() as conn:
            cur = conn.execute("DELETE FROM monitors WHERE id = ? AND user_id = ?", (monitor_id, user_id))
            return cur.rowcount > 0

    def export_monitor_csv(self, user_id: int, monitor_id: int) -> str:
        with self.db.session() as conn:
            mon = conn.execute("SELECT id, name FROM monitors WHERE id = ? AND user_id = ?", (monitor_id, user_id)).fetchone()
            if not mon:
                raise LookupError("Monitor not found.")
            rows = conn.execute(
                """
                SELECT checked_at, is_up, status_code, latency_ms, error
                FROM check_results WHERE monitor_id = ? ORDER BY checked_at DESC LIMIT 2000
                """,
                (monitor_id,),
            ).fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["checked_at_unix", "is_up", "status_code", "latency_ms", "error"])
        for r in rows:
            writer.writerow([r["checked_at"], r["is_up"], r["status_code"], r["latency_ms"], r["error"]])
        return buf.getvalue()

    # ------------------------------------------------------------------
    # Heartbeats / Cron Dead-Man's Switch CRUD
    # ------------------------------------------------------------------
    def create_heartbeat(self, user: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
        name = str(data.get("name", "")).strip()
        if not name or len(name) > 80:
            raise ValueError("Cron heartbeat name is required (max 80 chars).")
        period_sec = max(30, min(30 * 86400, int(data.get("period_sec", 3600))))
        grace_sec = max(10, min(86400, int(data.get("grace_sec", 300))))
        is_public = 1 if data.get("is_public", True) else 0

        self.billing.check_heartbeat_quota(user)
        token = f"hb_{secrets.token_urlsafe(18)}"
        now = self.db.now()

        with self.db.session() as conn:
            cur = conn.execute(
                """
                INSERT INTO heartbeats (user_id, name, token, period_sec, grace_sec, is_public, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (int(user["id"]), name, token, period_sec, grace_sec, is_public, now),
            )
            hb = dict(conn.execute("SELECT * FROM heartbeats WHERE id = ?", (int(cur.lastrowid),)).fetchone())
        hb["ping_url"] = f"{self.settings.base_url}/ping/{hb['token']}"
        return hb

    def delete_heartbeat(self, user_id: int, hb_id: int) -> bool:
        with self.db.session() as conn:
            cur = conn.execute("DELETE FROM heartbeats WHERE id = ? AND user_id = ?", (hb_id, user_id))
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------
    def create_incident(self, user_id: int, data: dict[str, Any]) -> dict[str, Any]:
        title = str(data.get("title", "")).strip()
        if not title or len(title) > 140:
            raise ValueError("Incident title is required (max 140 chars).")
        severity = str(data.get("severity", "minor")).lower()
        if severity not in {"minor", "major", "critical", "maintenance"}:
            severity = "minor"
        status = str(data.get("status", "investigating")).lower()
        if status not in {"investigating", "identified", "monitoring", "resolved", "scheduled"}:
            status = "investigating"
        message = str(data.get("message", "")).strip()[:1000]
        is_public = 1 if data.get("is_public", True) else 0
        now = self.db.now()
        resolved_at = now if status == "resolved" else None

        with self.db.session() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (user_id, title, severity, status, message, is_public, started_at, resolved_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, title, severity, status, message, is_public, now, resolved_at),
            )
            return dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (int(cur.lastrowid),)).fetchone())

    def update_incident(self, user_id: int, incident_id: int, data: dict[str, Any]) -> dict[str, Any]:
        now = self.db.now()
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ? AND user_id = ?", (incident_id, user_id)).fetchone()
            if not row:
                raise LookupError("Incident not found.")
            cur = dict(row)
            status = str(data.get("status", cur["status"])).lower()
            message = str(data.get("message", cur["message"])).strip()[:1000]
            resolved_at = now if status == "resolved" and not cur["resolved_at"] else cur["resolved_at"]
            if status != "resolved":
                resolved_at = None
            conn.execute(
                "UPDATE incidents SET status = ?, message = ?, resolved_at = ? WHERE id = ? AND user_id = ?",
                (status, message, resolved_at, incident_id, user_id),
            )
            return dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone())

    # ------------------------------------------------------------------
    # Alert Channels
    # ------------------------------------------------------------------
    def create_alert_channel(self, user: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
        name = str(data.get("name", "")).strip()
        if not name or len(name) > 80:
            raise ValueError("Channel name is required.")
        ctype = str(data.get("channel_type", "webhook")).lower()
        if ctype not in ALLOWED_CHANNEL_TYPES:
            raise ValueError(f"Channel type must be one of {sorted(ALLOWED_CHANNEL_TYPES)}.")
        target = validate_outbound_url(str(data.get("target_url", "")), allow_private=self.settings.allow_private_targets)
        self.billing.check_channel_quota(user)

        now = self.db.now()
        with self.db.session() as conn:
            cur = conn.execute(
                """
                INSERT INTO alert_channels (user_id, name, channel_type, target_url, enabled, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (int(user["id"]), name, ctype, target, now),
            )
            return dict(conn.execute("SELECT * FROM alert_channels WHERE id = ?", (int(cur.lastrowid),)).fetchone())

    def delete_alert_channel(self, user_id: int, channel_id: int) -> bool:
        with self.db.session() as conn:
            cur = conn.execute("DELETE FROM alert_channels WHERE id = ? AND user_id = ?", (channel_id, user_id))
            return cur.rowcount > 0

    def test_alert_channel(self, user_id: int, channel_id: int) -> dict[str, Any]:
        with self.db.session() as conn:
            row = conn.execute(
                "SELECT * FROM alert_channels WHERE id = ? AND user_id = ?", (channel_id, user_id)
            ).fetchone()
            if not row:
                raise LookupError("Alert channel not found.")
            ch = dict(row)
        return self.alerts.deliver_to_channel(
            ch,
            "alert.test",
            "PulseBeacon test notification",
            {"message": "Your alert channel is wired up and working correctly.", "channel": ch["name"]},
        )

    # ------------------------------------------------------------------
    # Workspace & Public Status Page Branding
    # ------------------------------------------------------------------
    def update_workspace_settings(self, user: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
        uid = int(user["id"])
        spec = self.billing.get_plan(user["plan"])
        title = str(data.get("status_title", user["status_title"])).strip()[:80] or "Service Status"
        subtitle = str(data.get("status_subtitle", user["status_subtitle"])).strip()[:160]
        accent = str(data.get("brand_accent", user["brand_accent"])).strip()
        if not HEX_COLOR_RE.match(accent):
            raise ValueError("Brand accent must be a hex color like #10b981.")
        slug = validate_slug(str(data["status_slug"])) if "status_slug" in data and data["status_slug"] else user["status_slug"]
        hide_branding = bool(data.get("hide_branding", user["hide_branding"]))
        if hide_branding and not spec.custom_branding:
            raise QuotaError("Removing 'Powered by PulseBeacon' branding requires Pro (€9/mo) or Team.")

        with self.db.session() as conn:
            if slug != user["status_slug"]:
                conflict = conn.execute(
                    "SELECT id FROM users WHERE status_slug = ? AND id != ?", (slug, uid)
                ).fetchone()
                if conflict:
                    raise ValueError("That status page slug is already taken.")
            conn.execute(
                """
                UPDATE users
                SET status_slug = ?, status_title = ?, status_subtitle = ?, brand_accent = ?, hide_branding = ?
                WHERE id = ?
                """,
                (slug, title, subtitle, accent, 1 if hide_branding else 0, uid),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return self.auth._public_user(row)

    # ------------------------------------------------------------------
    # Public Status Page, RSS & Viral SVG Badges
    # ------------------------------------------------------------------
    def get_public_status(self, slug: str) -> dict[str, Any] | None:
        now = self.db.now()
        since_30d = now - 30 * 86400
        with self.db.session() as conn:
            user = conn.execute("SELECT * FROM users WHERE status_slug = ?", (slug.lower(),)).fetchone()
            if not user:
                return None
            uid = int(user["id"])
            monitors = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, name, current_status, last_checked_at, last_latency_ms, ssl_days_left
                    FROM monitors WHERE user_id = ? AND is_public = 1 AND paused = 0 ORDER BY id ASC
                    """,
                    (uid,),
                ).fetchall()
            ]
            heartbeats = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, name, current_status, period_sec, last_ping_at
                    FROM heartbeats WHERE user_id = ? AND is_public = 1 AND paused = 0 ORDER BY id ASC
                    """,
                    (uid,),
                ).fetchall()
            ]
            incidents = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, title, severity, status, message, started_at, resolved_at
                    FROM incidents WHERE user_id = ? AND is_public = 1
                    ORDER BY started_at DESC LIMIT 15
                    """,
                    (uid,),
                ).fetchall()
            ]

            uptimes: list[float] = []
            for mon in monitors:
                rows = conn.execute(
                    """
                    SELECT checked_at, is_up, latency_ms
                    FROM check_results WHERE monitor_id = ? AND checked_at >= ?
                    ORDER BY checked_at ASC
                    """,
                    (int(mon["id"]), since_30d),
                ).fetchall()
                total = len(rows)
                up = sum(int(r["is_up"]) for r in rows)
                pct = round((up / total) * 100, 2) if total else 100.0
                mon["uptime_30d"] = pct
                uptimes.append(pct)
                # 30 daily buckets for clean status bar visualization
                buckets: list[dict[str, Any]] = []
                for day_offset in range(29, -1, -1):
                    day_end = now - day_offset * 86400
                    day_start = day_end - 86400
                    day_rows = [r for r in rows if day_start <= int(r["checked_at"]) < day_end]
                    if not day_rows:
                        buckets.append({"state": "empty", "uptime": None, "checks": 0})
                    else:
                        d_up = sum(int(r["is_up"]) for r in day_rows)
                        d_pct = round((d_up / len(day_rows)) * 100, 1)
                        state = "up" if d_pct == 100 else ("degraded" if d_pct >= 80 else "down")
                        buckets.append({"state": state, "uptime": d_pct, "checks": len(day_rows)})
                mon["daily_bars"] = buckets
                mon["latency_series"] = [
                    {"t": int(r["checked_at"]), "ms": int(r["latency_ms"] or 0)} for r in rows[-24:]
                ]

        any_down = any(m["current_status"] == "down" for m in monitors) or any(
            h["current_status"] == "down" for h in heartbeats
        )
        open_incidents = [i for i in incidents if i["resolved_at"] is None]
        if any_down:
            overall_state = "outage"
            overall_label = "Partial System Outage"
        elif open_incidents:
            overall_state = "degraded"
            overall_label = "Active Incident / Maintenance"
        else:
            overall_state = "operational"
            overall_label = "All Systems Operational"

        avg_uptime = round(sum(uptimes) / len(uptimes), 2) if uptimes else 100.0
        spec = PLANS.get(user["plan"], PLANS["free"])

        return {
            "slug": user["status_slug"],
            "title": user["status_title"],
            "subtitle": user["status_subtitle"],
            "brand_accent": user["brand_accent"],
            "show_branding": not (bool(user["hide_branding"]) and spec.custom_branding),
            "overall_state": overall_state,
            "overall_label": overall_label,
            "overall_uptime_30d": avg_uptime,
            "monitors": monitors,
            "heartbeats": heartbeats,
            "incidents": incidents,
            "updated_at": now,
        }

    def render_public_badge(self, slug: str) -> str | None:
        status = self.get_public_status(slug)
        if not status:
            return None
        state = status["overall_state"]
        if state == "operational":
            return render_badge_svg("status", f"operational · {status['overall_uptime_30d']}%", "#10b981")
        if state == "degraded":
            return render_badge_svg("status", f"degraded · {status['overall_uptime_30d']}%", "#f59e0b")
        return render_badge_svg("status", "outage detected", "#ef4444")

    def render_public_rss(self, slug: str) -> str | None:
        status = self.get_public_status(slug)
        if not status:
            return None
        items_xml = []
        for inc in status["incidents"]:
            items_xml.append(
                f"""    <item>
      <title>{html.escape(inc['title'])}</title>
      <description>{html.escape(inc['message'] or inc['status'])}</description>
      <guid isPermaLink="false">incident-{inc['id']}</guid>
    </item>"""
            )
        joined = "\n".join(items_xml)
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>{html.escape(status['title'])}</title>
    <link>{html.escape(self.settings.base_url)}/s/{html.escape(slug)}</link>
    <description>{html.escape(status['subtitle'])}</description>
{joined}
  </channel>
</rss>"""

    # ------------------------------------------------------------------
    # Optional Seed Demo Workspace
    # ------------------------------------------------------------------
    def seed_demo_data(self) -> dict[str, Any]:
        """Idempotently create a realistic demo account so anyone can explore immediately."""
        demo_email = "founder@pulsebeacon.demo"
        with self.db.session() as conn:
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (demo_email,)).fetchone()
            if existing:
                return {"seeded": False, "email": demo_email}

        user, _, _ = self.auth.register(demo_email, "DemoPass123!", "Acme Cloud", slug="acme-cloud")
        uid = int(user["id"])
        self.billing.set_user_plan(uid, "pro", provider="seed", event_type="demo.seed")

        now = self.db.now()
        with self.db.session() as conn:
            sample_monitors = [
                ("Marketing Website", "https://example.com", "up", 118, 200, 64),
                ("Core REST API", "https://api.example.com/health", "up", 84, 200, 42),
                ("Checkout & Billing", "https://billing.example.com", "up", 142, 200, 11),
            ]
            for name, url, st, lat, code, ssl_days in sample_monitors:
                cur = conn.execute(
                    """
                    INSERT INTO monitors (
                        user_id, name, url, method, expected_status, interval_sec, timeout_sec,
                        is_public, paused, current_status, last_checked_at, last_latency_ms,
                        last_status_code, ssl_expiry_at, ssl_days_left, created_at
                    ) VALUES (?, ?, ?, 'GET', 200, 2592000, 10, 1, 0, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uid, name, url, st, now - 30, lat, code, now + ssl_days * 86400, ssl_days, now - 15 * 86400),
                )
                mid = int(cur.lastrowid)
                for i in range(28, -1, -1):
                    ts = now - i * 86400 + 3600
                    is_up = 0 if (name == "Core REST API" and i == 9) else 1
                    conn.execute(
                        "INSERT INTO check_results (monitor_id, checked_at, is_up, status_code, latency_ms, error) VALUES (?, ?, ?, ?, ?, ?)",
                        (mid, ts, is_up, 200 if is_up else 503, lat + (i % 7) * 9, "" if is_up else "HTTP 503"),
                    )

            conn.execute(
                """
                INSERT INTO heartbeats (user_id, name, token, period_sec, grace_sec, is_public, paused, current_status, last_ping_at, ping_count, created_at)
                VALUES (?, 'Nightly Postgres Backup', 'hb_demo_nightly_backup', 86400, 1800, 1, 0, 'up', ?, 42, ?)
                """,
                (uid, now - 1200, now - 30 * 86400),
            )
            conn.execute(
                """
                INSERT INTO incidents (user_id, title, severity, status, message, is_public, started_at, resolved_at)
                VALUES (?, 'Brief API elevated latency in EU-West', 'minor', 'resolved',
                        'Traffic rerouted cleanly after upstream edge flap. Total impact: 4 minutes.', 1, ?, ?)
                """,
                (uid, now - 9 * 86400, now - 9 * 86400 + 240),
            )

        return {"seeded": True, "email": demo_email, "slug": "acme-cloud"}
