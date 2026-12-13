"""Core uptime, SSL expiry, and cron/heartbeat monitoring engine."""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .alerts import AlertDispatcher, validate_outbound_url
from .config import PLANS, Settings
from .db import Database


def inspect_ssl_expiry(hostname: str, port: int = 443, timeout: float = 5.0) -> tuple[int | None, int | None]:
    """Return (expiry_unix_ts, days_remaining) for an HTTPS endpoint, or (None, None)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        if not cert or "notAfter" not in cert:
            return None, None
        dt = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        expiry_ts = int(dt.timestamp())
        days_left = int((expiry_ts - time.time()) // 86400)
        return expiry_ts, days_left
    except Exception:
        return None, None


class MonitorEngine:
    """Executes HTTP/SSL checks and Cron dead-man's switch checks."""

    def __init__(self, db: Database, settings: Settings, alerts: AlertDispatcher) -> None:
        self.db = db
        self.settings = settings
        self.alerts = alerts
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_cleanup_at = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="pulsebeacon-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop_event.wait(self.settings.worker_tick_sec)

    def tick(self) -> None:
        now = self.db.now()
        due_monitors: list[dict[str, Any]] = []
        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM monitors
                WHERE paused = 0
                  AND (last_checked_at IS NULL OR (? - last_checked_at) >= interval_sec)
                ORDER BY COALESCE(last_checked_at, 0) ASC
                LIMIT 20
                """,
                (now,),
            ).fetchall()
            due_monitors = [dict(r) for r in rows]

        for mon in due_monitors:
            if self._stop_event.is_set():
                break
            self.check_monitor(mon)

        self.check_overdue_heartbeats(now)

        if now - self._last_cleanup_at > 3600:
            self.prune_old_results(now)
            self._last_cleanup_at = now

    def check_monitor_by_id(self, monitor_id: int, user_id: int | None = None) -> dict[str, Any] | None:
        with self.db.session() as conn:
            if user_id is not None:
                row = conn.execute(
                    "SELECT * FROM monitors WHERE id = ? AND user_id = ?", (monitor_id, user_id)
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            if not row:
                return None
            mon = dict(row)
        return self.check_monitor(mon)

    def check_monitor(self, mon: dict[str, Any]) -> dict[str, Any]:
        url = mon["url"]
        method = mon["method"].upper()
        expected = int(mon["expected_status"])
        keyword = (mon["keyword"] or "").strip()
        timeout = max(2, min(30, int(mon["timeout_sec"])))

        status_code: int | None = None
        latency_ms: int | None = None
        error_msg = ""
        is_up = False
        ssl_expiry_at = mon.get("ssl_expiry_at")
        ssl_days_left = mon.get("ssl_days_left")

        started = time.perf_counter()
        try:
            validate_outbound_url(url, allow_private=self.settings.allow_private_targets)
            req = urllib.request.Request(
                url,
                method=method,
                headers={"User-Agent": "PulseBeacon-Monitor/1.0 (+https://pulsebeacon.app)"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status_code = int(resp.status)
                body_sample = resp.read(65536).decode("utf-8", errors="ignore") if keyword else ""
            latency_ms = int((time.perf_counter() - started) * 1000)

            if status_code != expected:
                error_msg = f"Expected HTTP {expected}, got {status_code}"
            elif keyword and keyword not in body_sample:
                error_msg = f"Keyword '{keyword}' not found in response body"
            else:
                is_up = True
        except urllib.error.HTTPError as exc:
            latency_ms = int((time.perf_counter() - started) * 1000)
            status_code = int(exc.code)
            if status_code == expected and not keyword:
                is_up = True
            else:
                error_msg = f"HTTP {exc.code}: {exc.reason}"
            exc.close()
        except Exception as exc:
            latency_ms = int((time.perf_counter() - started) * 1000)
            error_msg = str(exc)[:240]

        parsed = urllib.parse.urlparse(url)
        if parsed.scheme == "https" and parsed.hostname and is_up:
            port = parsed.port or 443
            exp_ts, days_left = inspect_ssl_expiry(parsed.hostname, port, timeout=min(5.0, float(timeout)))
            if exp_ts is not None:
                ssl_expiry_at = exp_ts
                ssl_days_left = days_left

        now = self.db.now()
        prev_status = mon["current_status"]
        new_status = "up" if is_up else "down"
        failures = 0 if is_up else int(mon.get("consecutive_failures") or 0) + 1

        alert_payload: tuple[str, str, dict[str, Any]] | None = None
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO check_results (monitor_id, checked_at, is_up, status_code, latency_ms, error)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (int(mon["id"]), now, 1 if is_up else 0, status_code, latency_ms, error_msg),
            )
            conn.execute(
                """
                UPDATE monitors
                SET current_status = ?, last_checked_at = ?, last_latency_ms = ?,
                    last_status_code = ?, last_error = ?, ssl_expiry_at = ?,
                    ssl_days_left = ?, consecutive_failures = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    now,
                    latency_ms,
                    status_code,
                    error_msg,
                    ssl_expiry_at,
                    ssl_days_left,
                    failures,
                    int(mon["id"]),
                ),
            )

            if not is_up and prev_status != "down":
                conn.execute(
                    """
                    INSERT INTO incidents (user_id, monitor_id, title, severity, status, message, is_public, started_at)
                    VALUES (?, ?, ?, 'major', 'investigating', ?, ?, ?)
                    """,
                    (
                        int(mon["user_id"]),
                        int(mon["id"]),
                        f"{mon['name']} is down",
                        error_msg or "Health check failed.",
                        int(mon["is_public"]),
                        now,
                    ),
                )
                alert_payload = (
                    "monitor.down",
                    f"{mon['name']} is DOWN",
                    {
                        "monitor": mon["name"],
                        "url": url,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "message": error_msg or "Monitor failed health check.",
                    },
                )
            elif is_up and prev_status == "down":
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'resolved', resolved_at = ?
                    WHERE monitor_id = ? AND resolved_at IS NULL
                    """,
                    (now, int(mon["id"])),
                )
                alert_payload = (
                    "monitor.up",
                    f"{mon['name']} recovered (UP)",
                    {
                        "monitor": mon["name"],
                        "url": url,
                        "status_code": status_code,
                        "latency_ms": latency_ms,
                        "message": f"Monitor recovered with HTTP {status_code} in {latency_ms}ms.",
                    },
                )

        if alert_payload:
            self.alerts.notify_user(int(mon["user_id"]), *alert_payload)

        return {
            "monitor_id": int(mon["id"]),
            "is_up": is_up,
            "status": new_status,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "error": error_msg,
            "ssl_days_left": ssl_days_left,
            "checked_at": now,
        }

    def record_heartbeat_ping(self, token: str, client_ip: str = "", payload: str = "") -> dict[str, Any] | None:
        now = self.db.now()
        alert_payload: tuple[int, str, str, dict[str, Any]] | None = None
        with self.db.session() as conn:
            row = conn.execute("SELECT * FROM heartbeats WHERE token = ?", (token,)).fetchone()
            if not row:
                return None
            hb = dict(row)
            prev_status = hb["current_status"]
            conn.execute(
                """
                UPDATE heartbeats
                SET current_status = 'up', last_ping_at = ?, last_ping_ip = ?,
                    last_payload = ?, ping_count = ping_count + 1
                WHERE id = ?
                """,
                (now, client_ip[:64], payload[:500], int(hb["id"])),
            )
            if prev_status == "down":
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'resolved', resolved_at = ?
                    WHERE heartbeat_id = ? AND resolved_at IS NULL
                    """,
                    (now, int(hb["id"])),
                )
                alert_payload = (
                    int(hb["user_id"]),
                    "heartbeat.recovered",
                    f"Cron '{hb['name']}' checked in (RECOVERED)",
                    {
                        "heartbeat": hb["name"],
                        "ip": client_ip,
                        "message": "Scheduled job resumed sending heartbeats.",
                    },
                )
            updated = dict(conn.execute("SELECT * FROM heartbeats WHERE id = ?", (int(hb["id"]),)).fetchone())

        if alert_payload:
            self.alerts.notify_user(*alert_payload)
        return updated

    def check_overdue_heartbeats(self, now: int | None = None) -> list[int]:
        ts = now if now is not None else self.db.now()
        tripped: list[tuple[int, str, str, dict[str, Any]]] = []
        tripped_ids: list[int] = []

        with self.db.session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM heartbeats
                WHERE paused = 0
                  AND current_status = 'up'
                  AND last_ping_at IS NOT NULL
                  AND (? - last_ping_at) > (period_sec + grace_sec)
                """,
                (ts,),
            ).fetchall()
            for r in rows:
                hb = dict(r)
                tripped_ids.append(int(hb["id"]))
                overdue_sec = ts - int(hb["last_ping_at"]) - int(hb["period_sec"])
                conn.execute("UPDATE heartbeats SET current_status = 'down' WHERE id = ?", (int(hb["id"]),))
                conn.execute(
                    """
                    INSERT INTO incidents (user_id, heartbeat_id, title, severity, status, message, is_public, started_at)
                    VALUES (?, ?, ?, 'major', 'investigating', ?, ?, ?)
                    """,
                    (
                        int(hb["user_id"]),
                        int(hb["id"]),
                        f"Missed cron heartbeat: {hb['name']}",
                        f"Expected ping every {hb['period_sec']}s (+{hb['grace_sec']}s grace); overdue by {overdue_sec}s.",
                        int(hb["is_public"]),
                        ts,
                    ),
                )
                tripped.append(
                    (
                        int(hb["user_id"]),
                        "heartbeat.missed",
                        f"Missed cron job: {hb['name']}",
                        {
                            "heartbeat": hb["name"],
                            "period_sec": hb["period_sec"],
                            "overdue_sec": overdue_sec,
                            "message": f"Cron job '{hb['name']}' did not ping within its grace window.",
                        },
                    )
                )

        for item in tripped:
            self.alerts.notify_user(*item)
        return tripped_ids

    def prune_old_results(self, now: int) -> None:
        with self.db.session() as conn:
            users = conn.execute("SELECT id, plan FROM users").fetchall()
            for u in users:
                spec = PLANS.get(u["plan"], PLANS["free"])
                cutoff = now - spec.retention_days * 86400
                conn.execute(
                    """
                    DELETE FROM check_results
                    WHERE monitor_id IN (SELECT id FROM monitors WHERE user_id = ?)
                      AND checked_at < ?
                    """,
                    (int(u["id"]), cutoff),
                )
