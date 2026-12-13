"""Multi-channel alert dispatcher (Discord, Slack, Telegram, Signed Webhook)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import Settings
from .db import Database

ALLOWED_CHANNEL_TYPES = {"webhook", "discord", "slack", "telegram"}


def validate_outbound_url(url: str, allow_private: bool = False) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a valid hostname.")
    if not allow_private:
        _assert_public_host(parsed.hostname)
    return url.strip()


def _assert_public_host(hostname: str) -> None:
    low = hostname.lower()
    if low in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise ValueError("Private or loopback target hosts are not allowed.")
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        # Let runtime HTTP check handle unreachable domains rather than blocking valid DNS
        return
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Target host resolves to a restricted address ({ip_str}).")


class AlertDispatcher:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def notify_user(
        self,
        user_id: int,
        event_type: str,
        subject: str,
        details: dict[str, Any],
    ) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            channels = conn.execute(
                "SELECT * FROM alert_channels WHERE user_id = ? AND enabled = 1 ORDER BY id ASC",
                (user_id,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for ch in channels:
            results.append(self.deliver_to_channel(dict(ch), event_type, subject, details))
        return results

    def deliver_to_channel(
        self,
        channel: dict[str, Any],
        event_type: str,
        subject: str,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        ctype = channel["channel_type"]
        target = channel["target_url"]
        payload = self._format_payload(ctype, event_type, subject, details)
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        signature = hmac.new(
            self.settings.webhook_signing_secret.encode("utf-8"),
            body_bytes,
            hashlib.sha256,
        ).hexdigest()

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "PulseBeacon-Alerts/1.0",
            "X-PulseBeacon-Event": event_type,
            "X-PulseBeacon-Signature": f"sha256={signature}",
        }

        delivered = 0
        status_code: int | None = None
        err_msg = ""

        try:
            validate_outbound_url(target, allow_private=self.settings.allow_private_targets)
            req = urllib.request.Request(target, data=body_bytes, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                status_code = int(resp.status)
                delivered = 1 if 200 <= status_code < 300 else 0
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            err_msg = f"HTTP {exc.code}: {exc.reason}"
            exc.close()
        except Exception as exc:
            err_msg = str(exc)[:240]

        now = self.db.now()
        with self.db.session() as conn:
            conn.execute(
                """
                INSERT INTO alert_logs (user_id, channel_id, event_type, subject, delivered, response_code, error, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(channel["user_id"]),
                    int(channel["id"]),
                    event_type,
                    subject[:200],
                    delivered,
                    status_code,
                    err_msg,
                    now,
                ),
            )

        return {
            "channel_id": int(channel["id"]),
            "channel_name": channel["name"],
            "delivered": bool(delivered),
            "status_code": status_code,
            "error": err_msg,
        }

    @staticmethod
    def _format_payload(
        ctype: str,
        event_type: str,
        subject: str,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        is_down = event_type in {"monitor.down", "heartbeat.missed", "ssl.expiring"}
        emoji = "🔴" if is_down else "🟢"
        summary = details.get("message", "")
        text = f"{emoji} **PulseBeacon** — {subject}\n{summary}".strip()

        if ctype == "discord":
            return {
                "username": "PulseBeacon",
                "embeds": [
                    {
                        "title": f"{emoji} {subject}",
                        "description": summary or "Status update from PulseBeacon.",
                        "color": 0xEF4444 if is_down else 0x10B981,
                        "fields": [
                            {"name": str(k), "value": str(v)[:200], "inline": True}
                            for k, v in details.items()
                            if k != "message" and v is not None and str(v) != ""
                        ][:8],
                    }
                ],
            }
        if ctype == "slack":
            return {"text": f"{emoji} *PulseBeacon* — {subject}\n{summary}".strip()}
        if ctype == "telegram":
            return {"text": text}
        return {
            "event": event_type,
            "subject": subject,
            "details": details,
        }
