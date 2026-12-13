"""Plan quotas, billing workflows, and HMAC-verified payment webhooks."""

from __future__ import annotations

import hashlib
import hmac
import urllib.parse
from typing import Any

from .config import PLANS, PlanSpec, Settings
from .db import Database


class QuotaError(ValueError):
    """Raised when a user hits their subscription plan limit."""


class BillingService:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    @staticmethod
    def get_plan(plan_id: str) -> PlanSpec:
        return PLANS.get(plan_id, PLANS["free"])

    def get_usage(self, user_id: int) -> dict[str, int]:
        with self.db.session() as conn:
            monitors = int(conn.execute("SELECT COUNT(*) FROM monitors WHERE user_id = ?", (user_id,)).fetchone()[0])
            heartbeats = int(
                conn.execute("SELECT COUNT(*) FROM heartbeats WHERE user_id = ?", (user_id,)).fetchone()[0]
            )
            channels = int(
                conn.execute("SELECT COUNT(*) FROM alert_channels WHERE user_id = ?", (user_id,)).fetchone()[0]
            )
        return {"monitors": monitors, "heartbeats": heartbeats, "alert_channels": channels}

    def check_monitor_quota(self, user: dict[str, Any], interval_sec: int) -> None:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        if usage["monitors"] >= spec.max_monitors:
            raise QuotaError(
                f"{spec.name} allows up to {spec.max_monitors} monitors. Upgrade to Pro ($9/mo) for 30 monitors."
            )
        if interval_sec < spec.min_interval_sec:
            raise QuotaError(
                f"{spec.name} minimum check interval is {spec.min_interval_sec}s. Upgrade to Pro for 60s checks."
            )

    def check_heartbeat_quota(self, user: dict[str, Any]) -> None:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        if usage["heartbeats"] >= spec.max_heartbeats:
            raise QuotaError(
                f"{spec.name} allows up to {spec.max_heartbeats} cron heartbeats. Upgrade to Pro ($9/mo) for 25."
            )

    def check_channel_quota(self, user: dict[str, Any]) -> None:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        if usage["alert_channels"] >= spec.max_alert_channels:
            raise QuotaError(
                f"{spec.name} allows up to {spec.max_alert_channels} alert channel. Upgrade to Pro for 10 channels."
            )

    def build_checkout_url(self, user: dict[str, Any], target_plan: str) -> dict[str, Any]:
        if target_plan not in {"pro", "team"}:
            raise ValueError("Invalid target plan. Choose 'pro' or 'team'.")
        base_checkout = (
            self.settings.stripe_checkout_pro_url
            if target_plan == "pro"
            else self.settings.stripe_checkout_team_url
        )
        if base_checkout:
            sep = "&" if "?" in base_checkout else "?"
            params = urllib.parse.urlencode(
                {
                    "prefilled_email": user["email"],
                    "client_reference_id": str(user["id"]),
                }
            )
            return {
                "mode": "hosted_checkout",
                "checkout_url": f"{base_checkout}{sep}{params}",
                "plan": target_plan,
            }
        return {
            "mode": "sandbox" if self.settings.enable_sandbox_billing else "unconfigured",
            "checkout_url": None,
            "plan": target_plan,
            "message": "Set STRIPE_CHECKOUT_PRO_URL / STRIPE_CHECKOUT_TEAM_URL for live payments, or use sandbox switch.",
        }

    def set_user_plan(
        self,
        user_id: int,
        plan: str,
        provider: str = "sandbox",
        event_type: str = "subscription.updated",
        reference_id: str = "",
        subscription_status: str = "active",
    ) -> dict[str, Any]:
        if plan not in PLANS:
            raise ValueError(f"Unknown plan: {plan}")
        spec = PLANS[plan]
        now = self.db.now()
        with self.db.session() as conn:
            conn.execute(
                """
                UPDATE users
                SET plan = ?, subscription_status = ?,
                    hide_branding = CASE WHEN ? = 1 THEN hide_branding ELSE 0 END
                WHERE id = ?
                """,
                (plan, subscription_status, 1 if spec.custom_branding else 0, user_id),
            )
            conn.execute(
                """
                INSERT INTO billing_events (user_id, provider, event_type, plan, amount_cents, reference_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, provider, event_type, plan, spec.price_monthly_usd * 100, reference_id[:120], now),
            )
            row = conn.execute("SELECT id, email, plan, subscription_status FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row)

    def verify_webhook_signature(self, raw_body: bytes, signature_header: str) -> bool:
        if not signature_header:
            return False
        provided = signature_header.strip()
        if provided.startswith("sha256="):
            provided = provided[7:]
        expected = hmac.new(
            self.settings.billing_webhook_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(provided, expected)

    def process_billing_webhook(self, payload: dict[str, Any]) -> dict[str, Any]:
        event_type = str(payload.get("event_type", "subscription.activated"))
        provider = str(payload.get("provider", "webhook"))
        plan = str(payload.get("plan", "pro")).lower()
        email = str(payload.get("email", "")).strip().lower()
        user_id = payload.get("user_id")
        ref_id = str(payload.get("reference_id", ""))

        with self.db.session() as conn:
            if user_id is not None:
                row = conn.execute("SELECT id FROM users WHERE id = ?", (int(user_id),)).fetchone()
            elif email:
                row = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            else:
                row = None
        if not row:
            raise ValueError("Matching user not found for billing webhook.")

        uid = int(row["id"])
        if event_type in {"subscription.canceled", "subscription.expired", "customer.subscription.deleted"}:
            return self.set_user_plan(
                uid, "free", provider=provider, event_type=event_type, reference_id=ref_id, subscription_status="canceled"
            )
        return self.set_user_plan(
            uid, plan if plan in PLANS else "pro", provider=provider, event_type=event_type, reference_id=ref_id
        )

    def summary(self, user: dict[str, Any]) -> dict[str, Any]:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        with self.db.session() as conn:
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, provider, event_type, plan, amount_cents, created_at FROM billing_events WHERE user_id = ? ORDER BY id DESC LIMIT 15",
                    (int(user["id"]),),
                ).fetchall()
            ]
        return {
            "current_plan": spec.__dict__,
            "usage": usage,
            "plans": [p.__dict__ for p in PLANS.values()],
            "sandbox_enabled": self.settings.enable_sandbox_billing,
            "live_checkout_configured": bool(self.settings.stripe_checkout_pro_url),
            "events": events,
        }
