"""Plan quotas, billing workflows, and native Stripe + LemonSqueezy webhooks."""

from __future__ import annotations

import hashlib
import hmac
import time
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
                f"{spec.name} allows up to {spec.max_monitors} monitors. Upgrade to Pro (€9/mo) for 30 monitors."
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
                f"{spec.name} allows up to {spec.max_heartbeats} cron heartbeats. Upgrade to Pro (€9/mo) for 25."
            )

    def check_channel_quota(self, user: dict[str, Any]) -> None:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        if usage["alert_channels"] >= spec.max_alert_channels:
            raise QuotaError(
                f"{spec.name} allows up to {spec.max_alert_channels} alert channel. Upgrade to Pro for 10 channels."
            )

    def active_provider(self) -> str:
        if self.settings.lemonsqueezy_checkout_pro_url or self.settings.lemonsqueezy_checkout_team_url:
            return "lemonsqueezy"
        if self.settings.stripe_checkout_pro_url or self.settings.stripe_checkout_team_url:
            return "stripe"
        return "sandbox" if self.settings.enable_sandbox_billing else "unconfigured"

    def build_checkout_url(self, user: dict[str, Any], target_plan: str) -> dict[str, Any]:
        if target_plan not in {"pro", "team"}:
            raise ValueError("Invalid target plan. Choose 'pro' or 'team'.")

        ls_url = (
            self.settings.lemonsqueezy_checkout_pro_url
            if target_plan == "pro"
            else self.settings.lemonsqueezy_checkout_team_url
        )
        if ls_url:
            sep = "&" if "?" in ls_url else "?"
            params = urllib.parse.urlencode(
                {
                    "checkout[email]": user["email"],
                    "checkout[name]": user["name"],
                    "checkout[custom][user_id]": str(user["id"]),
                    "checkout[custom][plan]": target_plan,
                }
            )
            return {
                "mode": "hosted_checkout",
                "provider": "lemonsqueezy",
                "checkout_url": f"{ls_url}{sep}{params}",
                "plan": target_plan,
            }

        stripe_url = (
            self.settings.stripe_checkout_pro_url
            if target_plan == "pro"
            else self.settings.stripe_checkout_team_url
        )
        if stripe_url:
            sep = "&" if "?" in stripe_url else "?"
            params = urllib.parse.urlencode(
                {
                    "prefilled_email": user["email"],
                    "client_reference_id": str(user["id"]),
                }
            )
            return {
                "mode": "hosted_checkout",
                "provider": "stripe",
                "checkout_url": f"{stripe_url}{sep}{params}",
                "plan": target_plan,
            }

        return {
            "mode": "sandbox" if self.settings.enable_sandbox_billing else "unconfigured",
            "provider": "none",
            "checkout_url": None,
            "plan": target_plan,
            "message": "Set LEMONSQUEEZY_CHECKOUT_PRO_URL or STRIPE_CHECKOUT_PRO_URL for live payments.",
        }

    def set_user_plan(
        self,
        user_id: int,
        plan: str,
        provider: str = "sandbox",
        event_type: str = "subscription.updated",
        reference_id: str = "",
        subscription_status: str = "active",
        stripe_customer_id: str | None = None,
    ) -> dict[str, Any]:
        if plan not in PLANS:
            raise ValueError(f"Unknown plan: {plan}")
        spec = PLANS[plan]
        now = self.db.now()
        with self.db.session() as conn:
            if stripe_customer_id:
                conn.execute(
                    """
                    UPDATE users
                    SET plan = ?, subscription_status = ?, stripe_customer_id = ?,
                        hide_branding = CASE WHEN ? = 1 THEN hide_branding ELSE 0 END
                    WHERE id = ?
                    """,
                    (plan, subscription_status, stripe_customer_id[:120], 1 if spec.custom_branding else 0, user_id),
                )
            else:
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

    def _find_user_id(
        self,
        user_id: Any = None,
        email: str = "",
        stripe_customer_id: str = "",
    ) -> int | None:
        with self.db.session() as conn:
            if user_id is not None and str(user_id).isdigit():
                row = conn.execute("SELECT id FROM users WHERE id = ?", (int(user_id),)).fetchone()
                if row:
                    return int(row["id"])
            if stripe_customer_id:
                row = conn.execute(
                    "SELECT id FROM users WHERE stripe_customer_id = ?", (stripe_customer_id,)
                ).fetchone()
                if row:
                    return int(row["id"])
            if email:
                row = conn.execute("SELECT id FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
                if row:
                    return int(row["id"])
        return None

    # ------------------------------------------------------------------
    # Generic HMAC Billing Webhook (/api/webhooks/billing)
    # ------------------------------------------------------------------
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

        uid = self._find_user_id(user_id=user_id, email=email)
        if uid is None:
            raise ValueError("Matching user not found for billing webhook.")

        if event_type in {"subscription.canceled", "subscription.expired", "customer.subscription.deleted"}:
            return self.set_user_plan(
                uid, "free", provider=provider, event_type=event_type, reference_id=ref_id, subscription_status="canceled"
            )
        return self.set_user_plan(
            uid, plan if plan in PLANS else "pro", provider=provider, event_type=event_type, reference_id=ref_id
        )

    # ------------------------------------------------------------------
    # Native Stripe Webhook (/api/webhooks/stripe)
    # ------------------------------------------------------------------
    def verify_stripe_signature(self, raw_body: bytes, sig_header: str, tolerance_sec: int = 300) -> bool:
        secret = self.settings.stripe_webhook_secret
        if not secret or not sig_header:
            return False
        parts: dict[str, list[str]] = {}
        for item in sig_header.split(","):
            if "=" not in item:
                continue
            k, v = item.split("=", 1)
            parts.setdefault(k.strip(), []).append(v.strip())
        if "t" not in parts or "v1" not in parts:
            return False
        try:
            ts = int(parts["t"][0])
        except ValueError:
            return False
        if abs(int(time.time()) - ts) > tolerance_sec:
            return False
        signed_payload = f"{ts}.".encode("utf-8") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        return any(hmac.compare_digest(expected, candidate) for candidate in parts["v1"])

    def _infer_stripe_plan(self, obj: dict[str, Any]) -> str:
        meta = obj.get("metadata") or {}
        if str(meta.get("plan", "")).lower() in {"pro", "team"}:
            return str(meta["plan"]).lower()
        # Check subscription items price IDs
        items = (obj.get("items") or {}).get("data") or []
        for it in items:
            price = it.get("price") or {}
            pid = str(price.get("id", ""))
            if pid and pid == self.settings.stripe_price_team_id:
                return "team"
            if pid and pid == self.settings.stripe_price_pro_id:
                return "pro"
            unit_amount = int(price.get("unit_amount") or 0)
            if unit_amount >= 2500:
                return "team"
            if unit_amount >= 500:
                return "pro"
        amount_total = int(obj.get("amount_total") or obj.get("amount_subtotal") or 0)
        if amount_total >= 2500:
            return "team"
        return "pro"

    def process_stripe_webhook(self, event: dict[str, Any]) -> dict[str, Any]:
        event_type = str(event.get("type", ""))
        obj = (event.get("data") or {}).get("object") or {}
        ref_id = str(event.get("id") or obj.get("id") or "")
        customer_id = str(obj.get("customer") or "")
        client_ref = obj.get("client_reference_id") or (obj.get("metadata") or {}).get("user_id")
        customer_details = obj.get("customer_details") or {}
        email = str(obj.get("customer_email") or customer_details.get("email") or "").strip().lower()

        if event_type not in {
            "checkout.session.completed",
            "customer.subscription.created",
            "customer.subscription.updated",
            "customer.subscription.deleted",
        }:
            return {"ignored": True, "event_type": event_type}

        uid = self._find_user_id(user_id=client_ref, email=email, stripe_customer_id=customer_id)
        if uid is None:
            return {"ignored": True, "reason": "No matching user found", "event_type": event_type}

        sub_status = str(obj.get("status") or "active").lower()
        if event_type == "customer.subscription.deleted" or sub_status in {"canceled", "unpaid", "incomplete_expired"}:
            return self.set_user_plan(
                uid,
                "free",
                provider="stripe",
                event_type=event_type,
                reference_id=ref_id,
                subscription_status="canceled",
                stripe_customer_id=customer_id or None,
            )

        target_plan = self._infer_stripe_plan(obj)
        return self.set_user_plan(
            uid,
            target_plan,
            provider="stripe",
            event_type=event_type,
            reference_id=ref_id,
            subscription_status="active",
            stripe_customer_id=customer_id or None,
        )

    # ------------------------------------------------------------------
    # Native LemonSqueezy Webhook (/api/webhooks/lemonsqueezy)
    # ------------------------------------------------------------------
    def verify_lemonsqueezy_signature(self, raw_body: bytes, sig_header: str) -> bool:
        secret = self.settings.lemonsqueezy_webhook_secret
        if not secret or not sig_header:
            return False
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig_header.strip())

    def process_lemonsqueezy_webhook(self, payload: dict[str, Any]) -> dict[str, Any]:
        meta = payload.get("meta") or {}
        event_type = str(meta.get("event_name", ""))
        custom = meta.get("custom_data") or {}
        data = payload.get("data") or {}
        attrs = data.get("attributes") or {}
        ref_id = str(data.get("id") or "")

        if event_type not in {
            "order_created",
            "subscription_created",
            "subscription_updated",
            "subscription_resumed",
            "subscription_cancelled",
            "subscription_expired",
        }:
            return {"ignored": True, "event_type": event_type}

        email = str(attrs.get("user_email") or "").strip().lower()
        uid = self._find_user_id(user_id=custom.get("user_id"), email=email)
        if uid is None:
            return {"ignored": True, "reason": "No matching user found", "event_type": event_type}

        status = str(attrs.get("status") or "active").lower()
        if event_type in {"subscription_expired"} or status in {"expired", "unpaid"}:
            return self.set_user_plan(
                uid, "free", provider="lemonsqueezy", event_type=event_type, reference_id=ref_id, subscription_status="canceled"
            )
        if event_type == "subscription_cancelled":
            # Keep current plan active until expired, just record status
            with self.db.session() as conn:
                cur_plan = str(conn.execute("SELECT plan FROM users WHERE id = ?", (uid,)).fetchone()["plan"])
            return self.set_user_plan(
                uid, cur_plan, provider="lemonsqueezy", event_type=event_type, reference_id=ref_id, subscription_status="canceling"
            )

        plan_hint = str(custom.get("plan") or attrs.get("variant_name") or attrs.get("product_name") or "").lower()
        target_plan = "team" if "team" in plan_hint else "pro"
        return self.set_user_plan(
            uid, target_plan, provider="lemonsqueezy", event_type=event_type, reference_id=ref_id, subscription_status="active"
        )

    def summary(self, user: dict[str, Any]) -> dict[str, Any]:
        spec = self.get_plan(user["plan"])
        usage = self.get_usage(int(user["id"]))
        provider = self.active_provider()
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
            "provider": provider,
            "sandbox_enabled": self.settings.enable_sandbox_billing,
            "live_checkout_configured": provider in {"stripe", "lemonsqueezy"},
            "billing_portal_url": self.settings.stripe_billing_portal_url or None,
            "events": events,
        }
