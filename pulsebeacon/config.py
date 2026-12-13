"""Environment-driven configuration for PulseBeacon."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PlanSpec:
    id: str
    name: str
    price_monthly_usd: int
    max_monitors: int
    max_heartbeats: int
    min_interval_sec: int
    max_alert_channels: int
    custom_branding: bool
    retention_days: int


PLANS: dict[str, PlanSpec] = {
    "free": PlanSpec(
        id="free",
        name="Starter (Free)",
        price_monthly_usd=0,
        max_monitors=3,
        max_heartbeats=2,
        min_interval_sec=300,
        max_alert_channels=1,
        custom_branding=False,
        retention_days=7,
    ),
    "pro": PlanSpec(
        id="pro",
        name="Pro",
        price_monthly_usd=9,
        max_monitors=30,
        max_heartbeats=25,
        min_interval_sec=60,
        max_alert_channels=10,
        custom_branding=True,
        retention_days=90,
    ),
    "team": PlanSpec(
        id="team",
        name="Team",
        price_monthly_usd=29,
        max_monitors=150,
        max_heartbeats=100,
        min_interval_sec=30,
        max_alert_channels=50,
        custom_branding=True,
        retention_days=365,
    ),
}


def _env_bool(key: str, default: bool) -> bool:
    raw = os.environ.get(key)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    host: str
    port: int
    base_url: str
    db_path: Path
    turso_database_url: str
    turso_auth_token: str
    secret_key: str
    allow_private_targets: bool
    enable_sandbox_billing: bool
    webhook_signing_secret: str
    stripe_checkout_pro_url: str
    stripe_checkout_team_url: str
    stripe_billing_portal_url: str
    stripe_webhook_secret: str
    stripe_price_pro_id: str
    stripe_price_team_id: str
    lemonsqueezy_checkout_pro_url: str
    lemonsqueezy_checkout_team_url: str
    lemonsqueezy_webhook_secret: str
    billing_webhook_secret: str
    worker_tick_sec: float
    secure_cookies: bool

    @classmethod
    def from_env(cls, db_override: str | None = None) -> "Settings":
        project_root = Path(__file__).resolve().parent.parent
        root = Path(os.environ.get("PULSEBEACON_DATA_DIR", project_root / "data"))
        root.mkdir(parents=True, exist_ok=True)
        db_path = Path(db_override) if db_override else Path(
            os.environ.get("PULSEBEACON_DB_PATH", str(root / "pulsebeacon.db"))
        )
        db_path.parent.mkdir(parents=True, exist_ok=True)

        secret_file = db_path.parent / ".secret_key"
        secret_key = os.environ.get("PULSEBEACON_SECRET_KEY", "").strip()
        if not secret_key:
            if secret_file.exists():
                secret_key = secret_file.read_text(encoding="utf-8").strip()
            else:
                secret_key = secrets.token_hex(32)
                try:
                    secret_file.write_text(secret_key, encoding="utf-8")
                    os.chmod(secret_file, 0o600)
                except OSError:
                    pass

        host = os.environ.get("PULSEBEACON_HOST", "127.0.0.1")
        port = int(os.environ.get("PORT", os.environ.get("PULSEBEACON_PORT", "8080")))
        base_url = os.environ.get("PULSEBEACON_BASE_URL", f"http://{host}:{port}").rstrip("/")

        return cls(
            host=host,
            port=port,
            base_url=base_url,
            db_path=db_path,
            turso_database_url=os.environ.get("TURSO_DATABASE_URL", "").strip(),
            turso_auth_token=os.environ.get("TURSO_AUTH_TOKEN", "").strip(),
            secret_key=secret_key,
            allow_private_targets=_env_bool("PULSEBEACON_ALLOW_PRIVATE_TARGETS", False),
            enable_sandbox_billing=_env_bool("PULSEBEACON_SANDBOX_BILLING", True),
            webhook_signing_secret=os.environ.get("PULSEBEACON_WEBHOOK_SIGNING_SECRET", secret_key[:32]),
            stripe_checkout_pro_url=os.environ.get("STRIPE_CHECKOUT_PRO_URL", "").strip(),
            stripe_checkout_team_url=os.environ.get("STRIPE_CHECKOUT_TEAM_URL", "").strip(),
            stripe_billing_portal_url=os.environ.get("STRIPE_BILLING_PORTAL_URL", "").strip(),
            stripe_webhook_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip(),
            stripe_price_pro_id=os.environ.get("STRIPE_PRICE_PRO_ID", "").strip(),
            stripe_price_team_id=os.environ.get("STRIPE_PRICE_TEAM_ID", "").strip(),
            lemonsqueezy_checkout_pro_url=os.environ.get("LEMONSQUEEZY_CHECKOUT_PRO_URL", "").strip(),
            lemonsqueezy_checkout_team_url=os.environ.get("LEMONSQUEEZY_CHECKOUT_TEAM_URL", "").strip(),
            lemonsqueezy_webhook_secret=os.environ.get("LEMONSQUEEZY_WEBHOOK_SECRET", "").strip(),
            billing_webhook_secret=os.environ.get("BILLING_WEBHOOK_SECRET", secret_key[:32]),
            worker_tick_sec=float(os.environ.get("PULSEBEACON_WORKER_TICK_SEC", "5")),
            secure_cookies=_env_bool("PULSEBEACON_SECURE_COOKIES", base_url.startswith("https://")),
        )
