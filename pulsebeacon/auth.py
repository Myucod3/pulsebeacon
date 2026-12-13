"""Authentication, session management, API keys, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from .db import Database

SESSION_TTL_SEC = 14 * 24 * 3600
PBKDF2_ITERATIONS = 260_000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,38}[a-z0-9]$")


class AuthError(ValueError):
    """Raised when registration or authentication fails."""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iter_s, salt_hex, hash_hex = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    if len(cleaned) < 4:
        cleaned = f"team-{cleaned or 'app'}-{secrets.token_hex(2)}"
    return cleaned[:40].strip("-")


def validate_slug(slug: str) -> str:
    s = slug.strip().lower()
    if not SLUG_RE.match(s):
        raise AuthError("Status page slug must be 4-40 chars (lowercase letters, numbers, hyphens).")
    if s in {"api", "app", "login", "signup", "admin", "status", "ping", "badge", "assets", "static"}:
        raise AuthError("That slug is reserved. Please choose another.")
    return s


@dataclass
class AuthContext:
    user: dict[str, Any]
    csrf_token: str | None = None
    via_api_key: bool = False


class AuthService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def register(self, email: str, password: str, name: str, slug: str | None = None) -> tuple[dict[str, Any], str, str]:
        email_clean = email.strip().lower()
        name_clean = name.strip() or email_clean.split("@")[0]
        if not EMAIL_RE.match(email_clean):
            raise AuthError("Please enter a valid email address.")
        if len(password) < 8:
            raise AuthError("Password must be at least 8 characters.")
        if len(name_clean) > 80:
            raise AuthError("Name must be 80 characters or fewer.")

        base_slug = validate_slug(slug) if slug else slugify(name_clean)
        now = self.db.now()
        pw_hash = hash_password(password)

        with self.db.session() as conn:
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (email_clean,)).fetchone()
            if existing:
                raise AuthError("An account with that email already exists.")

            candidate = base_slug
            suffix = 1
            while conn.execute("SELECT id FROM users WHERE status_slug = ?", (candidate,)).fetchone():
                suffix += 1
                candidate = f"{base_slug[:34]}-{suffix}"

            cur = conn.execute(
                """
                INSERT INTO users (email, name, password_hash, plan, status_slug, status_title, created_at)
                VALUES (?, ?, ?, 'free', ?, ?, ?)
                """,
                (email_clean, name_clean, pw_hash, candidate, f"{name_clean} Status", now),
            )
            user_id = int(cur.lastrowid)
            user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

            raw_session, csrf = self._create_session_in_tx(conn, user_id, now)
            return self._public_user(user_row), raw_session, csrf

    def login(self, email: str, password: str) -> tuple[dict[str, Any], str, str]:
        email_clean = email.strip().lower()
        with self.db.session() as conn:
            user_row = conn.execute("SELECT * FROM users WHERE email = ?", (email_clean,)).fetchone()
            if not user_row or not verify_password(password, user_row["password_hash"]):
                raise AuthError("Invalid email or password.")
            now = self.db.now()
            raw_session, csrf = self._create_session_in_tx(conn, int(user_row["id"]), now)
            return self._public_user(user_row), raw_session, csrf

    def logout(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self.db.session() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))

    def authenticate_session(self, raw_token: str) -> AuthContext | None:
        if not raw_token:
            return None
        now = self.db.now()
        with self.db.session() as conn:
            row = conn.execute(
                """
                SELECT s.csrf_token, s.expires_at, u.*
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (hash_token(raw_token),),
            ).fetchone()
            if not row:
                return None
            if int(row["expires_at"]) < now:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))
                return None
            return AuthContext(user=self._public_user(row), csrf_token=row["csrf_token"], via_api_key=False)

    def authenticate_api_key(self, raw_key: str) -> AuthContext | None:
        if not raw_key or not raw_key.startswith("pb_live_"):
            return None
        now = self.db.now()
        with self.db.session() as conn:
            row = conn.execute(
                """
                SELECT k.id AS key_id, u.*
                FROM api_keys k
                JOIN users u ON u.id = k.user_id
                WHERE k.key_hash = ?
                """,
                (hash_token(raw_key),),
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now, int(row["key_id"])))
            return AuthContext(user=self._public_user(row), csrf_token=None, via_api_key=True)

    def create_api_key(self, user_id: int, name: str) -> dict[str, Any]:
        clean_name = (name or "Default API Key").strip()[:60]
        raw_key = f"pb_live_{secrets.token_urlsafe(28)}"
        prefix = raw_key[:14]
        now = self.db.now()
        with self.db.session() as conn:
            cur = conn.execute(
                """
                INSERT INTO api_keys (user_id, name, key_prefix, key_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user_id, clean_name, prefix, hash_token(raw_key), now),
            )
            return {
                "id": int(cur.lastrowid),
                "name": clean_name,
                "key_prefix": prefix,
                "api_key": raw_key,
                "created_at": now,
            }

    def list_api_keys(self, user_id: int) -> list[dict[str, Any]]:
        with self.db.session() as conn:
            rows = conn.execute(
                "SELECT id, name, key_prefix, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_api_key(self, user_id: int, key_id: int) -> bool:
        with self.db.session() as conn:
            cur = conn.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, user_id))
            return cur.rowcount > 0

    def _create_session_in_tx(self, conn: Any, user_id: int, now: int) -> tuple[str, str]:
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        conn.execute(
            """
            INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, hash_token(raw_token), csrf_token, now + SESSION_TTL_SEC, now),
        )
        return raw_token, csrf_token

    @staticmethod
    def _public_user(row: Any) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "email": row["email"],
            "name": row["name"],
            "plan": row["plan"],
            "status_slug": row["status_slug"],
            "status_title": row["status_title"],
            "status_subtitle": row["status_subtitle"],
            "brand_accent": row["brand_accent"],
            "hide_branding": bool(row["hide_branding"]),
            "subscription_status": row["subscription_status"],
            "created_at": int(row["created_at"]),
        }


class RateLimiter:
    """Thread-safe sliding-window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_sec: float) -> bool:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True
