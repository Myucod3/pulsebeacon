"""SQLite + Turso (libSQL HTTP v2) persistence layer with safe concurrency."""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    status_slug TEXT NOT NULL UNIQUE,
    status_title TEXT NOT NULL DEFAULT 'Service Status',
    status_subtitle TEXT NOT NULL DEFAULT 'Live system uptime and incident history',
    brand_accent TEXT NOT NULL DEFAULT '#10b981',
    hide_branding INTEGER NOT NULL DEFAULT 0,
    stripe_customer_id TEXT,
    subscription_status TEXT NOT NULL DEFAULT 'active',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    expected_status INTEGER NOT NULL DEFAULT 200,
    keyword TEXT NOT NULL DEFAULT '',
    interval_sec INTEGER NOT NULL DEFAULT 300,
    timeout_sec INTEGER NOT NULL DEFAULT 10,
    is_public INTEGER NOT NULL DEFAULT 1,
    paused INTEGER NOT NULL DEFAULT 0,
    current_status TEXT NOT NULL DEFAULT 'pending',
    last_checked_at INTEGER,
    last_latency_ms INTEGER,
    last_status_code INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    ssl_expiry_at INTEGER,
    ssl_days_left INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL,
    is_up INTEGER NOT NULL,
    status_code INTEGER,
    latency_ms INTEGER,
    error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_check_results_monitor_time
    ON check_results(monitor_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS heartbeats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    period_sec INTEGER NOT NULL DEFAULT 3600,
    grace_sec INTEGER NOT NULL DEFAULT 300,
    is_public INTEGER NOT NULL DEFAULT 1,
    paused INTEGER NOT NULL DEFAULT 0,
    current_status TEXT NOT NULL DEFAULT 'pending',
    last_ping_at INTEGER,
    last_ping_ip TEXT NOT NULL DEFAULT '',
    last_payload TEXT NOT NULL DEFAULT '',
    ping_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    monitor_id INTEGER REFERENCES monitors(id) ON DELETE SET NULL,
    heartbeat_id INTEGER REFERENCES heartbeats(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'major',
    status TEXT NOT NULL DEFAULT 'investigating',
    message TEXT NOT NULL DEFAULT '',
    is_public INTEGER NOT NULL DEFAULT 1,
    started_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_incidents_user_started
    ON incidents(user_id, started_at DESC);

CREATE TABLE IF NOT EXISTS alert_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    target_url TEXT NOT NULL,
    secret_note TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id INTEGER REFERENCES alert_channels(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    response_code INTEGER,
    error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS billing_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    provider TEXT NOT NULL,
    event_type TEXT NOT NULL,
    plan TEXT NOT NULL,
    amount_cents INTEGER NOT NULL DEFAULT 0,
    reference_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
"""


class DictRow:
    """sqlite3.Row-compatible row supporting row['col'], row[0], and dict(row)."""

    __slots__ = ("_cols", "_vals", "_map")

    def __init__(self, cols: list[str], vals: list[Any]) -> None:
        self._cols = cols
        self._vals = vals
        self._map = dict(zip(cols, vals))

    def keys(self) -> list[str]:
        return self._cols

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._vals[key]
        return self._map[key]

    def __iter__(self) -> Iterator[Any]:
        return iter(self._vals)

    def __len__(self) -> int:
        return len(self._vals)


def _encode_hrana_arg(val: Any) -> dict[str, Any]:
    if val is None:
        return {"type": "null"}
    if isinstance(val, bool):
        return {"type": "integer", "value": "1" if val else "0"}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    if isinstance(val, float):
        return {"type": "float", "value": val}
    if isinstance(val, bytes):
        return {"type": "blob", "base64": base64.b64encode(val).decode("ascii")}
    return {"type": "text", "value": str(val)}


def _decode_hrana_val(cell: dict[str, Any]) -> Any:
    ctype = cell.get("type")
    if ctype == "null":
        return None
    if ctype == "integer":
        return int(cell["value"])
    if ctype == "float":
        return float(cell["value"])
    if ctype == "blob":
        return base64.b64decode(cell.get("base64", ""))
    return cell.get("value")


class TursoCursor:
    def __init__(self, rows: list[DictRow], rowcount: int, lastrowid: int | None) -> None:
        self._rows = rows
        self._idx = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self) -> DictRow | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[DictRow]:
        out = self._rows[self._idx :]
        self._idx = len(self._rows)
        return out


class TursoConnection:
    """Zero-dependency Turso libSQL Hrana v2 HTTP client with sqlite3-like API."""

    def __init__(self, base_url: str, auth_token: str) -> None:
        url = base_url.strip().rstrip("/")
        if url.startswith("libsql://"):
            url = "https://" + url[len("libsql://") :]
        self._endpoint = f"{url}/v2/pipeline"
        self._auth_token = auth_token

    def _post_pipeline(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        payload = json.dumps({"requests": requests + [{"type": "close"}]}, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "PulseBeacon-DB/1.0"}
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"
        req = urllib.request.Request(self._endpoint, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")[:300]
            exc.close()
            raise sqlite3.OperationalError(f"Turso HTTP {exc.code}: {detail}") from exc
        except Exception as exc:
            raise sqlite3.OperationalError(f"Turso connection error: {exc}") from exc

        results = data.get("results") or []
        for item in results:
            if item.get("type") == "error":
                msg = (item.get("error") or {}).get("message", "Unknown Turso SQL error")
                if "UNIQUE" in msg or "CONSTRAINT" in msg:
                    raise sqlite3.IntegrityError(msg)
                raise sqlite3.OperationalError(msg)
        return results

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> TursoCursor:
        stmt: dict[str, Any] = {"sql": sql}
        if params:
            stmt["args"] = [_encode_hrana_arg(v) for v in params]
        results = self._post_pipeline([{"type": "execute", "stmt": stmt}])
        res = ((results[0].get("response") or {}).get("result")) or {}
        cols = [str(c.get("name", "")) for c in (res.get("cols") or [])]
        rows = [
            DictRow(cols, [_decode_hrana_val(cell) for cell in raw_row])
            for raw_row in (res.get("rows") or [])
        ]
        rowcount = int(res.get("affected_row_count") or 0)
        raw_id = res.get("last_insert_rowid")
        lastrowid = int(raw_id) if raw_id is not None else None
        return TursoCursor(rows=rows, rowcount=rowcount, lastrowid=lastrowid)

    def executescript(self, script: str) -> None:
        stmts: list[dict[str, Any]] = []
        for chunk in script.split(";"):
            sql = chunk.strip()
            if not sql:
                continue
            if sql.upper().startswith("PRAGMA JOURNAL_MODE") or sql.upper().startswith("PRAGMA SYNCHRONOUS"):
                continue
            stmts.append({"type": "execute", "stmt": {"sql": sql}})
        if stmts:
            self._post_pipeline(stmts)

    def commit(self) -> None:
        return

    def rollback(self) -> None:
        return

    def close(self) -> None:
        return


class Database:
    """Thread-safe SQLite / Turso cloud database wrapper."""

    def __init__(
        self,
        db_path: Path,
        turso_url: str = "",
        turso_token: str = "",
    ) -> None:
        self.db_path = Path(db_path)
        self.turso_url = turso_url.strip()
        self.turso_token = turso_token.strip()
        self.backend = "turso" if self.turso_url else "sqlite"
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> Any:
        if self.turso_url:
            return TursoConnection(self.turso_url, self.turso_token)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()

    @contextmanager
    def session(self) -> Iterator[Any]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def now(self) -> int:
        return int(time.time())
