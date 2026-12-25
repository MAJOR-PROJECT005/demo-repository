import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from config import Config

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module TEXT NOT NULL,
    input_summary TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reasons TEXT NOT NULL,
    details TEXT,
    source TEXT DEFAULT 'manual',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    acknowledged INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);
-- Singleton server-side Gmail OAuth credential store (id=1).
-- Tokens are encrypted at rest with a SECRET_KEY-derived key and are
-- NEVER returned to frontend JavaScript. Backward-compatible: created
-- with IF NOT EXISTS so existing databases are untouched otherwise.
CREATE TABLE IF NOT EXISTS gmail_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    access_token TEXT NOT NULL DEFAULT '',
    refresh_token TEXT NOT NULL DEFAULT '',
    expires_at REAL NOT NULL DEFAULT 0,
    email TEXT NOT NULL DEFAULT '',
    connected_at TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL DEFAULT 0
);
"""

def get_db():
    # Generous busy-timeout: the background guard thread and foreground
    # requests share this SQLite file; wait instead of "database is locked".
    conn = sqlite3.connect(Config.DATABASE, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()

def save_scan(module, input_summary, risk_level, risk_score, reasons, details="", source="manual"):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO scans (module, input_summary, risk_level, risk_score, reasons, details, source) VALUES (?,?,?,?,?,?,?)",
        (module, input_summary[:500], risk_level, risk_score, reasons, details, source),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def save_alert(scan_id, title, message, risk_level):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO alerts (scan_id, title, message, risk_level) VALUES (?,?,?,?)",
        (scan_id, title, message, risk_level),
    )
    alert_id = cur.lastrowid
    conn.commit()
    conn.close()
    return alert_id

def fetch_scans(limit=100):
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def fetch_alerts(limit=100, only_unacked=False):
    conn = get_db()
    q = "SELECT * FROM alerts ORDER BY id DESC LIMIT ?"
    if only_unacked:
        q = "SELECT * FROM alerts WHERE acknowledged=0 ORDER BY id DESC LIMIT ?"
    rows = conn.execute(q, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def dashboard_stats():
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
    crit = conn.execute("SELECT COUNT(*) c FROM scans WHERE risk_level='CRITICAL'").fetchone()["c"]
    high = conn.execute("SELECT COUNT(*) c FROM scans WHERE risk_level='HIGH'").fetchone()["c"]
    alerts = conn.execute("SELECT COUNT(*) c FROM alerts WHERE acknowledged=0").fetchone()["c"]
    by_module = conn.execute("SELECT module, COUNT(*) c FROM scans GROUP BY module").fetchall()
    recent = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()
    conn.close()
    return {
        "total_scans": total,
        "critical": crit,
        "high": high,
        "unacked_alerts": alerts,
        "by_module": [dict(r) for r in by_module],
        "recent": [dict(r) for r in recent],
    }


# ---------- Gmail OAuth server-side credential store ----------

def _gmail_key() -> bytes:
    """Key derived from Flask SECRET_KEY (never stored alongside in plaintext)."""
    secret = (Config.SECRET_KEY or "dev-secret-change-me").encode("utf-8")
    return hashlib.sha256(b"cybershield-gmail-at-rest:" + secret).digest()


def _gmail_encrypt(plaintext: str) -> str:
    """Reversible at-rest encryption (XOR + HMAC + base64, stdlib only).

    This keeps tokens out of plaintext DB dumps / cookies. It is NOT a
    substitute for filesystem ACLs on the sqlite file, which remains the
    primary protection for this local single-user app.
    """
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    key = _gmail_key()
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    mac = hmac.new(key, raw, hashlib.sha256).digest()
    return base64.b64encode(mac + xored).decode("ascii")


def _gmail_decrypt(blob: str) -> str:
    if not blob:
        return ""
    try:
        data = base64.b64decode(blob.encode("ascii"))
    except Exception:
        return ""
    if len(data) < 32:
        return ""
    mac, xored = data[:32], data[32:]
    key = _gmail_key()
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(xored))
    expected = hmac.new(key, raw, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        return ""  # wrong SECRET_KEY or tampered row -> treat as missing
    try:
        return raw.decode("utf-8")
    except Exception:
        return ""


def save_gmail_tokens(access_token: str, refresh_token: str | None = None,
                      expires_at: float = 0, email: str = "",
                      connected_at: str = "") -> None:
    """Persist Gmail OAuth credentials server-side (singleton row id=1).

    refresh_token: only overwritten when a non-empty value is provided,
    because Google returns it only on first consent / prompt=consent.
    """
    conn = get_db()
    row = conn.execute("SELECT refresh_token FROM gmail_auth WHERE id=1").fetchone()
    if row is None:
        kept_refresh = refresh_token or ""
        conn.execute(
            "INSERT INTO gmail_auth (id, access_token, refresh_token, expires_at,"
            " email, connected_at, updated_at) VALUES (1,?,?,?,?,?,?)",
            (_gmail_encrypt(access_token or ""),
             _gmail_encrypt(kept_refresh), float(expires_at or 0),
             email or "", connected_at or "", time.time()))
    else:
        kept_refresh = refresh_token if refresh_token else _gmail_decrypt(row["refresh_token"] or "")
        conn.execute(
            "UPDATE gmail_auth SET access_token=?, refresh_token=?, expires_at=?,"
            " email=?, connected_at=?, updated_at=? WHERE id=1",
            (_gmail_encrypt(access_token or ""),
             _gmail_encrypt(kept_refresh), float(expires_at or 0),
             email or "", connected_at or "", time.time()))
    conn.commit()
    conn.close()


def load_gmail_tokens() -> dict:
    """Return decrypted server-side credentials (server use ONLY, never JSON)."""
    conn = get_db()
    row = conn.execute("SELECT * FROM gmail_auth WHERE id=1").fetchone()
    conn.close()
    if not row:
        return {"access_token": "", "refresh_token": "", "expires_at": 0,
                "email": "", "connected_at": ""}
    d = dict(row)
    return {
        "access_token": _gmail_decrypt(d.get("access_token") or ""),
        "refresh_token": _gmail_decrypt(d.get("refresh_token") or ""),
        "expires_at": float(d.get("expires_at") or 0),
        "email": d.get("email") or "",
        "connected_at": d.get("connected_at") or "",
    }


def update_gmail_access(access_token: str, expires_at: float) -> None:
    conn = get_db()
    conn.execute("UPDATE gmail_auth SET access_token=?, expires_at=?, updated_at=? WHERE id=1",
                 (_gmail_encrypt(access_token or ""), float(expires_at or 0), time.time()))
    conn.commit()
    conn.close()


def clear_gmail_tokens() -> None:
    conn = get_db()
    conn.execute("DELETE FROM gmail_auth WHERE id=1")
    conn.commit()
    conn.close()


# ---------- Gmail scan dedup / upsert (backward-compatible, no new tables) ----------

def find_scan_by_gmail_id(gmail_id: str):
    """Find the most recent phishing-gmail scan row for a Gmail message id.

    Scans store JSON details including gmail_id; LIKE lookup keeps the
    existing schema untouched.
    """
    if not gmail_id:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM scans WHERE module='phishing-gmail' AND details LIKE ?"
        " ORDER BY id DESC LIMIT 1",
        (f'%"gmail_id": "{gmail_id}"%',)).fetchone()
    conn.close()
    return dict(row) if row else None


def upsert_gmail_scan(gmail_id: str, input_summary: str, risk_level: str,
                      risk_score: int, reasons: str, details: str,
                      source: str = "gmail") -> tuple[int, bool]:
    """Insert or update a phishing-gmail scan keyed by Gmail message id.

    Returns (scan_id, created_new). Updating avoids duplicate rows when the
    same mailbox is scanned repeatedly.
    """
    existing = find_scan_by_gmail_id(gmail_id)
    conn = get_db()
    if existing:
        conn.execute(
            "UPDATE scans SET input_summary=?, risk_level=?, risk_score=?,"
            " reasons=?, details=?, source=? WHERE id=?",
            (input_summary[:500], risk_level, risk_score, reasons, details,
             source, existing["id"]))
        conn.commit()
        conn.close()
        return int(existing["id"]), False
    cur = conn.execute(
        "INSERT INTO scans (module, input_summary, risk_level, risk_score,"
        " reasons, details, source) VALUES ('phishing-gmail',?,?,?,?,?,?)",
        (input_summary[:500], risk_level, risk_score, reasons, details, source))
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return scan_id, True
