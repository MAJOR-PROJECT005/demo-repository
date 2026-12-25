"""Flask route tests: connected/disconnected states, scan rendering, no token leak."""
import os
import sys
import time
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("GMAIL_CLIENT_ID", "test-id")
os.environ.setdefault("GMAIL_CLIENT_SECRET", "test-secret")

import app as appmod


@pytest.fixture(autouse=True)
def _no_real_toasts():
    # Route tests must never pop real desktop notifications.
    with patch.object(appmod, "maybe_notify", return_value="mocked") as m:
        yield m


def make_client():
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def test_status_disconnected_by_default():
    c = make_client()
    r = c.get("/api/gmail/status")
    assert r.status_code == 200
    data = r.get_json()
    assert data["connected"] is False
    assert "gmail_token" not in r.get_data(as_text=True).lower()
    assert "access_token" not in data


def test_status_never_exposes_tokens():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "SECRET-ACCESS"
        s["gmail_refresh_token"] = "SECRET-REFRESH"
        s["gmail_expires_at"] = time.time() + 3600
    r = c.get("/api/gmail/status")
    body = r.get_data(as_text=True)
    assert "SECRET-ACCESS" not in body and "SECRET-REFRESH" not in body
    assert r.get_json()["connected"] is True


def test_status_expired():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() - 10
    data = c.get("/api/gmail/status").get_json()
    assert data["connected"] is False and data["expired"] is True


def test_phishing_page_shows_connected_and_hides_connect():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() + 3600
        s["gmail_email"] = "user@example.com"
    html = c.get("/phishing").get_data(as_text=True)
    assert "Gmail Connected" in html
    assert "Disconnect Gmail" in html
    assert "Connect Gmail (OAuth2)" not in html
    assert "SECRET" not in html


def test_phishing_page_shows_connect_when_disconnected():
    c = make_client()
    html = c.get("/phishing").get_data(as_text=True)
    assert "Connect Gmail (OAuth2)" in html
    assert "gm-cards" in html  # dashboard containers present
    assert "gm-empty" in html
    assert "gm-debug" in html


def test_scan_requires_connection():
    c = make_client()
    r = c.post("/api/gmail/scan")
    assert r.status_code == 401
    assert "connected" in r.get_json()


def test_scan_expired_returns_401_reconnect():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() - 10
    r = c.post("/api/gmail/scan")
    assert r.status_code == 401
    assert r.get_json().get("expired") is True


def test_scan_returns_dashboard_fields_and_dedupes():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() + 3600
    try:
        import database as _db
        _db.clear_gmail_tokens()
    except Exception:
        pass
    fake = [
        {"gmail_id": "m1", "from": "a@x.com", "subject": "Hello",
         "risk_level": "SAFE", "risk_score": 5, "reasons": ["ok"], "details": {}},
        {"gmail_id": "m1", "from": "a@x.com", "subject": "Hello",  # duplicate
         "risk_level": "SAFE", "risk_score": 5, "reasons": ["ok"], "details": {}},
        {"gmail_id": "m2", "subject": "",  # missing from/subject/reasons
         "risk_level": "HIGH", "risk_score": 70, "reasons": []},
    ]
    stats = {"scope": {"limit": 10}, "query": "q", "found": 3,
             "processed": 3, "skipped": 0, "pages": 1, "truncated": False}
    with patch.object(appmod.phishing, "scan_gmail_messages_with_stats",
                      return_value=(fake, stats)):
        r = c.post("/api/gmail/scan")
    assert r.status_code == 200
    data = r.get_json()
    assert data["scanned"] == 2  # deduped
    first = data["results"][0]
    for field in ("from", "subject", "risk_level", "risk_score", "reasons", "scanned_at"):
        assert field in first
    assert data["results"][1]["from"] == "(unknown sender)"
    assert data["results"][1]["subject"] == "(no subject)"


def test_disconnect_clears_session():
    c = make_client()
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() + 3600
    r = c.post("/api/gmail/disconnect", headers={"Accept": "application/json"})
    assert r.get_json()["connected"] is False
    assert c.get("/api/gmail/status").get_json()["connected"] is False


def test_callback_oauth_error_redirects():
    c = make_client()
    r = c.get("/api/gmail/callback?error=access_denied")
    assert r.status_code == 302
    assert "gmail=error" in r.headers["Location"]
