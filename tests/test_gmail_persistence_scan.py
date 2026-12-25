"""Tests for Gmail OAuth persistence + extended scan (mocked Gmail API only).

No real Gmail account is required: all Google HTTP calls are mocked.
"""
import json
import os
import sys
import time
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("GMAIL_CLIENT_ID", "test-id")
os.environ.setdefault("GMAIL_CLIENT_SECRET", "test-secret")

import app as appmod
import database as db
from modules import phishing


def make_client():
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def setup_function(_):
    try:
        db.clear_gmail_tokens()
    except Exception:
        pass
    db.init_db()


def teardown_function(_):
    try:
        db.clear_gmail_tokens()
    except Exception:
        pass


def _mock_msg(mid, subject="Hi", frm="a@x.com", snippet="hello"):
    return {"id": mid, "snippet": snippet,
            "payload": {"headers": [
                {"name": "Subject", "value": subject},
                {"name": "From", "value": frm},
                {"name": "Date", "value": "Mon, 01 Jan 2024 00:00:00 +0000"}]},
            "labelIds": ["INBOX"]}


def _resp(payload, status=200):
    m = MagicMock()
    m.status_code = status
    m.json.return_value = payload
    return m


# ---------- persistence ----------

def test_db_persistence_survives_navigation_and_restart():
    db.save_gmail_tokens("ACC-123", "REF-123", time.time() + 3600,
                         "user@example.com", "2024-01-01")
    # Fresh client, empty session (new tab / browser refresh / Flask restart).
    c = make_client()
    st = c.get("/api/gmail/status").get_json()
    assert st["connected"] is True
    assert st["email"] == "user@example.com"
    body = c.get("/api/gmail/status").get_data(as_text=True)
    assert "ACC-123" not in body and "REF-123" not in body
    # All relevant pages agree without any session cookie tokens.
    assert "Gmail Connected" in c.get("/phishing").get_data(as_text=True)
    assert "connected" in c.get("/").get_data(as_text=True)


def test_tokens_encrypted_at_rest():
    db.save_gmail_tokens("PLAINTEXT-ACCESS", "PLAINTEXT-REFRESH",
                         time.time() + 3600, "u@x.com", "")
    conn = db.get_db()
    row = dict(conn.execute("SELECT * FROM gmail_auth WHERE id=1").fetchone())
    conn.close()
    assert "PLAINTEXT-ACCESS" not in json.dumps(row)
    assert "PLAINTEXT-REFRESH" not in json.dumps(row)
    loaded = db.load_gmail_tokens()
    assert loaded["access_token"] == "PLAINTEXT-ACCESS"
    assert loaded["refresh_token"] == "PLAINTEXT-REFRESH"


def test_login_not_redirected_to_google_when_connected():
    db.save_gmail_tokens("ACC", "REF", time.time() + 3600, "u@x.com", "")
    c = make_client()
    r = c.get("/api/gmail/login")
    assert r.status_code == 302
    assert "accounts.google.com" not in r.headers["Location"]


def test_expired_token_auto_refreshes_via_refresh_token():
    db.save_gmail_tokens("OLD-ACC", "REF-1", time.time() - 100, "u@x.com", "")
    fake_new = {"access_token": "NEW-ACC", "expires_in": 3600}
    with patch.object(phishing, "refresh_access_token", return_value=fake_new):
        c = make_client()
        st = c.get("/api/gmail/status").get_json()
    assert st["connected"] is True
    assert db.load_gmail_tokens()["access_token"] == "NEW-ACC"


def test_revoked_refresh_clears_auth_and_prompts_reconnect():
    db.save_gmail_tokens("OLD-ACC", "BAD-REF", time.time() - 100, "u@x.com", "")
    with patch.object(phishing, "refresh_access_token",
                      side_effect=PermissionError("invalid_grant revoked")):
        c = make_client()
        st = c.get("/api/gmail/status").get_json()
    assert st["connected"] is False
    assert st.get("revoked") is True or st.get("expired") is True
    assert db.load_gmail_tokens()["access_token"] == ""
    html = make_client().get("/phishing").get_data(as_text=True)
    assert "Reconnect" in html or "Connect Gmail" in html


def test_disconnect_revokes_and_clears_server_store():
    db.save_gmail_tokens("ACC", "REF", time.time() + 3600, "u@x.com", "")
    with patch.object(phishing, "revoke_token", return_value=True) as rv:
        c = make_client()
        r = c.post("/api/gmail/disconnect", headers={"Accept": "application/json"})
    assert r.get_json()["connected"] is False
    assert rv.called  # revocation attempted
    assert db.load_gmail_tokens()["access_token"] == ""
    assert make_client().get("/api/gmail/status").get_json()["connected"] is False


# ---------- pagination / filters ----------

def test_pagination_beyond_10_collects_all_pages():
    # Page 1: 2 ids + nextPageToken; page 2: 1 id, no token. limit=all.
    calls = {"n": 0}

    def fake_get(url, headers=None, params=None, timeout=None):
        calls["n"] += 1
        if "messages/" in url and not url.endswith("messages"):
            mid = url.rsplit("/", 1)[-1]
            return _resp(_mock_msg(mid, subject=f"Sub {mid}"))
        if calls["n"] == 1:
            return _resp({"messages": [{"id": "p1a"}, {"id": "p1b"}],
                          "nextPageToken": "tok2"})
        return _resp({"messages": [{"id": "p2a"}]})

    with patch("requests.get", side_effect=fake_get):
        items, stats = phishing.scan_gmail_messages_with_stats(
            "ACC", limit=None, mailbox="all", newer_than=None)
    assert stats["found"] == 3
    assert stats["pages"] == 2
    assert stats["truncated"] is False
    assert sorted(i["gmail_id"] for i in items) == ["p1a", "p1b", "p2a"]


def test_scan_limit_50_caps_results():
    ids = [{"id": f"m{i}"} for i in range(60)]

    def fake_get(url, headers=None, params=None, timeout=None):
        if "messages/" in url and not url.endswith("messages"):
            return _resp(_mock_msg(url.rsplit("/", 1)[-1]))
        assert (params or {}).get("maxResults", 0) <= 500
        return _resp({"messages": ids})  # one fat page; limiter must cap

    with patch("requests.get", side_effect=fake_get):
        items, stats = phishing.scan_gmail_messages_with_stats("ACC", limit=50)
    assert len(items) == 50
    assert stats["found"] == 50


def test_scan_filters_build_expected_query():
    seen = {}

    def fake_get(url, headers=None, params=None, timeout=None):
        if url.endswith("messages"):
            seen.update(params or {})
            return _resp({"messages": []})
        return _resp(_mock_msg("x"))

    with patch("requests.get", side_effect=fake_get):
        phishing.scan_gmail_messages_with_stats(
            "ACC", limit=10, mailbox="inbox", unread_only=True, newer_than="1d")
    assert "in:inbox" in seen.get("q", "")
    assert "is:unread" in seen.get("q", "")
    assert "newer_than:1d" in seen.get("q", "")


def test_api_scan_reports_scope_and_counts():
    db.save_gmail_tokens("ACC", "REF", time.time() + 3600, "u@x.com", "")
    fake_items = [{"gmail_id": "s1", "from": "a@x.com", "subject": "S1",
                   "date": "", "risk_level": "LOW", "risk_score": 5,
                   "reasons": ["r"], "details": {}}]
    stats = {"scope": {"limit": 50, "mailbox": "inbox", "unread_only": False,
                       "newer_than": "7d", "query": "in:inbox newer_than:7d"},
             "query": "in:inbox newer_than:7d", "found": 1, "processed": 1,
             "skipped": 0, "pages": 1, "truncated": False}
    with patch.object(phishing, "scan_gmail_messages_with_stats",
                      return_value=(fake_items, stats)) as m:
        c = make_client()
        r = c.post("/api/gmail/scan", json={"limit": 50, "mailbox": "inbox",
                                            "unread_only": False, "newer_than": "7d"})
    assert r.status_code == 200
    data = r.get_json()
    assert data["scope"]["limit"] == 50
    assert data["found"] == 1 and data["processed"] == 1 and "skipped" in data
    assert "ACC" not in r.get_data(as_text=True)
    assert m.called
    # cleanup scan row
    conn = db.get_db()
    conn.execute("DELETE FROM scans WHERE details LIKE '%\"gmail_id\": \"s1\"%'")
    conn.commit(); conn.close()


# ---------- duplicates ----------

def test_rescan_updates_instead_of_duplicating():
    db.save_gmail_tokens("ACC", "REF", time.time() + 3600, "u@x.com", "")
    fake = [{"gmail_id": "dup-m1", "from": "a@x.com", "subject": "Same",
             "date": "", "risk_level": "LOW", "risk_score": 5,
             "reasons": ["r"], "details": {}}]
    stats = {"scope": {}, "query": "q", "found": 1, "processed": 1,
             "skipped": 0, "pages": 1, "truncated": False}
    with patch.object(phishing, "scan_gmail_messages_with_stats",
                      return_value=(fake, stats)):
        c = make_client()
        first = c.post("/api/gmail/scan", json={"limit": 10}).get_json()
        second = c.post("/api/gmail/scan", json={"limit": 10}).get_json()
    assert first["results"][0]["scan_id"] == second["results"][0]["scan_id"]
    assert second.get("updated", 0) >= 1
    conn = db.get_db()
    n = conn.execute("SELECT COUNT(*) c FROM scans WHERE details LIKE ?",
                     ('%"gmail_id": "dup-m1"%',)).fetchone()["c"]
    conn.execute("DELETE FROM scans WHERE details LIKE '%\"gmail_id\": \"dup-m1\"%'")
    conn.commit(); conn.close()
    assert n == 1


# ---------- errors ----------

def test_gmail_401_surfaces_reconnect():
    def fake_get(url, headers=None, params=None, timeout=None):
        return _resp({"error": {"message": "Invalid Credentials",
                                "status": "UNAUTHENTICATED"}}, status=401)

    with patch("requests.get", side_effect=fake_get):
        c = make_client()
        with c.session_transaction() as s:
            s["gmail_token"] = "BAD"
            s["gmail_expires_at"] = time.time() + 3600
        r = c.post("/api/gmail/scan", json={"limit": 10})
    assert r.status_code == 401
    assert r.get_json().get("expired") is True


def test_rate_limit_handled_gracefully():
    def fake_get(url, headers=None, params=None, timeout=None):
        return _resp({"error": {"message": "Quota exceeded"}}, status=429)

    with patch("time.sleep", return_value=None):
        # force fast-fail: backoff guard raises RuntimeError mentioning rate-limit
        import modules.phishing as ph
        orig = ph.list_gmail_message_ids
        try:
            def boom(*a, **k):
                raise RuntimeError("Gmail API rate-limited (HTTP 429). Try again later.")
            ph.list_gmail_message_ids = boom
            c = make_client()
            with c.session_transaction() as s:
                s["gmail_token"] = "T"
                s["gmail_expires_at"] = time.time() + 3600
            r = c.post("/api/gmail/scan", json={"limit": 10})
        finally:
            ph.list_gmail_message_ids = orig
    assert r.status_code in (429, 500, 503)
    assert "error" in r.get_json()


def test_network_failure_returns_retryable_error():
    with patch("requests.get", side_effect=ConnectionError("dns down")):
        c = make_client()
        with c.session_transaction() as s:
            s["gmail_token"] = "T"
            s["gmail_expires_at"] = time.time() + 3600
        # Bypass with_stats' list helper raising ConnectionError from requests
        with patch.object(phishing, "list_gmail_message_ids",
                          side_effect=ConnectionError("Gmail list network failure: dns down")):
            r = c.post("/api/gmail/scan", json={"limit": 10})
    assert r.status_code in (500, 503)
    assert "error" in r.get_json()


# ---------- honest verdict ----------

def test_clean_email_not_called_safe_guarantee():
    r = phishing.analyze_message("Hi, just checking in about lunch tomorrow.")
    assert r["risk_score"] == 0
    assert any("No suspicious indicators detected" in x for x in r["reasons"])
