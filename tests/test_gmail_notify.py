"""Tests: Gmail auto-scan fires ONE Windows toast for NEW high threats.

- HIGH/CRITICAL new finding  -> single maybe_notify summary call + notified:true
- LOW/SAFE only              -> silent
- Rescan of known threat     -> silent (no toast spam), results still returned
- LOW -> HIGH escalation     -> notifies on the escalating scan
- utils.notify: backend order, failure fallback, never raises
All desktop delivery is mocked; no real toasts. No real Gmail needed.
"""
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("GMAIL_CLIENT_ID", "test-id")
os.environ.setdefault("GMAIL_CLIENT_SECRET", "test-secret")

import time

import app as appmod
import database as db
from modules import phishing
from utils import notify as notify_mod


@pytest.fixture(autouse=True)
def _no_vt():
    with patch.object(phishing.vt, "vt_get_url_report",
                      return_value={"configured": False}):
        yield


@pytest.fixture(autouse=True)
def _clean():
    try:
        db.clear_gmail_tokens()
    except Exception:
        pass
    yield
    conn = db.get_db()
    conn.execute("DELETE FROM scans WHERE details LIKE '%notify-t%'")
    conn.execute("DELETE FROM alerts WHERE message LIKE '%notify-t%'")
    conn.commit()
    conn.close()
    try:
        db.clear_gmail_tokens()
    except Exception:
        pass


def make_client():
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


def _authed(c):
    with c.session_transaction() as s:
        s["gmail_token"] = "tok"
        s["gmail_expires_at"] = time.time() + 3600


def _stats(found=1):
    return {"scope": {"limit": 10}, "query": "q", "found": found,
            "processed": found, "skipped": 0, "pages": 1, "truncated": False}


def _item(gid, level="HIGH", score=80):
    return {"gmail_id": gid, "from": "evil@notify-t.com", "subject": f"Urgent {gid}",
            "date": "", "risk_level": level, "risk_score": score,
            "reasons": ["phish reason"], "details": {}}


def _scan(c, items, mocked_notify):
    with patch.object(appmod.phishing, "scan_gmail_messages_with_stats",
                      return_value=(items, _stats(len(items)))):
        return c.post("/api/gmail/scan", json={"limit": 10})


# ---------- trigger behavior ----------

def test_new_high_finding_sends_single_summary_toast():
    c = make_client()
    _authed(c)
    mocked = MagicMock()
    with patch.object(appmod, "maybe_notify", mocked):
        r = _scan(c, [_item("notify-t-high1"), _item("notify-t-low1", "LOW", 20)], mocked)
    assert r.status_code == 200
    data = r.get_json()
    assert data["notified"] is True and data["new_threats"] == 1
    assert mocked.call_count == 1  # one summary toast, not one per email
    level, title, message = mocked.call_args[0]
    assert level == "HIGH"
    assert "1" in title and "Urgent notify-t-high1" in message


def test_critical_sets_top_severity():
    c = make_client()
    _authed(c)
    mocked = MagicMock()
    with patch.object(appmod, "maybe_notify", mocked):
        r = _scan(c, [_item("notify-t-crit1", "CRITICAL", 95)], mocked)
    assert r.get_json()["notified"] is True
    assert mocked.call_args[0][0] == "CRITICAL"


def test_low_only_stays_silent():
    c = make_client()
    _authed(c)
    mocked = MagicMock()
    with patch.object(appmod, "maybe_notify", mocked):
        r = _scan(c, [_item("notify-t-safe1", "SAFE", 0),
                      _item("notify-t-low2", "LOW", 20)], mocked)
    assert r.status_code == 200
    assert r.get_json()["notified"] is False
    mocked.assert_not_called()


def test_rescan_of_known_threat_does_not_retoast():
    c = make_client()
    _authed(c)
    mocked = MagicMock()
    with patch.object(appmod, "maybe_notify", mocked):
        first = _scan(c, [_item("notify-t-repeat1")], mocked)
        assert first.get_json()["notified"] is True
        assert mocked.call_count == 1
        second = _scan(c, [_item("notify-t-repeat1")], mocked)
    assert second.status_code == 200
    assert second.get_json()["notified"] is False
    assert mocked.call_count == 1  # still one: no toast spam on rescan
    conn = db.get_db()
    n = conn.execute("SELECT COUNT(*) c FROM scans WHERE details LIKE ?",
                     ('%"gmail_id": "notify-t-repeat1"%',)).fetchone()["c"]
    conn.close()
    assert n == 1


def test_escalation_to_high_notifies():
    c = make_client()
    _authed(c)
    mocked = MagicMock()
    with patch.object(appmod, "maybe_notify", mocked):
        _scan(c, [_item("notify-t-escal1", "LOW", 20)], mocked)
        mocked.assert_not_called()
        r = _scan(c, [_item("notify-t-escal1", "HIGH", 80)], mocked)
    assert r.get_json()["notified"] is True
    assert mocked.call_count == 1


# ---------- utils.notify unit behavior ----------

def test_maybe_notify_levels():
    with patch.object(notify_mod, "send_desktop_notification",
                      return_value="powershell-toast") as s:
        assert notify_mod.maybe_notify("HIGH", "t", "m") == "powershell-toast"
        assert notify_mod.maybe_notify("CRITICAL", "t", "m") == "powershell-toast"
        assert s.call_count == 2
    with patch.object(notify_mod, "send_desktop_notification") as s:
        assert notify_mod.maybe_notify("LOW", "t", "m") == "no-notify"
        assert notify_mod.maybe_notify("SAFE", "t", "m") == "no-notify"
        s.assert_not_called()


def test_send_never_raises_and_falls_back():
    import subprocess
    # PowerShell fails -> plyer fails -> console-only, no exception.
    with patch.object(subprocess, "run", return_value=MagicMock(returncode=1)):
        with patch("plyer.notification.notify", side_effect=RuntimeError("no gui")):
            assert notify_mod.send_desktop_notification("t", "m") == "console-only"


def test_powershell_backend_used_on_success():
    import subprocess
    fake = MagicMock(returncode=0)
    with patch.object(subprocess, "run", return_value=fake) as r:
        assert notify_mod.send_desktop_notification("Hello", "World") == "powershell-toast"
    args = r.call_args[0][0]
    assert args[0] == "powershell" and "-File" in args
    assert args[-1].endswith(".ps1")
