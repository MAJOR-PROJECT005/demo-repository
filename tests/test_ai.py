"""Tests: optional AI layer (LLM summaries/recommendations) + rule fallback.

All network calls are mocked; no real AI key or Gmail account is needed.
The authoritative risk verdict must never be altered by the AI layer.
"""
import json
import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod
import database as db
from utils import ai


@pytest.fixture(autouse=True)
def _reset():
    ai._CACHE.clear()
    yield
    ai._CACHE.clear()
    conn = db.get_db()
    conn.execute("DELETE FROM scans WHERE input_summary LIKE 'ai-test%'")
    conn.execute("DELETE FROM alerts WHERE message LIKE 'ai-test%'")
    conn.commit()
    conn.close()


def make_client():
    appmod.app.config["TESTING"] = True
    return appmod.app.test_client()


# ---------- configuration / fallback ----------

def test_pytest_never_calls_live_ai():
    # Even if a developer has a key in .env, the suite stays offline.
    with patch.dict(os.environ, {"AI_API_KEY": "sk-should-not-be-used"}):
        assert ai.configured() is False


def test_non_high_uses_rules_without_ai():
    out = ai.summarize_threat("phishing", "LOW", 20, ["minor indicator"], {}, "x")
    assert out["source"] == "rules"
    assert out["ai_applied"] is False
    assert "LOW" in out["summary"]


def test_high_without_ai_uses_rules():
    out = ai.summarize_threat("phishing", "HIGH", 80, ["bad link"], {}, "x")
    assert out["source"] == "rules"
    assert out["configured"] is False
    assert "HIGH" in out["summary"]


def test_high_with_ai_returns_llm_summary():
    with patch.object(ai, "configured", return_value=True), \
         patch.object(ai, "_chat", return_value="This email impersonates a bank and pressures the recipient to act fast."):
        out = ai.summarize_threat("phishing-gmail", "CRITICAL", 95,
                                  ["bank impersonation"], {}, "x")
    assert out["source"] == "ai"
    assert out["ai_applied"] is True
    assert "bank" in out["summary"].lower()


def test_ai_failure_falls_back_and_never_raises():
    with patch.object(ai, "configured", return_value=True), \
         patch.object(ai, "_chat", side_effect=RuntimeError("timeout")):
        out = ai.summarize_threat("phishing", "HIGH", 80, ["bad"], {}, "x")
    assert out["source"] == "rules"
    assert "error" in out
    assert out["summary"]


# ---------- email recommendations ----------

def test_email_advice_rules_for_high():
    out = ai.email_advice({"risk_level": "HIGH", "risk_score": 80,
                           "from": "evil@example.com", "subject": "Pay now",
                           "reasons": ["Brand impersonation"]})
    assert out["source"] == "rules"
    assert out["severity"] == "HIGH"
    assert len(out["actions"]) >= 3
    assert all({"title", "why"} <= set(a) for a in out["actions"])
    assert "read-only" in out["note"].lower()


def test_email_advice_ai_json_and_severity_never_changes():
    model_json = json.dumps({
        "summary": "Fake invoice lure impersonating a vendor.",
        "severity": "SAFE",  # model must not be able to downgrade the verdict
        "actions": [
            {"title": "Do not open the attachment", "why": "It may contain malware."},
            "Report the message as phishing",
            {"title": "Verify with the vendor", "why": "Use a known phone number."},
        ],
    })
    with patch.object(ai, "configured", return_value=True), \
         patch.object(ai, "_chat", return_value=f"```json\n{model_json}\n```"):
        out = ai.email_advice({"risk_level": "CRITICAL", "risk_score": 95,
                               "from": "billing@fake.test", "subject": "Invoice",
                               "reasons": ["Lookalike domain"]})
    assert out["source"] == "ai"
    assert out["severity"] == "CRITICAL"  # authoritative input kept
    assert len(out["actions"]) == 3
    assert out["actions"][1]["title"].startswith("Report")


def test_email_advice_caps_ai_actions_at_five():
    model_json = json.dumps({
        "summary": "Suspicious.",
        "actions": [{"title": f"Step {i}", "why": "why"} for i in range(9)],
    })
    with patch.object(ai, "configured", return_value=True), \
         patch.object(ai, "_chat", return_value=model_json):
        out = ai.email_advice({"risk_level": "HIGH", "risk_score": 70,
                               "from": "x@y.z", "subject": "s", "reasons": ["r"]})
    assert out["source"] == "ai"
    assert len(out["actions"]) <= 5


# ---------- HTTP endpoints ----------

def test_ai_status_endpoint_offline_mode():
    c = make_client()
    r = c.get("/api/ai/status")
    assert r.status_code == 200
    data = r.get_json()
    assert data["mode"] == "rules"
    assert data["configured"] is False


def test_email_advice_endpoint_requires_json_body():
    c = make_client()
    assert c.post("/api/ai/email-advice", json={}).status_code == 400


def test_missing_api_route_returns_json_not_html():
    # Guards against "Unexpected token '<'" when a stale server lacks a route.
    c = make_client()
    r = c.get("/api/does-not-exist")
    assert r.status_code == 404
    assert r.is_json
    assert r.get_json()["status"] == 404


def test_email_advice_endpoint_rule_mode():
    c = make_client()
    r = c.post("/api/ai/email-advice", json={
        "from": "scam@example.com", "subject": "Urgent: verify account",
        "reasons": ["Social-engineering keywords", "Suspicious link"],
        "risk_level": "HIGH", "risk_score": 78, "gmail_id": "ai-test-msg1",
    })
    assert r.status_code == 200
    data = r.get_json()
    assert data["severity"] == "HIGH"
    assert data["source"] == "rules"
    assert data["actions"]


def test_email_advice_endpoint_ai_mode():
    c = make_client()
    model_json = json.dumps({"summary": "Bank phishing lure.",
                             "actions": [{"title": "Do not click", "why": "Hostile link."}]})
    with patch.object(ai, "configured", return_value=True), \
         patch.object(ai, "_chat", return_value=model_json):
        r = c.post("/api/ai/email-advice", json={
            "from": "security@bank.test", "subject": "Verify now",
            "reasons": ["Brand impersonation"], "risk_level": "CRITICAL",
            "risk_score": 92, "gmail_id": "ai-test-msg2",
        })
    assert r.status_code == 200
    data = r.get_json()
    assert data["source"] == "ai"
    assert data["severity"] == "CRITICAL"
    assert data["actions"][0]["title"] == "Do not click"


# ---------- alert summary persistence ----------

def test_record_adds_plain_summary_for_every_level():
    for level, score in (("SAFE", 0), ("LOW", 20), ("MEDIUM", 40), ("HIGH", 80)):
        result = {"risk_level": level, "risk_score": score,
                  "reasons": ["Test reason"], "details": {"filename": "ai-test.bin"}}
        with patch.object(appmod, "maybe_notify", return_value="console-only"):
            appmod.record("ai-test-lvl", "ai-test summary", result, source="manual")
        assert result.get("summary_text"), f"missing summary_text for {level}"
        assert level in result["summary_text"]


def test_malware_scan_returns_plain_summary():
    c = make_client()
    import io
    data = {"file": (io.BytesIO(b"MZ" + b"\x00" * 64), "ai-test.bin")}
    with patch.object(appmod.malware, "analyze_file",
                      return_value={"risk_level": "LOW", "risk_score": 20,
                                    "reasons": ["Test malware reason"],
                                    "details": {"filename": "ai-test.bin"}}), \
         patch.object(appmod, "maybe_notify", return_value="console-only"):
        r = c.post("/api/scan/malware", data=data, content_type="multipart/form-data")
    assert r.status_code == 200
    body = r.get_json()
    assert body.get("summary_text")
    assert "LOW" in body["summary_text"]


def test_record_stores_ai_summary_in_scan_details():
    result = {"risk_level": "HIGH", "risk_score": 80,
              "reasons": ["Fake login page"], "details": {"host": "evil.test"}}
    with patch.object(appmod, "maybe_notify", return_value="console-only"):
        scan_id, alert_id = appmod.record("ai-test-module", "ai-test summary",
                                          result, source="manual")
    assert alert_id is not None
    conn = db.get_db()
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    details = json.loads(row["details"])
    assert "ai_summary" in details
    assert details["ai_summary"]["summary"]
