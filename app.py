"""Smart Cybersecurity Assistant — Flask entry point."""
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone, timedelta
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from utils.malware_report import build_malware_report_pdf

from config import Config
import database as db
from utils.notify import maybe_notify, send_desktop_notification
from utils import ai
from modules import phishing, malware, network as netmod

Config.ensure_dirs()
db.init_db()

app = Flask(__name__)
app.config["SECRET_KEY"] = Config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_CONTENT_LENGTH
app.permanent_session_lifetime = timedelta(days=30)


@app.errorhandler(HTTPException)
def _api_http_error(e):
    """API routes always answer JSON (never an HTML 404/405 page).

    Prevents the frontend's resp.json() from choking on '<!DOCTYPE html>' when
    a route is missing (e.g. a stale Flask process that predates the code).
    """
    if request.path.startswith("/api/"):
        return jsonify({"error": e.description or e.name,
                        "status": e.code,
                        "path": request.path}), e.code
    return e


@app.errorhandler(Exception)
def _api_unhandled_error(e):
    if isinstance(e, HTTPException):
        return _api_http_error(e)
    if request.path.startswith("/api/"):
        app.logger.exception("Unhandled API error on %s", request.path)
        return jsonify({"error": "Internal server error",
                        "detail": str(e)[:300]}), 500
    return "Internal Server Error", 500

# ---------- helpers ----------

def _get_valid_gmail_token() -> tuple[str | None, str, float, str]:
    """Return (access_token, refresh_token, expires_at, email) with auto-refresh.

    Server-side DB store is authoritative (survives navigation, refresh, and
    Flask restarts). Legacy Flask-session tokens are honored as a fallback so
    older sessions/tests keep working. When the access token is expired but a
    refresh token exists, Google is asked for a new access token and the store
    is updated. Returns ("", ...) with reason "revoked" when refresh fails.
    """
    stored = db.load_gmail_tokens()
    db_access, db_refresh = stored.get("access_token") or "", stored.get("refresh_token") or ""
    try:
        db_exp = float(stored.get("expires_at") or 0)
    except (TypeError, ValueError):
        db_exp = 0
    db_email = stored.get("email") or ""
    # Legacy/session candidate (older sessions and tests set these directly).
    sess_access = session.get("gmail_token") or ""
    sess_refresh = session.get("gmail_refresh_token") or ""
    try:
        sess_exp = float(session.get("gmail_expires_at") or 0)
    except (TypeError, ValueError):
        sess_exp = 0
    email = db_email or session.get("gmail_email", "") or ""
    # Prefer whichever candidate holds a usable (non-expired) token.
    candidates = [(db_access, db_refresh, db_exp, True),
                  (sess_access, sess_refresh or db_refresh, sess_exp, False)]
    for access, refresh, expires_at, is_db in candidates:
        if access and not (expires_at and phishing.is_token_expired(expires_at)):
            return access, refresh, expires_at, email
    # All tokens expired/missing: try refresh with the best refresh token.
    refresh = db_refresh or sess_refresh
    expires_at = db_exp if db_access else sess_exp
    access = db_access or sess_access
    if not access:
        return None, refresh, expires_at, email
    if expires_at and phishing.is_token_expired(expires_at):
        if not refresh:
            return None, refresh, expires_at, email  # expired, no refresh path
        try:
            new = phishing.refresh_access_token(refresh)
        except PermissionError:
            # Revoked / invalid grant: drop stored auth so UI shows reconnect.
            try:
                db.clear_gmail_tokens()
            except Exception:
                pass
            _clear_gmail_session()
            return "REVOKED", refresh, expires_at, email
        except Exception:
            return None, refresh, expires_at, email  # transient: keep, report expired
        expires_at = time.time() + int(new.get("expires_in", 3600))
        access = new["access_token"]
        try:
            if stored.get("access_token"):
                db.update_gmail_access(access, expires_at)
            else:
                # Promote legacy session creds into the server store.
                db.save_gmail_tokens(access, refresh, expires_at, email,
                                     session.get("gmail_connected_at", ""))
        except Exception:
            pass
        try:
            session["gmail_token"] = access
            session["gmail_expires_at"] = expires_at
        except Exception:
            pass
    return access, refresh, expires_at, email

def _gmail_status() -> dict:
    """Server-side connection truth (DB + auto-refresh). Never includes tokens."""
    base = phishing.gmail_oauth_status()
    token, _refresh, expires_at, email = _get_valid_gmail_token()
    stored = db.load_gmail_tokens()
    connected_at = stored.get("connected_at") or session.get("gmail_connected_at", "")
    email = email or stored.get("email") or session.get("gmail_email", "")
    if token == "REVOKED":
        return {"configured": base["configured"], "note": base["note"],
                "connected": False, "expired": True, "revoked": True,
                "email": email, "connected_at": connected_at,
                "message": "Gmail authorization was revoked or is invalid. Please reconnect."}
    if not token:
        # Distinguish "expired, needs reconnect" from "never connected".
        had = bool(stored.get("access_token") or session.get("gmail_token"))
        expired = bool(had and expires_at and phishing.is_token_expired(expires_at))
        msg = ("Gmail authorization expired. Please reconnect."
               if expired else base["note"])
        return {"configured": base["configured"], "note": base["note"],
                "connected": False, "expired": expired, "revoked": False,
                "email": email, "connected_at": connected_at, "message": msg}
    return {"configured": base["configured"], "note": base["note"],
            "connected": True, "expired": False, "revoked": False,
            "email": email, "connected_at": connected_at,
            "message": "Gmail Connected" + (f" as {email}" if email else "")}

def _clear_gmail_session():
    for k in ("gmail_token", "gmail_refresh_token", "gmail_expires_at",
              "gmail_email", "gmail_connected_at"):
        session.pop(k, None)

def _ai_alert_summary(module, result, summary, use_ai=True):
    """Best-effort AI (or rule-based) one-paragraph summary for HIGH/CRITICAL.

    Never raises and never blocks non-critical scans: only HIGH/CRITICAL reach
    the model, everything else gets instant rule-based text.
    """
    if result.get("risk_level") not in ("HIGH", "CRITICAL"):
        return {}
    try:
        return ai.summarize_threat(module, result["risk_level"],
                                   result.get("risk_score", 0),
                                   result.get("reasons") or [],
                                   result.get("details") or {}, summary,
                                   use_ai=use_ai)
    except Exception:
        return {}


def record(module, summary, result, source="manual"):
    info = _ai_alert_summary(module, result, summary)
    if not info.get("summary"):
        # Instant plain-English summary for SAFE/LOW/MEDIUM (rules only).
        try:
            info = ai.summarize_threat(module, result["risk_level"],
                                       result.get("risk_score", 0),
                                       result.get("reasons") or [],
                                       result.get("details") or {}, summary,
                                       use_ai=False)
        except Exception:
            info = {}
    if info.get("summary"):
        result["summary_text"] = info["summary"]
        try:
            details = dict(result.get("details") or {})
            details["ai_summary"] = info
            result["details"] = details
        except Exception:
            pass
    scan_id = db.save_scan(module, summary, result["risk_level"],
                           result["risk_score"], "\n".join(result["reasons"]),
                           json.dumps(result["details"], default=str)[:4000], source)
    alert_id = None
    if result["risk_level"] in ("HIGH", "CRITICAL"):
        icon = "🚨" if result["risk_level"] == "CRITICAL" else "⚠️"
        title = f"{icon} {result['risk_level']} THREAT DETECTED"
        msg = f"{module} threat: {summary[:200]} | Reason: {result['reasons'][0][:250]}"
        if info.get("summary"):
            msg += f" | AI: {info['summary'][:250]}"
        alert_id = db.save_alert(scan_id, title, msg, result["risk_level"])
        toast = f"{summary[:150]} | Reason: {result['reasons'][0][:200]}"
        if info.get("summary") and info.get("source") == "ai":
            toast = f"{summary[:90]} | {info['summary'][:150]}"
        maybe_notify(result["risk_level"], f"{result['risk_level']} THREAT — {module}", toast)
    return scan_id, alert_id

# ---------- pages ----------

@app.route("/")
def dashboard():
    return render_template("dashboard.html", stats=db.dashboard_stats(),
                           alerts=db.fetch_alerts(10), vt=bool(Config.VIRUSTOTAL_API_KEY),
                           gmail=_gmail_status())

@app.route("/phishing")
def phishing_page():
    return render_template("phishing.html", gmail=_gmail_status())

@app.route("/malware")
def malware_page():
    return render_template("malware.html")

@app.route("/network")
def network_page():
    return render_template("network.html")

@app.route("/history")
def history():
    return render_template("history.html", scans=db.fetch_scans(200), alerts=db.fetch_alerts(200))

@app.route("/alerts/ack/<int:aid>", methods=["POST"])
def ack_alert(aid):
    conn = db.get_db()
    conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (aid,))
    conn.commit(); conn.close()
    return redirect(url_for("history"))

# ---------- REST APIs ----------

@app.route("/api/scan/phishing", methods=["POST"])
def api_phishing():
    data = request.get_json(force=True, silent=True) or request.form.to_dict()
    text = (data.get("text") or data.get("url") or data.get("message") or "").strip()
    channel = data.get("channel", "paste")
    if not text:
        return jsonify({"error": "Provide 'text' (URL or message)."}), 400
    if text.startswith("http") or "www." in text.split()[0] if text.split() else False:
        result = phishing.analyze_url(text.split()[0])
    elif len(phishing.extract_urls(text)) == 1 and len(text.split()) <= 2:
        result = phishing.analyze_url(phishing.extract_urls(text)[0])
    else:
        result = phishing.analyze_message(text)
    scan_id, alert_id = record("phishing", text, result, source=channel)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

@app.route("/api/scan/malware", methods=["POST"])
def api_malware():
    if "file" not in request.files:
        return jsonify({"error": "Upload a file as multipart field 'file'."}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename."}), 400
    name = secure_filename(f.filename)
    path = os.path.join(Config.UPLOAD_FOLDER, name)
    f.save(path)  # stored only, NEVER executed
    try:
        result = malware.analyze_file(path, name)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    scan_id, alert_id = record("malware", name, result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

def _malware_report_response(result: dict, filename: str):
    """Build PDF bytes from an analysis dict and return a download Response."""
    try:
        pdf = build_malware_report_pdf(result, filename=filename)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dl_name = f"CyberShield_Malware_Report_{stamp}.pdf"
    return Response(pdf, mimetype="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{dl_name}"'})

@app.route("/api/report/malware", methods=["POST"])
def api_malware_report():
    """On-demand PDF for the *current* analysis held by the frontend.

    Accepts JSON {filename, risk_level, risk_score, reasons[], details{}}
    or {scan_id} to re-render a stored malware scan. Never executes files;
    only whitelisted analysis fields are rendered (no secrets).
    """
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "POST JSON analysis result (or scan_id) to generate a report."}), 400
    if len(json.dumps(data, default=str)) > 200_000:
        return jsonify({"error": "Report payload too large."}), 413
    if data.get("scan_id") and not any(k in data for k in ("risk_level", "reasons", "details")):
        try:
            sid = int(data["scan_id"])
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid scan_id."}), 400
        return api_malware_report_by_id(sid)
    filename = os.path.basename(str(data.get("filename") or
                                    (data.get("details") or {}).get("filename") or "analysis"))
    result = {
        "risk_level": data.get("risk_level"),
        "risk_score": data.get("risk_score"),
        "reasons": data.get("reasons") if isinstance(data.get("reasons"), list) else [],
        "details": data.get("details") if isinstance(data.get("details"), dict) else {},
    }
    return _malware_report_response(result, filename)

@app.route("/api/report/malware/<int:scan_id>")
def api_malware_report_by_id(scan_id):
    conn = db.get_db()
    row = conn.execute("SELECT * FROM scans WHERE id=? AND module='malware'",
                       (scan_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "Malware scan not found."}), 404
    r = dict(row)
    try:
        details = json.loads(r.get("details") or "{}")
    except (TypeError, ValueError):
        details = {}
    if not isinstance(details, dict):
        details = {}
    result = {"risk_level": r.get("risk_level"), "risk_score": r.get("risk_score"),
              "reasons": (r.get("reasons") or "").split("\n"), "details": details}
    return _malware_report_response(result, r.get("input_summary") or "analysis")

@app.route("/api/scan/network", methods=["POST"])
def api_network():
    data = request.get_json(force=True, silent=True) or request.form.to_dict()
    target = (data.get("target") or data.get("ip") or data.get("domain") or "").strip()
    port = data.get("port")
    try:
        port = int(port) if port not in (None, "") else None
    except ValueError:
        return jsonify({"error": "Port must be an integer."}), 400
    if not target:
        return jsonify({"error": "Provide 'target' (IP or domain)."}), 400
    result = netmod.analyze_target(target, port)
    scan_id, alert_id = record("network", f"{target}{':' + str(port) if port else ''}", result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

@app.route("/api/scan/pcap", methods=["POST"])
def api_pcap():
    if "file" not in request.files:
        return jsonify({"error": "Upload a .pcap file as multipart field 'file'."}), 400
    f = request.files["file"]
    name = secure_filename(f.filename or "capture.pcap")
    path = os.path.join(Config.PCAP_FOLDER, name)
    f.save(path)
    try:
        result = netmod.parse_pcap_summary(path)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    scan_id, alert_id = record("network-pcap", name, result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

@app.route("/api/history")
def api_history():
    return jsonify({"scans": db.fetch_scans(200), "alerts": db.fetch_alerts(200)})

@app.route("/api/stats")
def api_stats():
    return jsonify(db.dashboard_stats())

# ---------- AI (optional; rule-based fallback without a key) ----------

@app.route("/api/ai/status")
def ai_status():
    on = ai.configured()
    return jsonify({
        "configured": on,
        "mode": "ai" if on else "rules",
        "model": ai.model_name() if on else "",
        "note": ("AI summaries and email action recommendations are enabled."
                 if on else
                 "No AI key configured — using deterministic rule-based guidance. "
                 "Set AI_API_KEY (or OPENAI_API_KEY) in .env to enable LLM analysis."),
    })


@app.route("/api/ai/email-advice", methods=["POST"])
def ai_email_advice():
    """Analyze one suspicious/dangerous email and recommend safe next steps.

    The risk verdict is authoritative input (from the scanner); AI only
    explains it and suggests defensive actions. Never returns tokens.
    """
    data = request.get_json(force=True, silent=True) or {}
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "POST JSON with email fields."}), 400

    def _s(key, n):
        return str(data.get(key) or "")[:n]

    reasons = data.get("reasons") or []
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    details = data.get("details") if isinstance(data.get("details"), dict) else {}
    risk_level = str(data.get("risk_level") or "").upper()
    if risk_level not in ("SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        risk_level = "MEDIUM"
    try:
        risk_score = int(data.get("risk_score") or 0)
    except (TypeError, ValueError):
        risk_score = 0
    risk_score = max(0, min(100, risk_score))

    email = {
        "from": _s("from", 300),
        "subject": _s("subject", 500),
        "date": _s("date", 120),
        "snippet": _s("snippet", 1500),
        "reasons": [str(r)[:300] for r in reasons[:8]],
        "details": details,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "gmail_id": _s("gmail_id", 200),
    }
    return jsonify(ai.email_advice(email))

# ---------- Gmail OAuth2 (real) ----------

@app.route("/api/gmail/login")
def gmail_login():
    st = phishing.gmail_oauth_status()
    if not st["configured"]:
        return jsonify({"error": "Gmail OAuth not configured. Set GMAIL_CLIENT_ID/SECRET."}), 400
    # Do not bounce users to Google when a valid connection already exists.
    cur = _gmail_status()
    if cur.get("connected"):
        accepts_json = "application/json" in (request.headers.get("Accept") or "")
        if accepts_json or request.args.get("format") == "json":
            return jsonify({"connected": True, **cur})
        return redirect(url_for("phishing_page") + "?gmail=connected")
    return redirect(phishing.build_gmail_auth_url())

@app.route("/api/gmail/callback")
def gmail_callback():
    import requests as rq
    if request.args.get("error"):
        _clear_gmail_session()
        return redirect(url_for("phishing_page") + "?gmail=error")
    code = request.args.get("code")
    if not code:
        return jsonify({"error": "No OAuth code returned."}), 400
    try:
        tok = rq.post("https://oauth2.googleapis.com/token", data={
            "code": code, "client_id": Config.GMAIL_CLIENT_ID,
            "client_secret": Config.GMAIL_CLIENT_SECRET,
            "redirect_uri": Config.GMAIL_REDIRECT_URI, "grant_type": "authorization_code",
        }, timeout=20).json()
    except Exception as e:
        _clear_gmail_session()
        return redirect(url_for("phishing_page") + "?gmail=error")
    if "access_token" not in tok:
        _clear_gmail_session()
        # JSON for debuggability, but browser flow redirects with error flag
        if "application/json" in (request.headers.get("Accept") or ""):
            return jsonify({"error": "Token exchange failed", "details": tok}), 400
        return redirect(url_for("phishing_page") + "?gmail=error")
    session.permanent = True  # persist across browser restarts / page refreshes
    try:
        expires_at = time.time() + int(tok.get("expires_in", 3600))
    except (TypeError, ValueError):
        expires_at = time.time() + 3600
    connected_at = datetime.now(timezone.utc).isoformat()
    # Best-effort account email for display (never tokens). Failure keeps flow working.
    email = ""
    try:
        prof = rq.get("https://gmail.googleapis.com/gmail/v1/users/me/profile",
                      headers={"Authorization": f"Bearer {tok['access_token']}"},
                      timeout=10).json()
        if prof.get("emailAddress"):
            email = prof["emailAddress"]
    except Exception:
        pass
    # Persist server-side (authoritative, survives restarts/navigation).
    try:
        db.save_gmail_tokens(tok["access_token"], tok.get("refresh_token"),
                             expires_at, email, connected_at)
    except Exception:
        pass
    # Session keeps display hints + legacy fallback token (DB is authoritative).
    session["gmail_token"] = tok["access_token"]
    # Refresh token is only returned on first consent; keep it when present.
    if tok.get("refresh_token"):
        session["gmail_refresh_token"] = tok["refresh_token"]
    session["gmail_expires_at"] = expires_at
    session["gmail_connected_at"] = connected_at
    if email:
        session["gmail_email"] = email
    return redirect(url_for("phishing_page") + "?gmail=connected")

@app.route("/api/gmail/status")
def gmail_status():
    # Server-side truth only; never includes tokens.
    return jsonify(_gmail_status())

@app.route("/api/gmail/disconnect", methods=["GET", "POST"])
def gmail_disconnect():
    # Best-effort Google revocation, then authoritative local clearing.
    try:
        stored = db.load_gmail_tokens()
        for t in (stored.get("access_token"), stored.get("refresh_token"),
                  session.get("gmail_token"), session.get("gmail_refresh_token")):
            if t:
                phishing.revoke_token(t)
    except Exception:
        pass
    try:
        db.clear_gmail_tokens()
    except Exception:
        pass
    _clear_gmail_session()
    accepts_json = "application/json" in (request.headers.get("Accept") or "")
    if request.method == "POST" or accepts_json or request.args.get("format") == "json":
        return jsonify({"disconnected": True, **_gmail_status()})
    return redirect(url_for("phishing_page") + "?gmail=disconnected")

def _persist_gmail_results(items: list, notify_levels: set, source: str = "gmail") -> dict:
    """Upsert Gmail results, save HIGH/CRITICAL alert rows, toast once for NEW
    mail at the selected notify levels. Shared by the foreground API route
    and the background guard thread, so both dedup against the same DB rows
    and never double-toast for the same email."""
    scanned_at = datetime.now(timezone.utc).isoformat()
    out = []
    created, updated = 0, 0
    seen_ids: set = set()
    new_threats: list = []
    # Cap LLM calls per batch so a large mailbox can't stall the scan/guard.
    ai_budget = 2
    for it in items:
        gid = it.get("gmail_id") or f"{it.get('from','')}|{it.get('subject','')}"
        if gid in seen_ids:
            continue  # same-email twice in one response: report once
        seen_ids.add(gid)
        lvl, sc = it.get("risk_level", "SAFE"), it.get("risk_score", 0)
        reasons = it.get("reasons") or [
            "No suspicious indicators detected — this does not guarantee the message is safe."]
        # New-or-escalated check BEFORE upsert (upsert would mask the old row).
        # Only levels the user selected for Windows notification are tracked
        # here; alert DB rows below stay HIGH/CRITICAL-only (unchanged).
        prev_level = None
        if lvl in notify_levels:
            prev = db.find_scan_by_gmail_id(it.get("gmail_id", "") or gid)
            prev_level = (prev or {}).get("risk_level")
        details = it.get("details") or {}
        details.update({"gmail_id": it.get("gmail_id", ""), "from": it.get("from"),
                        "subject": it.get("subject"), "date": it.get("date")})
        summary = f"{it.get('from') or '(unknown sender)'} | {it.get('subject') or '(no subject)'}"
        # Dedup by Gmail message id: update existing rows instead of duplicating.
        sid, is_new = db.upsert_gmail_scan(
            it.get("gmail_id", "") or gid, summary, lvl, sc,
            "\n".join(reasons), json.dumps(details, default=str)[:4000], source=source)
        created, updated = created + (1 if is_new else 0), updated + (0 if is_new else 1)
        aid = None
        ai_text = ""
        if lvl in ("HIGH", "CRITICAL"):
            info = _ai_alert_summary(
                "phishing-gmail",
                {"risk_level": lvl, "risk_score": sc, "reasons": reasons,
                 "details": details},
                summary, use_ai=ai_budget > 0)
            ai_text = info.get("summary") or ""
            if info.get("source") == "ai":
                ai_budget -= 1
            icon = "🚨" if lvl == "CRITICAL" else "⚠️"
            alert_msg = f"gmail threat: {summary[:200]} | Reason: {reasons[0][:250]}"
            if ai_text:
                alert_msg += f" | AI: {ai_text[:250]}"
            aid = db.save_alert(sid, f"{icon} {lvl} THREAT DETECTED", alert_msg, lvl)
        if lvl in notify_levels and prev_level != lvl:
            # New or escalated to a selected level: toast once. Repeat
            # rescans of an already-known level stay silent (no toast spam).
            new_threats.append({"level": lvl, "summary": summary,
                                "reason": reasons[0] if reasons else "",
                                "ai": ai_text})
        out.append({"scan_id": sid, "alert_id": aid, "created_new": is_new,
                    "gmail_id": it.get("gmail_id", ""),
                    "from": it.get("from") or "(unknown sender)",
                    "subject": it.get("subject") or "(no subject)",
                    "date": it.get("date") or "",
                    "labels": it.get("labels") or [],
                    "risk_level": lvl, "risk_score": sc,
                    "reasons": reasons, "scanned_at": scanned_at})
    notified = False
    if new_threats:
        _order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        worst = sorted(new_threats, key=lambda t: _order.get(t["level"], 9))[0]
        top = worst["level"]
        detail = worst.get("ai") or worst["reason"]
        if top in ("HIGH", "CRITICAL"):
            maybe_notify(top, f"Gmail scan: {len(new_threats)} {top} threat(s)",
                         f"{worst['summary'][:150]} | {detail[:200]}")
        else:
            send_desktop_notification(f"Gmail scan: {len(new_threats)} {top} threat(s)",
                                      f"{worst['summary'][:150]} | Reason: {worst['reason'][:200]}")
        notified = True
    return {"out": out, "created": created, "updated": updated,
            "new_threats": new_threats, "notified": notified,
            "scanned_at": scanned_at}


@app.route("/api/gmail/scan", methods=["POST"])
def gmail_scan():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    # Manual token override (tests/tools); normal flow uses server-side store.
    manual_token = data.get("access_token") or request.form.get("access_token")
    # --- scan scope options ---
    raw_limit = data.get("limit", data.get("max_results", request.form.get("limit", "10")))
    if isinstance(raw_limit, str) and raw_limit.lower() in ("all", "all matching emails", "-1"):
        limit = None
    else:
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            limit = 10
        limit = max(1, min(2000, limit))
        if limit not in (10, 50, 100) and raw_limit not in (None, ""):
            # Accept any 1..2000 but UI offers 10/50/100/all.
            pass
    mailbox = str(data.get("mailbox") or request.form.get("mailbox") or "inbox").lower()
    if mailbox not in ("inbox", "all"):
        mailbox = "inbox"
    def _bool(v):
        return str(v).lower() in ("1", "true", "yes", "on") if not isinstance(v, bool) else v
    unread_only = _bool(data.get("unread_only", data.get("unreadOnly",
                        request.form.get("unread_only", False))))
    include_spam = _bool(data.get("include_spam", data.get("includeSpam",
                        data.get("include_spam_trash", request.form.get("include_spam", False)))))
    # Windows-notification level choice (Gmail section buttons). Default
    # preserves historic behavior: HIGH + CRITICAL only.
    _raw_levels = data.get("notify_levels", data.get("notifyLevels", None))
    if _raw_levels is None:
        _raw_levels = request.form.get("notify_levels", None)
    if isinstance(_raw_levels, str):
        _raw_levels = [s.strip() for s in _raw_levels.split(",")]
    if isinstance(_raw_levels, (list, tuple)):
        notify_levels = {str(s).strip().upper() for s in _raw_levels
                         if str(s).strip().upper() in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
        if not notify_levels:
            notify_levels = {"HIGH", "CRITICAL"}
    else:
        notify_levels = {"HIGH", "CRITICAL"}
    newer_than = data.get("newer_than", data.get("newerThan",
                       request.form.get("newer_than", "7d")))
    if newer_than in ("", "any", "none"):
        newer_than = None
    if newer_than not in (None, "1d", "7d", "30d"):
        newer_than = "7d"

    if manual_token:
        token = manual_token
    else:
        token, _ref, _exp, _em = _get_valid_gmail_token()
        if token == "REVOKED":
            return jsonify({"error": "Gmail authorization was revoked or is invalid. Please reconnect.",
                            "connected": False, "expired": True, "revoked": True}), 401
        if not token:
            st = _gmail_status()
            if st.get("expired"):
                return jsonify({"error": "Gmail authorization expired. Please reconnect.",
                                "connected": False, "expired": True}), 401
            return jsonify({"error": "Not connected. Visit /api/gmail/login first or POST access_token.",
                            "connected": False}), 401
    try:
        items, stats = phishing.scan_gmail_messages_with_stats(
            token, limit=limit, mailbox=mailbox,
            unread_only=unread_only, newer_than=newer_than,
            include_spam_trash=include_spam)
    except PermissionError as e:
        return jsonify({"error": f"Gmail authorization failed: {e}. Please reconnect.",
                        "connected": False, "expired": True}), 401
    except ConnectionError as e:
        return jsonify({"error": f"Gmail network failure: {e}. Try again.",
                        "connected": True, "retryable": True}), 503
    except Exception as e:
        msg = str(e)
        code = 429 if "rate-limit" in msg.lower() or "quota" in msg.lower() else 500
        return jsonify({"error": f"Gmail scan failed: {msg}",
                        "connected": True, "retryable": code != 500}), code
    done = _persist_gmail_results(items, notify_levels, source="gmail")
    out, created, updated = done["out"], done["created"], done["updated"]
    new_threats, notified = done["new_threats"], done["notified"]
    scanned_at = done["scanned_at"]
    return jsonify({"scanned": len(out), "found": stats["found"],
                    "processed": stats["processed"], "skipped": stats["skipped"],
                    "created": created, "updated": updated,
                    "new_threats": len(new_threats), "notified": notified,
                    "notify_levels": sorted(notify_levels),
                    "scope": stats["scope"], "query": stats["query"],
                    "pages": stats["pages"], "truncated": stats["truncated"],
                    "scanned_at": scanned_at, "connected": True, "results": out})

# ---------- Gmail background guard (works minimized / tab hidden) ----------
#
# The in-page auto-scan stops when the tab is hidden (browsers throttle
# timers and the page skips work when document.hidden). This server-side
# daemon thread keeps polling Gmail with the DB-stored OAuth token and
# fires the same Windows toast, so protection continues while minimized —
# as long as Flask itself is running. It shares _persist_gmail_results()
# with the foreground route, so foreground + background never double-toast.

_bg_lock = threading.Lock()
_bg = {
    "enabled": os.getenv("GMAIL_BG_ENABLED", "1").lower() not in ("0", "false", "no"),
    "interval_sec": int(os.getenv("GMAIL_BG_INTERVAL_SEC", "120") or 120),
    "notify_levels": {"HIGH", "CRITICAL"},
    "include_spam": True,
    "limit": 10,
    "started": False,
    "running": False,
    "last_run": None,
    "last_notified": False,
    "last_new_threats": 0,
    "last_error": None,
}
try:
    _bg["interval_sec"] = max(30, int(_bg["interval_sec"]))
except (TypeError, ValueError):
    _bg["interval_sec"] = 120


def _bg_get_token():
    """DB-only token (no Flask session in a thread), with auto-refresh."""
    stored = db.load_gmail_tokens()
    access, refresh = stored.get("access_token") or "", stored.get("refresh_token") or ""
    try:
        exp = float(stored.get("expires_at") or 0)
    except (TypeError, ValueError):
        exp = 0
    if not access:
        return None
    if exp and phishing.is_token_expired(exp):
        if not refresh:
            return None
        try:
            new = phishing.refresh_access_token(refresh)
        except Exception:
            return None
        exp = time.time() + int(new.get("expires_in", 3600))
        access = new["access_token"]
        try:
            db.update_gmail_access(access, exp)
        except Exception:
            pass
    return access


def _bg_scan_once() -> dict:
    """One background poll. Never raises; returns a small status dict."""
    with _bg_lock:
        cfg = {"interval_sec": _bg["interval_sec"],
               "notify_levels": set(_bg["notify_levels"]),
               "include_spam": _bg["include_spam"], "limit": _bg["limit"]}
    token = _bg_get_token()
    if not token:
        return {"ok": False, "reason": "not-connected"}
    try:
        items, stats = phishing.scan_gmail_messages_with_stats(
            token, limit=cfg["limit"], mailbox="inbox",
            unread_only=False, newer_than="7d",
            include_spam_trash=cfg["include_spam"])
    except PermissionError as e:
        return {"ok": False, "reason": f"auth: {e}"}
    except Exception as e:
        return {"ok": False, "reason": str(e)[:200]}
    try:
        done = _persist_gmail_results(items, cfg["notify_levels"], source="gmail-bg")
    except Exception as e:
        return {"ok": False, "reason": f"store: {e}"[:200]}
    return {"ok": True, "scanned": len(done["out"]),
            "new_threats": len(done["new_threats"]),
            "notified": done["notified"]}


def _bg_log(msg: str):
    try:
        print(f"[gmail-bg] {datetime.now(timezone.utc).isoformat()} {msg}",
              flush=True)
    except Exception:
        pass


def _bg_loop():
    _bg_log(f"guard started (every {max(30, int(_bg.get('interval_sec') or 120))}s). "
            "Minimize the browser freely — Flask must keep running.")
    while True:
        try:
            with _bg_lock:
                enabled = _bg["enabled"]
                interval = max(30, int(_bg.get("interval_sec") or 120))
            if enabled:
                with _bg_lock:
                    _bg["running"] = True
                res = _bg_scan_once()
                with _bg_lock:
                    _bg["last_run"] = datetime.now(timezone.utc).isoformat()
                    _bg["last_notified"] = bool(res.get("notified"))
                    _bg["last_new_threats"] = int(res.get("new_threats") or 0)
                    _bg["last_error"] = None if res.get("ok") else res.get("reason")
                    _bg["running"] = False
                _bg_log(f"scan ok={res.get('ok')} scanned={res.get('scanned', 0)} "
                        f"new={res.get('new_threats', 0)} "
                        f"notified={res.get('notified', False)} "
                        f"reason={res.get('reason', '-')}")
            else:
                with _bg_lock:
                    _bg["running"] = False
                _bg_log("guard disabled, sleeping.")
        except Exception as e:
            with _bg_lock:
                _bg["last_error"] = str(e)[:200]
                _bg["running"] = False
            _bg_log(f"loop error: {e}")
        time.sleep(max(30, int(_bg.get("interval_sec") or 120)))


def start_gmail_background() -> bool:
    """Idempotent: start the daemon guard thread once. Returns started-now."""
    with _bg_lock:
        if _bg["started"]:
            return False
        _bg["started"] = True
    t = threading.Thread(target=_bg_loop, name="gmail-bg-guard", daemon=True)
    t.start()
    return True


@app.route("/api/gmail/bg-status")
def gmail_bg_status():
    with _bg_lock:
        st = {"enabled": _bg["enabled"], "interval_sec": _bg["interval_sec"],
              "notify_levels": sorted(_bg["notify_levels"]),
              "include_spam": _bg["include_spam"], "limit": _bg["limit"],
              "thread_started": _bg["started"], "running": _bg["running"],
              "last_run": _bg["last_run"], "last_notified": _bg["last_notified"],
              "last_new_threats": _bg["last_new_threats"],
              "last_error": _bg["last_error"],
              "note": ("Background guard scans server-side even when the tab "
                       "is minimized/hidden, as long as Flask is running.")}
    return jsonify(st)


@app.route("/api/gmail/bg-config", methods=["POST"])
def gmail_bg_config():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}
    with _bg_lock:
        if "enabled" in data:
            v = data["enabled"]
            _bg["enabled"] = bool(v) if isinstance(v, bool) else str(v).lower() not in ("0", "false", "no", "off")
        if "interval_sec" in data or "interval" in data:
            try:
                _bg["interval_sec"] = max(30, int(data.get("interval_sec", data.get("interval"))))
            except (TypeError, ValueError):
                pass
        lv = data.get("notify_levels", data.get("notifyLevels", None))
        if isinstance(lv, str):
            lv = [s.strip() for s in lv.split(",")]
        if isinstance(lv, (list, tuple)):
            sel = {str(s).strip().upper() for s in lv
                   if str(s).strip().upper() in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
            if sel:
                _bg["notify_levels"] = sel
        if "include_spam" in data:
            v = data["include_spam"]
            _bg["include_spam"] = bool(v) if isinstance(v, bool) else str(v).lower() in ("1", "true", "yes", "on")
        st = {"enabled": _bg["enabled"], "interval_sec": _bg["interval_sec"],
              "notify_levels": sorted(_bg["notify_levels"]),
              "include_spam": _bg["include_spam"]}
    return jsonify({"updated": True, **st})


@app.route("/api/gmail/bg-run", methods=["POST"])
def gmail_bg_run():
    """Run one background poll NOW and return its result (proves the guard
    works without relying on the page timer)."""
    res = _bg_scan_once()
    with _bg_lock:
        _bg["last_run"] = datetime.now(timezone.utc).isoformat()
        _bg["last_notified"] = bool(res.get("notified"))
        _bg["last_new_threats"] = int(res.get("new_threats") or 0)
        if not res.get("ok"):
            _bg["last_error"] = res.get("reason")
    code = 200 if res.get("ok") else 503
    return jsonify(res), code


@app.route("/api/notify/test", methods=["POST"])
def notify_test():
    """Force a real Windows toast now (verifies OS plumbing even minimized)."""
    data = request.get_json(silent=True) or {}
    level = str(data.get("level") or "HIGH").upper()
    if level not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        level = "HIGH"
    if level in ("HIGH", "CRITICAL"):
        backend = maybe_notify(level, "CyberShield test alert",
                               "Test Windows notification — if you see this toast, background alerts work.")
    else:
        backend = send_desktop_notification("CyberShield test alert",
                                            f"Test {level} notification — background alerts work.")
    return jsonify({"sent": True, "level": level, "backend": backend})


def _maybe_autostart_bg():
    # Never inside pytest (tests import app); start() itself is idempotent
    # per process. Single-process server (use_reloader=False below) means
    # exactly one guard thread — no reloader parent/child duplicates.
    if "pytest" in sys.modules or os.getenv("PYTEST_CURRENT_TEST"):
        return
    if app.config.get("TESTING"):
        return
    try:
        start_gmail_background()
    except Exception:
        pass


_maybe_autostart_bg()

if __name__ == "__main__":
    start_gmail_background()
    # use_reloader=False is REQUIRED for a reliable background guard:
    # the reloader spawns a parent watcher + child server (two processes,
    # two threads, duplicated/confusing scans). Single process = one guard.
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
