"""Phishing detection: heuristic URL/message analysis + real VirusTotal lookup.
Never fabricates VT results; heuristics are labelled as local analysis."""
import re
import ipaddress
from urllib.parse import urlparse
from utils.risk import build_result
from utils import virustotal as vt

URL_RE = re.compile(r"https?://[^\s'\"<>]+|www\.[^\s'\"<>]+", re.IGNORECASE)

PHISH_KEYWORDS = ["verify", "urgent", "suspended", "password", "login", "bank",
    "account", "click", "limited", "update", "security", "confirm", "prize",
    "winner", "lottery", "kyc", "otp", "upi", "refund", "free", "offer",
    "congratulations", "claim", "inheritance"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bitly.com", "cutt.ly", "rb.gy", "shorte.st"]
SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
    ".work", ".click", ".link", ".zip", ".mov"]
BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "facebook",
    "instagram", "netflix", "bank", "hdfc", "sbi", "icici", "axis"]

def extract_urls(text: str) -> list:
    return URL_RE.findall(text or "")

def analyze_url(url: str) -> dict:
    score = 0
    reasons = []
    details = {"url": url, "virustotal": {"configured": vt.configured()}}
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        details["host"] = host
        # HTTP (no TLS)
        if p.scheme == "http":
            score += 10; reasons.append("URL uses plain HTTP (no TLS).")
        # IP-based host
        try:
            ipaddress.ip_address(host)
            score += 25; reasons.append("Host is a raw IP address (common in phishing).")
        except ValueError:
            pass
        # @ trick
        if "@" in url:
            score += 20; reasons.append("URL contains '@' (credential/redirect trick).")
        # excessive subdomains / long
        if host.count(".") >= 3:
            score += 10; reasons.append("Excessive subdomains (possible typosquat chain).")
        if len(url) > 120:
            score += 8; reasons.append("Unusually long URL (obfuscation).")
        # punycode
        if "xn--" in host:
            score += 20; reasons.append("Punycode/IDN homograph domain detected.")
        # shortener
        if any(s in host for s in SHORTENERS):
            score += 15; reasons.append("URL shortener hides final destination.")
        # suspicious TLD
        if any(host.endswith(t) for t in SUSPICIOUS_TLDS):
            score += 15; reasons.append("Suspicious low-reputation TLD.")
        # brand + mismatch
        if any(b in host for b in BRANDS) and host.count("-") >= 1:
            score += 12; reasons.append("Brand-like name with hyphens (possible impersonation).")
        # hyphen excess
        if host.count("-") >= 3:
            score += 8; reasons.append("Excessive hyphens in domain.")
        # non-standard port
        if p.port and p.port not in (80, 443):
            score += 8; reasons.append(f"Non-standard port :{p.port}.")
    except Exception as e:
        reasons.append(f"URL parse note: {e}")

    # Real VirusTotal lookup
    v = vt.vt_get_url_report(url)
    details["virustotal"] = v
    if v.get("configured") and v.get("found"):
        mal, susp, total = v.get("malicious", 0), v.get("suspicious", 0), v.get("total", 0) or 1
        details["vt_malicious"] = mal
        if mal >= 5:
            score += 60; reasons.append(f"VirusTotal: {mal}/{total} engines flag URL as MALICIOUS (real verdict).")
        elif mal >= 1:
            score += 35; reasons.append(f"VirusTotal: {mal}/{total} engines flag URL as malicious (real verdict).")
        elif susp >= 2:
            score += 20; reasons.append(f"VirusTotal: {susp} engines mark URL suspicious.")
        elif v.get("reputation", 0) < -10:
            score += 20; reasons.append(f"VirusTotal negative reputation ({v.get('reputation')}).")
        else:
            reasons.append(f"VirusTotal: 0 malicious detections out of {total} engines (real verdict).")
    elif v.get("configured") and v.get("submitted"):
        score += 5; reasons.append("URL not yet in VirusTotal — submitted for real analysis; heuristic score only.")
    elif v.get("configured") and v.get("error"):
        reasons.append(f"VirusTotal lookup failed: {v['error'][:150]} — heuristic score only.")
    else:
        reasons.append("VirusTotal not configured — heuristic (local) analysis only. Set VIRUSTOTAL_API_KEY for real verdicts.")

    if score == 0:
        reasons.append("No phishing indicators found in URL structure.")
    return build_result(score, reasons, details)

def analyze_message(text: str) -> dict:
    score = 0
    reasons = []
    t = (text or "")
    low = t.lower()
    details = {"length": len(t)}
    urls = extract_urls(t)
    details["urls_found"] = urls
    # urgency / social engineering keywords
    hits = [k for k in PHISH_KEYWORDS if k in low]
    if hits:
        add = min(25, 6 * len(hits))
        score += add
        reasons.append(f"Social-engineering keywords: {', '.join(hits[:8])}.")
    # OTP / credential harvesting
    if re.search(r"\b(otp|password|pin|cvv|account\s?number|upi\s?id)\b", low):
        score += 15; reasons.append("Requests sensitive credentials/OTP.")
    # urgency phrases
    if re.search(r"(act now|immediately|within 24|last chance|account.*(block|suspend|clos))", low):
        score += 12; reasons.append("Manufactured urgency / threat language.")
    # Analyze each embedded URL and take worst
    worst = None
    for u in urls[:5]:
        r = analyze_url(u)
        if worst is None or r["risk_score"] > worst["risk_score"]:
            worst = r
    if worst:
        score += int(worst["risk_score"] * 0.7)
        reasons.append(f"Worst embedded URL scores {worst['risk_score']} ({worst['risk_level']}).")
        details["worst_url"] = worst
    if score == 0:
        reasons.append("No suspicious indicators detected — this does not guarantee the message is safe.")
    return build_result(score, reasons, details)

# ---------- Gmail (OAuth2, real) ----------

def gmail_oauth_status() -> dict:
    from config import Config
    return {"configured": bool(Config.GMAIL_CLIENT_ID and Config.GMAIL_CLIENT_SECRET),
            "note": "Set GMAIL_CLIENT_ID/SECRET + GMAIL_REDIRECT_URI to enable automatic Gmail scanning."}

def is_token_expired(expires_at: float | None) -> bool:
    """True when the stored expiry timestamp is in the past (with 30s skew)."""
    if not expires_at:
        return False  # no expiry info -> treat as usable; live API errors still surface as 401/expired
    import time as _time
    try:
        return _time.time() > (float(expires_at) - 30)
    except (TypeError, ValueError):
        return False

def gmail_connection_state(access_token: str | None, expires_at: float | None = None) -> dict:
    """Server-side connection state derived from stored token, never exposed to browser.

    Returns {"connected": bool, "expired": bool}. Connected means a token is
    present and not (known to be) expired. Callers must NOT include tokens.
    """
    if not access_token:
        return {"connected": False, "expired": False}
    expired = is_token_expired(expires_at)
    return {"connected": not expired, "expired": expired}

def build_gmail_auth_url(state: str = "soc") -> str:
    from config import Config
    from urllib.parse import urlencode
    params = {
        "client_id": Config.GMAIL_CLIENT_ID,
        "redirect_uri": Config.GMAIL_REDIRECT_URI,
        "response_type": "code",
        "scope": "https://www.googleapis.com/auth/gmail.readonly",
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


def refresh_access_token(refresh_token: str) -> dict:
    """Exchange a refresh token for a new access token (offline access).

    Returns {"access_token": str, "expires_in": int}. Raises PermissionError
    when Google rejects the refresh (revoked/invalid grant) and
    ConnectionError/RuntimeError for network/API failures. Never logs secrets.
    """
    import requests as rq
    from config import Config
    if not refresh_token:
        raise PermissionError("No refresh token available. Please reconnect Gmail.")
    try:
        resp = rq.post("https://oauth2.googleapis.com/token", data={
            "client_id": Config.GMAIL_CLIENT_ID,
            "client_secret": Config.GMAIL_CLIENT_SECRET,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }, timeout=20)
    except Exception as e:
        raise ConnectionError(f"Token refresh network failure: {e}")
    try:
        tok = resp.json()
    except Exception:
        raise RuntimeError("Token refresh returned a non-JSON response.")
    if "access_token" not in tok:
        err = str(tok.get("error") or "")
        desc = str(tok.get("error_description") or "")
        msg = f"{err} {desc}".strip() or "Token refresh failed"
        # invalid_grant = revoked / expired consent -> must reconnect
        if err in ("invalid_grant", "unauthorized_client"):
            raise PermissionError(msg or "Gmail authorization revoked. Please reconnect.")
        raise RuntimeError(msg)
    try:
        expires_in = int(tok.get("expires_in", 3600))
    except (TypeError, ValueError):
        expires_in = 3600
    return {"access_token": tok["access_token"], "expires_in": expires_in}


def revoke_token(token: str) -> bool:
    """Best-effort revocation of an access/refresh token. Returns True on success."""
    if not token:
        return False
    import requests as rq
    try:
        r = rq.post("https://oauth2.googleapis.com/revoke",
                    params={"token": token}, timeout=10)
        return r.status_code == 200
    except Exception:
        return False


# Scan scope options exposed to the API/UI. Least-privilege: readonly only.
SCAN_LIMIT_OPTIONS = (10, 50, 100)  # plus None == "all matching emails"
MAILBOX_OPTIONS = ("inbox", "all")
NEWER_THAN_OPTIONS = (None, "1d", "7d", "30d")

CLEAN_NOTE = ("No suspicious indicators detected — this does not guarantee"
              " the message is safe.")


def build_gmail_query(mailbox: str = "inbox", unread_only: bool = False,
                      newer_than: str | None = "7d", extra: str = "") -> str:
    """Build a Gmail search query from scan filters (read-only, no modification)."""
    parts: list[str] = []
    if mailbox == "inbox":
        parts.append("in:inbox")
    # mailbox == "all": no in: operator (optionally include spam/trash via flag)
    if unread_only:
        parts.append("is:unread")
    if newer_than in ("1d", "7d", "30d"):
        days = {"1d": 1, "7d": 7, "30d": 30}[newer_than]
        parts.append(f"newer_than:{days}d")
    if extra:
        parts.append(extra.strip())
    return " ".join(parts)


def list_gmail_message_ids(access_token: str, query: str = "",
                           limit: int | None = 10,
                           include_spam_trash: bool = False,
                           max_pages: int = 50) -> tuple[list[str], dict]:
    """List Gmail message IDs with nextPageToken pagination.

    limit=None means ALL matching emails (page until no nextPageToken or
    max_pages guard). Returns (ids, stats{found, pages, truncated}).
    Handles 429/5xx with exponential backoff; 401/403 surface as
    PermissionError so callers can prompt reconnect.
    """
    import time as _time
    import requests as rq
    headers = {"Authorization": f"Bearer {access_token}"}
    ids: list[str] = []
    seen: set[str] = set()
    page_token: str | None = None
    pages = 0
    truncated = False
    backoff = 1.0
    while True:
        if limit is not None and len(ids) >= limit:
            break
        if pages >= max_pages:
            truncated = True
            break
        per_page = 500
        if limit is not None:
            per_page = max(1, min(500, limit - len(ids)))
        params: dict = {"q": query or "", "maxResults": per_page,
                        "includeSpamTrash": str(include_spam_trash).lower()}
        if page_token:
            params["pageToken"] = page_token
        try:
            resp = rq.get("https://gmail.googleapis.com/gmail/v1/users/me/messages",
                          headers=headers, params=params, timeout=20)
        except Exception as e:
            raise ConnectionError(f"Gmail list network failure: {e}")
        if resp.status_code in (429, 500, 502, 503, 504):
            if backoff > 16:
                raise RuntimeError(f"Gmail API rate-limited (HTTP {resp.status_code}). Try again later.")
            _time.sleep(backoff)
            backoff *= 2
            continue
        try:
            lst = resp.json()
        except Exception:
            raise RuntimeError("Gmail list returned a non-JSON response.")
        if resp.status_code in (401, 403) or "error" in lst:
            err = (lst.get("error") or {})
            msg = err.get("message", f"Gmail API error (HTTP {resp.status_code})")
            if resp.status_code in (401, 403) or err.get("status") in (
                    "UNAUTHENTICATED", "PERMISSION_DENIED"):
                raise PermissionError(msg)
            raise RuntimeError(msg)
        backoff = 1.0
        for m in lst.get("messages", []) or []:
            mid = (m or {}).get("id")
            if mid and mid not in seen:
                seen.add(mid)
                ids.append(mid)
                if limit is not None and len(ids) >= limit:
                    break
        pages += 1
        page_token = lst.get("nextPageToken")
        if not page_token:
            break
    return ids, {"found": len(ids), "pages": pages, "truncated": truncated}


def _fetch_gmail_message(access_token: str, mid: str):
    """Fetch one full message; returns (subject, from, date, snippet, labels)."""
    import requests as rq
    headers = {"Authorization": f"Bearer {access_token}"}
    full = rq.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{mid}",
                  headers=headers, params={"format": "full"}, timeout=20).json()
    if "error" in full:
        raise PermissionError(full["error"].get("message", "Gmail API error"))
    snippet = full.get("snippet", "") or ""
    raw_headers = (full.get("payload", {}) or {}).get("headers", []) or []
    hdrs = {str(h.get("name", "")).lower(): h.get("value", "") or ""
            for h in raw_headers if isinstance(h, dict)}
    return (hdrs.get("subject", "") or "(no subject)",
            hdrs.get("from", "") or "(unknown sender)",
            hdrs.get("date", "") or "",
            snippet,
            full.get("labelIds", []) or [])


def scan_gmail_messages_with_stats(access_token: str, max_results: int | None = 10,
                                       query: str | None = None,
                                       mailbox: str = "inbox",
                                       unread_only: bool = False,
                                       newer_than: str | None = "7d",
                                       limit: int | None | str = "__unset__",
                                       include_spam_trash: bool = False) -> tuple[list, dict]:
    """Fetch Gmail messages (REAL OAuth2 token) with pagination and scan each.

    Never sends, deletes, or modifies mail. Read-only GETs only.

    limit: 10/50/100, or None/"all" for all matching emails (nextPageToken
      pagination). max_results is kept as a legacy alias; explicit `limit`
      wins when provided. query overrides mailbox/unread_only/newer_than
      filters when given explicitly.

    Returns (items, stats) where stats = {scope, query, found, processed,
    skipped, pages, truncated}. Single-message failures increment `skipped`
    instead of aborting the whole scan; quota/rate-limit errors raise
    RuntimeError; auth errors raise PermissionError.
    """
    import time as _time
    # Resolve effective limit (backward compatible).
    if limit == "__unset__":
        eff_limit = max_results
    elif limit in ("all", "ALL", -1):
        eff_limit = None
    else:
        eff_limit = limit
    if eff_limit is not None:
        try:
            eff_limit = int(eff_limit)
        except (TypeError, ValueError):
            eff_limit = 10
        eff_limit = max(1, min(2000, eff_limit))
    q = query if query is not None else build_gmail_query(
        mailbox, unread_only, newer_than)
    scope = {"limit": ("all" if eff_limit is None else eff_limit),
             "mailbox": mailbox, "unread_only": bool(unread_only),
             "newer_than": newer_than, "query": q,
             "include_spam": bool(include_spam_trash)}

    ids, list_stats = list_gmail_message_ids(
        access_token, q, eff_limit, include_spam_trash)
    out: list = []
    seen_ids: set = set()
    skipped = 0
    for mid in ids:
        if not mid or mid in seen_ids:
            skipped += 1
            continue
        seen_ids.add(mid)
        try:
            subject, frm, date, snippet, labels = _fetch_gmail_message(
                access_token, mid)
        except PermissionError:
            raise
        except Exception:
            skipped += 1  # pagination errors / network failures: skip gracefully
            continue
        body = f"{subject}\n{snippet}"
        try:
            res = analyze_message(body)
        except Exception:
            skipped += 1
            continue
        # Honest clean verdict: never claim SAFE as a guarantee.
        if res.get("risk_score", 0) == 0:
            res["reasons"] = [CLEAN_NOTE]
            res["details"]["verdict_note"] = CLEAN_NOTE
        res.update({"gmail_id": mid, "from": frm, "subject": subject,
                    "date": date, "labels": labels})
        out.append(res)
        # Gentle pacing on very large scans to respect quotas.
        if len(out) % 50 == 0 and len(out):
            _time.sleep(0.1)
    stats = {"scope": scope, "query": q, "found": list_stats["found"],
             "processed": len(out), "skipped": skipped,
             "pages": list_stats["pages"], "truncated": list_stats["truncated"]}
    return out, stats


def scan_gmail_messages(access_token: str, max_results: int | None = 10,
                        query: str | None = None, **kwargs) -> list:
    """Backward-compatible wrapper: returns just the item list.

    Existing callers (max_results=10) keep working; new callers should use
    scan_gmail_messages_with_stats for scope/found/processed/skipped counts.
    """
    # Legacy path (no explicit filters): preserve the historical 7-day query
    # exactly so old tests/mocks keep passing, but route through the
    # paginated implementation.
    if query is None and not kwargs:
        items, _ = scan_gmail_messages_with_stats(
            access_token, max_results=max_results, query="newer_than:7d")
        return items
    items, _ = scan_gmail_messages_with_stats(
        access_token, max_results=max_results, query=query, **kwargs)
    return items

