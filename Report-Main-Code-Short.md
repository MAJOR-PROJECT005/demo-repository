# Smart Cybersecurity Assistant — Main Code (4 Pages)

Key source code only (about 4 pages at 9 pt). Error handling and repeated
VirusTotal branches are shortened for space; the complete source is in
`Report-Main-Code.md`.

---

## 1. Unified risk scoring — `utils/risk.py`

```python
def score_to_level(score: int) -> str:
    score = max(0, min(100, int(score)))
    if score <= 10:
        return "SAFE"
    if score <= 30:
        return "LOW"
    if score <= 60:
        return "MEDIUM"
    if score <= 85:
        return "HIGH"
    return "CRITICAL"

def build_result(score: int, reasons: list, details: dict | None = None) -> dict:
    score = max(0, min(100, int(score)))
    return {
        "risk_score": score,
        "risk_level": score_to_level(score),
        "reasons": reasons or ["No suspicious indicators detected."],
        "details": details or {},
    }
```

---

## 2. Scan pipeline and REST API — `app.py`

```python
app = Flask(__name__)
app.config["SECRET_KEY"] = Config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_CONTENT_LENGTH
Config.ensure_dirs()
db.init_db()

def record(module, summary, result, source="manual"):
    """Save the scan, create an alert and fire a desktop notification."""
    info = _ai_alert_summary(module, result, summary)
    if not info.get("summary"):
        info = ai.summarize_threat(module, result["risk_level"], result["risk_score"],
                                   result["reasons"], result["details"], summary,
                                   use_ai=False)
    if info.get("summary"):
        result["summary_text"] = info["summary"]
        result["details"]["ai_summary"] = info

    scan_id = db.save_scan(module, summary, result["risk_level"],
                           result["risk_score"], "\n".join(result["reasons"]),
                           json.dumps(result["details"], default=str)[:4000], source)

    alert_id = None
    if result["risk_level"] in ("HIGH", "CRITICAL"):
        icon = "🚨" if result["risk_level"] == "CRITICAL" else "⚠️"
        title = f"{icon} {result['risk_level']} THREAT DETECTED"
        msg = f"{module} threat: {summary[:200]} | Reason: {result['reasons'][0][:250]}"
        alert_id = db.save_alert(scan_id, title, msg, result["risk_level"])
        maybe_notify(result["risk_level"], f"{result['risk_level']} THREAT — {module}",
                     f"{summary[:150]} | Reason: {result['reasons'][0][:200]}")
    return scan_id, alert_id

@app.route("/api/scan/phishing", methods=["POST"])
def api_phishing():
    data = request.get_json(force=True, silent=True) or request.form.to_dict()
    text = (data.get("text") or data.get("url") or data.get("message") or "").strip()
    if not text:
        return jsonify({"error": "Provide 'text' (URL or message)."}), 400
    urls = phishing.extract_urls(text)
    result = (phishing.analyze_url(urls[0]) if urls and len(text.split()) <= 2
              else phishing.analyze_message(text))
    scan_id, alert_id = record("phishing", text, result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

@app.route("/api/scan/malware", methods=["POST"])
def api_malware():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "Upload a file as 'file'."}), 400
    name = secure_filename(f.filename)
    path = os.path.join(Config.UPLOAD_FOLDER, name)
    f.save(path)                        # stored only, NEVER executed
    try:
        result = malware.analyze_file(path, name)
    finally:
        os.remove(path)                 # always delete the upload
    scan_id, alert_id = record("malware", name, result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})

@app.route("/api/scan/network", methods=["POST"])
def api_network():
    data = request.get_json(force=True, silent=True) or request.form.to_dict()
    target = (data.get("target") or "").strip()
    try:
        port = int(data["port"]) if data.get("port") else None
    except (ValueError, KeyError):
        return jsonify({"error": "Port must be an integer."}), 400
    if not target:
        return jsonify({"error": "Provide 'target' (IP or domain)."}), 400
    result = netmod.analyze_target(target, port)
    scan_id, alert_id = record("network", target, result)
    return jsonify({"scan_id": scan_id, "alert_id": alert_id, **result})
```

---

## 3. Phishing detection — `modules/phishing.py`

```python
def analyze_url(url: str) -> dict:
    score, reasons = 0, []
    details = {"url": url, "virustotal": {"configured": vt.configured()}}
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()

    if p.scheme == "http":
        score += 10; reasons.append("URL uses plain HTTP (no TLS).")
    try:
        ipaddress.ip_address(host)
        score += 25; reasons.append("Host is a raw IP address.")
    except ValueError:
        pass
    if "@" in url:
        score += 20; reasons.append("URL contains '@' (redirect trick).")
    if host.count(".") >= 3:
        score += 10; reasons.append("Excessive subdomains.")
    if len(url) > 120:
        score += 8; reasons.append("Unusually long URL.")
    if "xn--" in host:
        score += 20; reasons.append("Punycode/IDN homograph domain.")
    if any(s in host for s in SHORTENERS):
        score += 15; reasons.append("URL shortener hides destination.")
    if any(host.endswith(t) for t in SUSPICIOUS_TLDS):
        score += 15; reasons.append("Suspicious low-reputation TLD.")
    if any(b in host for b in BRANDS) and "-" in host:
        score += 12; reasons.append("Brand-like name with hyphens.")
    if p.port and p.port not in (80, 443):
        score += 8; reasons.append(f"Non-standard port :{p.port}.")

    # Real VirusTotal verdict (never fabricated)
    v = vt.vt_get_url_report(url)
    details["virustotal"] = v
    if v.get("configured") and v.get("found"):
        mal, susp = v.get("malicious", 0), v.get("suspicious", 0)
        if mal >= 5:
            score += 60; reasons.append(f"VirusTotal: {mal} engines flag URL MALICIOUS.")
        elif mal >= 1:
            score += 35; reasons.append(f"VirusTotal: {mal} engines flag URL malicious.")
        elif susp >= 2:
            score += 20; reasons.append(f"VirusTotal: {susp} engines suspicious.")
    return build_result(score, reasons, details)

def analyze_message(text: str) -> dict:
    score, reasons = 0, []
    low = (text or "").lower()
    urls = extract_urls(text)
    hits = [k for k in PHISH_KEYWORDS if k in low]
    if hits:
        score += min(25, 6 * len(hits))
        reasons.append(f"Social-engineering keywords: {', '.join(hits[:8])}.")
    if re.search(r"\b(otp|password|pin|cvv|account\s?number|upi\s?id)\b", low):
        score += 15; reasons.append("Requests sensitive credentials/OTP.")
    if re.search(r"(act now|immediately|within 24|last chance)", low):
        score += 12; reasons.append("Manufactured urgency / threat language.")

    worst = None
    for u in urls[:5]:
        r = analyze_url(u)
        if worst is None or r["risk_score"] > worst["risk_score"]:
            worst = r
    if worst:
        score += int(worst["risk_score"] * 0.7)
        reasons.append(f"Worst embedded URL scores {worst['risk_score']}.")
    return build_result(score, reasons, {"urls_found": urls})
```

---

## 4. Malware static analysis — `modules/malware.py`

```python
def static_hints(path: str, filename: str) -> tuple[int, list, dict]:
    score, reasons, det = 0, [], {}
    ext = os.path.splitext(filename)[1].lower()
    size = os.path.getsize(path)
    det.update({"extension": ext, "size_bytes": size})

    if ext in SUSPICIOUS_EXTS:
        score += 20; reasons.append(f"High-risk executable/script type '{ext}'.")
    if DOUBLE_EXT_RE.search(filename):
        score += 20; reasons.append("Double extension (e.g. .pdf.exe).")
    if size < 10 * 1024 and ext in (".exe", ".dll", ".scr"):
        score += 8; reasons.append("Tiny executable (possible dropper).")

    with open(path, "rb") as f:
        head = f.read(4)
        sample = head + f.read(256 * 1024)
    if head[:2] == b"MZ":
        det["pe"] = True
        score += 10; reasons.append("MZ/PE executable header.")
    elif head[:4] == b"\x7fELF":
        det["elf"] = True
        score += 10; reasons.append("ELF executable header.")
    elif head[:2] == b"PK":
        det["zip"] = True
        score += 8; reasons.append("ZIP container (may hide macros).")

    ent = round(_entropy(sample), 2)
    det["entropy"] = ent
    if ent > 7.5:
        score += 15; reasons.append(f"High entropy ({ent}) — packed/encrypted.")

    text = sample.decode("utf-8", errors="ignore")
    for pat, msg, pts in STRING_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            score += pts; reasons.append(msg)
    return score, reasons, det

def analyze_file(path: str, filename: str) -> dict:
    hashes = hash_file(path)                    # MD5, SHA-1, SHA-256
    score, reasons, det = static_hints(path, filename)
    det.update(hashes)
    v = vt.vt_get_file_report(hashes["sha256"])  # real reputation
    det["virustotal"] = v
    if v.get("configured") and v.get("found"):
        mal = v.get("malicious", 0)
        if mal >= 10:
            score += 70; reasons.append(f"VirusTotal: {mal} engines flag file MALICIOUS.")
        elif mal >= 3:
            score += 50; reasons.append(f"VirusTotal: {mal} engines flag file malicious.")
        elif mal >= 1:
            score += 30; reasons.append(f"VirusTotal: {mal} engine(s) flag file malicious.")
    reasons.append("File was NOT executed — static analysis only.")
    return build_result(score, reasons, det)
```

---

## 5. Network threat detection — `modules/network.py`

```python
def analyze_target(target: str, port: int | None = None) -> dict:
    t = (target or "").strip().lower().rstrip(".")
    score, reasons, det = 0, [], {"target": t, "port": port}
    if not t:
        return build_result(0, ["Empty input — provide an IP or domain."])

    if is_ip(t):
        det["type"] = "ip"
        ip = ipaddress.ip_address(t)
        if ip.is_private:
            score += 5; reasons.append("Private/RFC1918 address.")
        if ip.is_multicast or ip.is_reserved:
            score += 10; reasons.append("Multicast/reserved address.")
        v = vt.vt_get_ip_report(t)
        if v.get("configured") and v.get("found"):
            mal = v.get("malicious", 0)
            if mal >= 10:
                score += 70; reasons.append(f"VirusTotal: {mal} engines flag IP MALICIOUS.")
            elif mal >= 1:
                score += 30; reasons.append(f"VirusTotal: {mal} engines flag IP malicious.")
    else:
        det["type"] = "domain"
        if not re.match(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", t):
            score += 10; reasons.append("Malformed domain syntax.")
        if t.count(".") >= 3 or len(t) > 40:
            score += 10; reasons.append("Deep/long domain (possible DGA).")
        if "xn--" in t:
            score += 20; reasons.append("Punycode IDN homograph risk.")
        v = vt.vt_get_domain_report(t)
        if v.get("configured") and v.get("found"):
            mal = v.get("malicious", 0)
            if mal >= 5:
                score += 65; reasons.append(f"VirusTotal: {mal} engines flag domain MALICIOUS.")
            elif mal >= 1:
                score += 35; reasons.append(f"VirusTotal: {mal} engines flag domain malicious.")

    if port:
        det["port_service"] = RISKY_PORTS.get(port, "")
        if port in RISKY_PORTS:
            score += 15; reasons.append(f"Port {port} ({RISKY_PORTS[port]}) is commonly abused.")
        elif port > 49151:
            score += 5; reasons.append(f"Ephemeral/high port {port}.")
    return build_result(score, reasons, det)
```

---

## 6. Database layer — `database.py`

```python
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module TEXT NOT NULL, input_summary TEXT NOT NULL,
    risk_level TEXT NOT NULL, risk_score INTEGER NOT NULL,
    reasons TEXT NOT NULL, details TEXT,
    source TEXT DEFAULT 'manual',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER, title TEXT NOT NULL, message TEXT NOT NULL,
    risk_level TEXT NOT NULL, acknowledged INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

def save_scan(module, summary, level, score, reasons, details="", source="manual"):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO scans (module, input_summary, risk_level, risk_score,"
        " reasons, details, source) VALUES (?,?,?,?,?,?,?)",
        (module, summary[:500], level, score, reasons, details, source))
    conn.commit(); conn.close()
    return cur.lastrowid
```
