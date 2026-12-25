# Smart Cybersecurity Assistant — Complete Project Guide

This document explains the whole project: what it does, how it is built, the
detection "models", the data flow, how to run it, and how to present it to a
recruiter or in an interview.

---

## 1. One-line pitch

A localhost, SOC-style cybersecurity web app that detects **phishing**,
**malware** (static analysis only), and **network threats**, monitors **Gmail**
in the background, and raises **Windows desktop alerts** — with an optional
**AI layer** that explains findings and recommends safe actions.

**Resume line:** *Built a Flask-based Security Operations Center dashboard that
scans URLs, files, IPs/domains, and Gmail using heuristic engines plus
VirusTotal intelligence, with background monitoring, real OS notifications, and
an optional LLM layer for analyst summaries and remediation guidance.*

---

## 2. What the app does (feature list)

1. **Phishing detection**
   - Paste a URL or a full email/message.
   - URL structural heuristics + VirusTotal URL reputation.
   - Message-level social-engineering keyword and urgency analysis.
2. **Malware detection (static only)**
   - Upload a file; it is **never executed**.
   - MD5 / SHA-1 / SHA-256 hashing.
   - Header/magic-byte inspection (PE, ELF, ZIP).
   - Shannon entropy (packed/encrypted detection).
   - Suspicious string patterns (obfuscated PowerShell, injection APIs, C2 URLs,
     offensive tool names).
   - VirusTotal hash lookup.
   - Downloadable PDF report.
3. **Network threat detection**
   - IP or domain reputation checks (VirusTotal + local heuristics).
   - Optional port risk analysis.
   - Passive PCAP capture summary (no traffic is sent).
4. **Gmail auto-scan**
   - Real OAuth2 login (read-only scope).
   - Scans inbox/all mail, unread-only, date ranges, spam/trash.
   - Server-side background guard keeps scanning even when the browser is
     minimized or closed (as long as Flask runs).
   - Deduplication so rescans do not duplicate rows or re-alert.
5. **Alerts and notifications**
   - HIGH/CRITICAL findings become alert rows, dashboard banners, and real
     Windows Action Center toasts.
   - Alerts can be acknowledged.
6. **Optional AI layer**
   - Plain-language summaries for HIGH/CRITICAL alerts.
   - "AI actions" button on suspicious/dangerous Gmail cards that analyses the
     email and recommends safe next steps.
   - Works fully offline with a rule-based fallback when no API key is set.
7. **History and dashboard**
   - Scan history, alert history, counts by severity/module.

---

## 3. Architecture

```
                        +-----------------------------------+
                        |           Browser (UI)            |
                        |  HTML/CSS + vanilla JavaScript    |
                        +-----------------+-----------------+
                                          | fetch() REST
                                          v
+----------------------------- Flask app (app.py) -----------------------------+
|                                                                             |
|  Pages:  /  /phishing  /malware  /network  /history                          |
|                                                                             |
|  REST APIs:                                                                 |
|    /api/scan/phishing      /api/scan/malware      /api/scan/network         |
|    /api/scan/pcap          /api/report/malware     /api/history /api/stats   |
|    /api/gmail/login|callback|status|scan|...       /api/notify/test          |
|    /api/ai/status          /api/ai/email-advice                             |
|                                                                             |
|  Core helpers:                                                              |
|    record()  -> saves scan, creates alert, fires notification, AI summary   |
|    _persist_gmail_results() -> dedup Gmail scans + alerts + toast           |
|    Gmail background guard thread (daemon)                                    |
+------------+----------------+------------------+------------------+----------+
             |                |                  |                  |
             v                v                  v                  v
     +---------------+ +--------------+ +----------------+ +------------------+
     | modules/      | | utils/       | | database.py    | | utils/ai.py      |
     | phishing.py   | | risk.py      | | SQLite         | | OpenAI-compatible|
     | malware.py    | | virustotal.py| | scans, alerts, | | LLM + rule       |
     | network.py    | | notify.py    | | gmail_auth     | | fallback         |
     |               | | malware_     | |                | |                  |
     |               | | report.py    | |                | |                  |
     +-------+-------+ +------+-------+ +----------------+ +------------------+
             |                |
             v                v
     Local heuristics     VirusTotal API / Windows Toast / PDF
```

### Request flow (one scan)

```
User input
  -> Flask API route
  -> module analyzer (phishing / malware / network)
  -> risk.py build_result(score, reasons, details)
  -> record(): save scan + optional alert + notification + AI summary
  -> JSON response (risk_level, risk_score, reasons, details, summary_text)
  -> app.js render() shows badge, plain-English summary, facts, reasons
```

---

## 4. Technology stack

| Layer | Technology | Why |
|---|---|---|
| Backend | Python 3, Flask | Lightweight, easy localhost deployment |
| Database | SQLite (stdlib `sqlite3`) | Zero-config local persistence |
| Frontend | HTML, CSS, vanilla JS | No build step, simple and fast |
| HTTP client | `requests` | VirusTotal, Gmail, AI provider calls |
| Notifications | PowerShell Toast + `plyer` fallback | Real Windows Action Center toasts |
| PDF | `reportlab` | Malware analysis report download |
| Config | `python-dotenv` | Keys in `.env`, not in code |
| AI | Any OpenAI-compatible API | Optional LLM summaries/recommendations |
| Testing | `pytest` + `unittest.mock` | 63 passing tests, fully offline |

Dependencies (`requirements.txt`): Flask, python-dotenv, requests, plyer, reportlab.

---

## 5. Detection "models"

The word "model" here has three meanings in this project:

1. **Rule-based detection engines** written in Python — deterministic and
   explainable.
2. **External intelligence model** — VirusTotal, an ensemble of 70+ antivirus
   engines and URL/domain/IP reputation data.
3. **Optional LLM layer** — explains existing results and recommends actions.
   It never changes the verdict.

### 5.1 Risk scoring model (`utils/risk.py`)

A single 0-100 score maps to five levels:

| Score | Level |
|---|---|
| 0-10 | SAFE |
| 11-30 | LOW |
| 31-60 | MEDIUM |
| 61-85 | HIGH |
| 86-100 | CRITICAL |

Each module adds points for specific red flags, then `build_result()` clamps to
0-100 and returns `risk_score`, `risk_level`, `reasons`, `details`.

### 5.2 Phishing model (`modules/phishing.py`)

URL scoring signals:
- Plain HTTP (no TLS): +10
- Host is a raw IP address: +25
- `@` in URL (credential/redirect trick): +20
- Excessive subdomains, long URL: +10 / +8
- Punycode/IDN homograph (`xn--`): +20
- URL shortener: +15
- Suspicious low-reputation TLD: +15
- Brand-like name with hyphens, excessive hyphens: +12 / +8
- Non-standard port: +8

VirusTotal verdict (when configured):
- >=5 engines malicious: +60
- 1-4 engines malicious: +35
- >=2 suspicious: +20
- Negative reputation: +20

Message scoring signals:
- Social-engineering keywords (verify, urgent, suspended, OTP, KYC, ...)
- Credential/OTP harvesting phrases: +15
- Manufactured urgency phrases: +12
- Worst embedded URL contributes 70% of its score

### 5.3 Malware model (`modules/malware.py`) — static only

- Suspicious extension: +20
- Double extension (`.pdf.exe`): +20
- Tiny executable: +8
- `MZ`/PE header: +10
- ELF header: +10
- ZIP container: +8
- Entropy > 7.5: +15 (packed/encrypted)
- String patterns: obfuscated PowerShell +25, offensive tools +25,
  process-injection APIs +20, keylogging +15, LOLBins +12, URLs/IPs +5

VirusTotal file hash verdict:
- >=10 malicious: +70
- 3-9 malicious: +50
- 1-2 malicious: +30
- >=2 suspicious: +18

The file is saved temporarily, inspected, then deleted. It is never executed.

### 5.4 Network model (`modules/network.py`)

- Private/reserved IP: +5 / +10
- Malformed or high-entropy (DGA-like) domain: +10 / +12
- Punycode domain: +20
- VirusTotal IP/domain verdict: up to +70
- Risky ports (FTP, Telnet, SMB, RDP, VNC, databases): +15
- Ephemeral/high port: +5

PCAP summary (passive):
- Repeated traffic to a risky port: +12
- Many distinct destination ports (scan pattern): +20
- External destinations observed: +5

### 5.5 Gmail analysis

Each email body (subject + snippet) is scored by the same phishing message
model. Results are deduplicated by Gmail message id so repeated scans update
existing rows instead of creating duplicates.

### 5.6 AI model (`utils/ai.py`)

- Provider-agnostic: any OpenAI-compatible `/chat/completions` endpoint.
- Two features:
  1. `summarize_threat()` — one-paragraph analyst summary for HIGH/CRITICAL.
  2. `email_advice()` — summary + 3-5 safe action recommendations.
- Guardrails:
  - The authoritative `risk_level`/`risk_score` always come from the
    heuristic/VirusTotal engine. The AI cannot upgrade or downgrade a verdict.
  - Email content is treated as untrusted data (prompt-injection guarded).
  - No links, downloads, or code execution are ever recommended.
  - Deterministic rule-based fallback if no key, timeout, or API error.
  - Response caching and a per-batch call budget to control cost/latency.
  - Disabled automatically during tests so the suite stays offline.

---

## 6. Data model (SQLite)

`database.py` defines three tables:

### `scans`
| Column | Meaning |
|---|---|
| id | primary key |
| module | phishing / malware / network / phishing-gmail |
| input_summary | what was scanned (URL, filename, target) |
| risk_level / risk_score | verdict |
| reasons | newline-separated explanations |
| details | JSON technical details + optional AI summary |
| source | manual / gmail / gmail-bg |
| created_at | timestamp |

### `alerts`
| Column | Meaning |
|---|---|
| id | primary key |
| scan_id | link to scans |
| title / message | alert text (message includes AI summary) |
| risk_level | HIGH / CRITICAL |
| acknowledged | 0/1 |
| created_at | timestamp |

### `gmail_auth`
Singleton row (id=1) storing OAuth credentials:
- access token and refresh token are **encrypted at rest** using an
  HMAC-SHA256 key derived from `FLASK_SECRET_KEY` (XOR + HMAC + base64).
- Tokens are never sent to the browser.

---

## 7. API reference

### Pages
- `GET /` dashboard
- `GET /phishing`, `GET /malware`, `GET /network`, `GET /history`
- `POST /alerts/ack/<id>` acknowledge an alert

### Scans
- `POST /api/scan/phishing` — `{"text": "..."}`
- `POST /api/scan/malware` — multipart `file`
- `POST /api/scan/network` — `{"target": "8.8.8.8", "port": 443}`
- `POST /api/scan/pcap` — multipart `file`
- `GET /api/history`, `GET /api/stats`

### Reports
- `POST /api/report/malware` — JSON analysis or `scan_id`
- `GET /api/report/malware/<scan_id>` — PDF download

### Gmail
- `GET /api/gmail/login`, `GET /api/gmail/callback`
- `GET /api/gmail/status`, `GET|POST /api/gmail/disconnect`
- `POST /api/gmail/scan`
- Background guard: `GET /api/gmail/bg-status`, `POST /api/gmail/bg-config`,
  `POST /api/gmail/bg-run`

### AI
- `GET /api/ai/status`
- `POST /api/ai/email-advice` — `{from, subject, reasons, risk_level, ...}`

### Notifications
- `POST /api/notify/test`

All `/api/*` errors return JSON (never an HTML error page).

---

## 8. Configuration (`.env`)

```
FLASK_SECRET_KEY=change-me-to-a-random-string
DATABASE_PATH=soc_assistant.db

VIRUSTOTAL_API_KEY=

GMAIL_CLIENT_ID=
GMAIL_CLIENT_SECRET=
GMAIL_REDIRECT_URI=http://localhost:5000/api/gmail/callback

AI_ENABLED=1
AI_API_KEY=
AI_BASE_URL=https://api.openai.com/v1
AI_MODEL=gpt-4o-mini
AI_TIMEOUT=20
```

- `.env` holds real secrets and must not be committed.
- `.env.example` is the safe template with empty values.

---

## 9. How I built it (development story)

A useful narrative for a recruiter/interviewer:

1. **Problem framing** — small teams and students need a single local dashboard
   that explains suspicious URLs, files, network indicators, and emails without
   sending sensitive data to a cloud service.
2. **Architecture first** — separated detection logic (`modules/`) from
   presentation (`templates/`, `static/`) and shared services (`utils/`,
   `database.py`). This made the app testable and easy to extend.
3. **Honest detection** — instead of faking results, the app uses:
   - local heuristics that always work offline, and
   - real VirusTotal verdicts when a key is configured, clearly labelled.
4. **Unified risk model** — one scoring function gives consistent SAFE..CRITICAL
   levels across all modules.
5. **Real integrations** — Gmail OAuth2 (read-only), VirusTotal v3, Windows
   Action Center toasts, PDF reporting.
6. **Reliability engineering**:
   - SQLite busy-timeout for concurrent access.
   - Gmail scan deduplication.
   - Background guard thread so alerts work minimized.
   - JSON error handlers so the frontend never receives HTML where it expects
     JSON.
7. **Security engineering**:
   - OAuth tokens encrypted at rest and never exposed.
   - Uploaded files never executed and deleted after scanning.
   - Read-only Gmail scope.
   - Secrets only in `.env`.
8. **AI layer with guardrails** — added LLM summaries/recommendations without
   letting the model change the detection verdict; full offline fallback.
9. **Testing** — 63 pytest tests covering routes, persistence, notifications,
   AI fallback, and PDF reporting. Network calls are mocked so tests are offline
   and deterministic.

---

## 10. How to run

```powershell
cd "major project"
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env      # then edit .env with your keys
python app.py               # open http://127.0.0.1:5000
```

Background (hidden) mode with Gmail alerts:
```powershell
powershell -ExecutionPolicy Bypass -File Run-Guard.ps1
powershell -ExecutionPolicy Bypass -File Stop-Guard.ps1
```

Run tests:
```powershell
python -m pytest -q
```

---

## 11. Testing and quality

- `tests/test_ai.py` — AI fallback, LLM JSON parsing, action caps, verdict
  immutability, endpoints, plain-English summaries.
- `tests/test_gmail_routes.py` — OAuth/scan routes.
- `tests/test_gmail_persistence_scan.py` — dedup/upsert behavior.
- `tests/test_gmail_notify.py` — one-summary-toast rules, backend fallbacks.
- `tests/test_gmail_state.py` — token/session state.
- `tests/test_malware_report.py` — PDF generation.
- Result: **63 passing tests**, all offline (no real Gmail/VirusTotal/AI calls).

Quality practices demonstrated:
- Separation of concerns and small pure functions.
- Defensive error handling (never crash the scan loop).
- Backward-compatible database changes (no destructive migrations).
- Regression tests for every bug fixed.

---

## 12. Security and ethical design

- Uploaded files are never executed — static analysis only.
- No active scanning/attacks; network module only checks user-supplied
  indicators and passively reads PCAPs.
- Gmail access is read-only; the app cannot send, delete, or modify mail.
- OAuth tokens encrypted at rest and never returned to the browser.
- Secrets kept in `.env`; `.env.example` is the safe template.
- AI never changes the risk verdict and is instructed to ignore prompt
  injection inside email content.
- Clear disclaimers: "no indicators found" does not guarantee safety.

---

## 13. Demo script (5-7 minutes)

1. **Dashboard (30s)** — show counts and latest alerts.
2. **Phishing (1-2 min)** — paste a suspicious URL and a phishing message; show
   risk level, reasons, VirusTotal verdict (or the "not configured" label).
3. **Malware (1-2 min)** — upload a harmless test file; show hashes, entropy,
   string findings, VT result, and download the PDF report.
4. **Network (1 min)** — check a domain/IP and a port; show plain-English
   summary and facts.
5. **Gmail (1-2 min)** — connect, scan, show cards sorted by risk, click
   "AI actions" on a dangerous email, show recommendations.
6. **Background + notifications (1 min)** — run "Test Windows alert", minimize
   the browser to prove alerts still arrive.
7. **Close** — mention 63 tests, offline fallback, and the security decisions.

---

## 14. Recruiter talking points (STAR format)

**Situation:** Suspicious links, files, and emails are hard to triage for
non-experts, and sending data to cloud scanners is a privacy concern.

**Task:** Build a local, explainable security assistant covering phishing,
malware, network, and email with real alerts.

**Action:**
- Designed a modular Flask architecture with a shared risk-scoring engine.
- Integrated VirusTotal and Gmail OAuth2 with secure server-side token storage.
- Implemented static-only malware analysis and passive PCAP parsing.
- Built a background guard thread for alerts while minimized.
- Added an optional, guarded LLM layer with an offline rule-based fallback.
- Wrote 63 offline tests and hardened API error handling.

**Result:** A working SOC-style localhost app that explains every verdict,
raises real Windows notifications, and degrades gracefully with zero external
keys.

---

## 15. Likely interview questions and answers

**Q: Why not train a machine-learning model?**
A: For this scope, explainable heuristics plus VirusTotal give strong, honest
results without a labelled dataset. The AI layer adds explanations and
recommendations. A trained model is a clear next step (see future work).

**Q: How do you prevent the AI from giving wrong verdicts?**
A: The verdict is computed before the AI is called and is never sent back for
modification. The AI only produces explanations and defensive action lists.

**Q: How are Gmail tokens protected?**
A: Stored server-side in SQLite, encrypted with an HMAC-SHA256-derived key, and
never exposed to JavaScript. Only a read-only OAuth scope is requested.

**Q: How do you avoid duplicate alerts?**
A: Gmail scans upsert by message id, and notifications fire only for new or
escalated threats, not rescans.

**Q: How is the app tested without real APIs?**
A: `unittest.mock` patches VirusTotal, Gmail, notifications, and the AI call;
the AI layer is additionally disabled under pytest.

**Q: What happens if there is no internet or no API key?**
A: The app falls back to labelled local heuristics and rule-based AI text, so
every feature still works offline.

---

## 16. Limitations and future work

Current limitations:
- Heuristics are rule-based and can be evaded by sophisticated attacks.
- Windows notifications are Windows-specific (plyer fallback elsewhere).
- Single-user localhost app; no authentication or multi-user support.
- AI quality depends on the chosen provider/model.

Future improvements (good "what I would do next" answer):
1. **Real ML models**
   - URL phishing classifier: TF-IDF + LogisticRegression, or a fine-tuned
     transformer.
   - Malware classifier: PE feature vectors or byte n-grams with
     RandomForest/gradient boosting.
   - Anomaly detection on scan history to spot campaigns.
2. **More integrations** — Outlook, Slack/Telegram bot, SIEM export.
3. **Production hardening** — authentication, rate limiting, PostgreSQL,
   containerization, HTTPS.
4. **Explainability UI** — charts of score contributions per signal.
5. **Threat feeds** — abuse.ch, PhishTank, certificate transparency.

---

## 17. Repository map

```
major project/
  app.py                  Flask entry point, routes, background guard
  config.py               Environment configuration
  database.py             SQLite schema and data access
  requirements.txt        Dependencies
  Run-Guard.ps1           Start hidden background server
  Stop-Guard.ps1          Stop background server
  Install-Startup.ps1     Auto-start at Windows logon
  modules/
    phishing.py           URL/message phishing detection + Gmail client
    malware.py            Static malware analysis
    network.py            IP/domain/port + PCAP analysis
  utils/
    risk.py               Unified 0-100 risk scoring
    virustotal.py         VirusTotal v3 client
    notify.py             Windows toast + plyer fallback
    malware_report.py     PDF report generation
    ai.py                 Optional LLM + rule-based fallback
  templates/              HTML pages (Jinja2)
  static/                 app.js and style.css
  tests/                  pytest suite (63 tests)
  .env.example            Safe configuration template
  explain.md              This document
```

---

## 18. Glossary

- **SOC** — Security Operations Center: a team/dashboard that monitors threats.
- **Heuristic** — rule-of-thumb detection logic based on known attack patterns.
- **Static analysis** — inspecting a file without running it.
- **Entropy** — randomness measure; high entropy often means packed/encrypted.
- **PE / ELF** — Windows / Linux executable file formats.
- **VirusTotal** — service that scans files/URLs with many antivirus engines.
- **OAuth2** — delegated authorization used to access Gmail read-only.
- **Prompt injection** — malicious instructions hidden in untrusted input; the
  AI layer explicitly guards against it.
