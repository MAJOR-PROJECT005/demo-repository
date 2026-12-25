# 🛡️ Smart Cybersecurity Assistant

Localhost Flask SOC-style web app with 3 modules: **Phishing**, **Malware (static-only)**, **Network threat** detection.
Real VirusTotal verdicts when `VIRUSTOTAL_API_KEY` is set; otherwise clearly-labelled local heuristics (no fake results).

## Buttons
`[Paste URL/Message] [Gmail] [Upload File] [IP/Domain]` + Dashboard, Alert history, Scan history.

## Setup (Windows PowerShell)
```powershell
cd "major project"
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env   # then edit .env and add real keys
python app.py
# open http://127.0.0.1:5000
```

## API keys (.env)
| Key | Where | Effect |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | virustotal.com → API key | Real URL/file/IP/domain reputation |
| `GMAIL_CLIENT_ID/SECRET` | Google Cloud → OAuth client (redirect `http://localhost:5000/api/gmail/callback`) | Gmail auto-scan |
| `AI_API_KEY` | Any OpenAI-compatible provider (optional) | LLM alert summaries + email action recommendations (rules fallback if empty) |

## AI layer (optional)
Any OpenAI-compatible endpoint can power two features:
1. **Alert summaries** — HIGH/CRITICAL findings stored in the `alerts` table get a
   plain-language summary (also shown on the dashboard and in the toast).
2. **AI action recommendations** — each suspicious/dangerous Gmail card has a
   `🤖 AI actions` button that analyzes the email and suggests safe next steps
   (Do not click, Report as phishing, Verify sender, …) with copy buttons and
   an "Open in Gmail" link.

Set these in `.env` to enable it (leave `AI_API_KEY` empty to keep the offline
rule-based fallback — the app works fully without AI):
```
AI_ENABLED=1
AI_API_KEY=sk-...
AI_BASE_URL=https://api.openai.com/v1   # or Azure/Groq/Ollama/LM Studio
AI_MODEL=gpt-4o-mini
AI_TIMEOUT=20
```
Safety: the AI **never changes the risk verdict** (`risk_score`/`risk_level`
always come from the heuristic + VirusTotal engine); it only explains and
recommends. Email content is treated as untrusted data (prompt-injection
guarded), and the app only has read-only Gmail scope, so it cannot delete or
report mail automatically. Endpoints: `GET /api/ai/status`,
`POST /api/ai/email-advice`.

## REST APIs
- `POST /api/scan/phishing` `{"text":"..."}`
- `POST /api/scan/malware` multipart `file`
- `POST /api/scan/network` `{"target":"8.8.8.8","port":443}`
- `POST /api/scan/pcap` multipart `file`
- `GET /api/history`, `GET /api/stats`
- Gmail: `GET /api/gmail/login`, `GET /api/gmail/callback`, `POST /api/gmail/scan`
- AI: `GET /api/ai/status`, `POST /api/ai/email-advice`

## Automation → Alert
Any scan scoring HIGH/CRITICAL → row in `alerts` table + dashboard banner + **Windows desktop notification** (Action Center toast via PowerShell, plyer fallback):
`🚨 CRITICAL THREAT DETECTED / Phishing link detected in Gmail / Reason: …`
Gmail auto-scan sends one summary toast per scan covering **new or escalated** threats only — rescans of already-known threats stay silent.

## Background alerts without opening the browser
The Gmail guard thread lives in Flask, not in the page: alerts keep coming
with the browser **closed or minimized**, as long as Flask itself runs.
1. Connect Gmail once via `http://127.0.0.1:5000/phishing#gmail` (saves the login server-side).
2. Instead of `python app.py` in a visible terminal, start hidden: `powershell -ExecutionPolicy Bypass -File Run-Guard.ps1` (writes `guard.pid`/`guard.log`; skips if already running). Stop with `Stop-Guard.ps1`.
3. Optional auto-start at every Windows logon: run `Install-Startup.ps1` once (delete the `CyberShield Guard` shortcut in the Startup folder to uninstall).
4. Check health anytime: `GET /api/gmail/bg-status` (`last_run`, `last_notified`, `last_error`); force one poll now: `POST /api/gmail/bg-run`; force a toast: `POST /api/notify/test`.

## Safety
- Uploaded files are **never executed** — hash + header/string inspection + VT hash lookup only; temp file deleted after scan.
- No active port-scanning or attacks; network module only checks user-supplied indicators + passive PCAP summaries.
- SQLite DB `soc_assistant.db` holds scan + alert history.

## Risk levels
SAFE (0–10) · LOW (11–30) · MEDIUM (31–60) · HIGH (61–85) · CRITICAL (86–100).
