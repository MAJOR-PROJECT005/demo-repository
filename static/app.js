function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function fmtBytes(n) {
  if (n == null || isNaN(n)) return "";
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(1) + " MB";
}
function plainFacts(d) {
  if (!d || typeof d !== "object") return [];
  const out = [];
  if (d.filename) out.push(`File: ${d.filename}${d.size_bytes != null ? " (" + fmtBytes(d.size_bytes) + ")" : ""}`);
  if (d.sha256) out.push(`SHA-256: ${d.sha256}`);
  if (d.url) out.push(`URL: ${d.url}`);
  if (d.host) out.push(`Host: ${d.host}`);
  if (d.target) out.push(`Target: ${d.target}${d.port ? " (port " + d.port + ")" : ""}`);
  if (d.country) out.push(`Country: ${d.country}`);
  if (d.asn) out.push(`ASN: ${d.asn}`);
  if (d.entropy != null) out.push(`Entropy: ${d.entropy}`);
  if (d.packets_parsed != null) out.push(`Packets parsed: ${d.packets_parsed}`);
  if (d.virustotal && d.virustotal.configured && typeof d.virustotal.malicious === "number") {
    out.push(`VirusTotal: ${d.virustotal.malicious} malicious / ${d.virustotal.suspicious || 0} suspicious detections`);
  }
  return out;
}
function render(el, r) {
  const box = document.getElementById(el);
  if (!box) return;
  const level = r.risk_level || "MEDIUM";
  const score = (r.risk_score == null ? 0 : r.risk_score);
  const reasons = Array.isArray(r.reasons) ? r.reasons : [];
  const det = (r.details && typeof r.details === "object") ? r.details : {};
  const summary = r.summary_text || (det.ai_summary && det.ai_summary.summary) || "";
  const facts = plainFacts(det);
  const hasTech = Object.keys(det).length > 0;
  box.innerHTML =
    `<p><span class="badge ${esc(level)}">${esc(level)}</span> <b>Score ${esc(score)}/100</b></p>` +
    (summary ? `<p class="result-summary">${esc(summary)}</p>` : "") +
    (facts.length ? `<ul class="result-facts">${facts.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : "") +
    (reasons.length ? `<ul class="result-reasons">${reasons.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : "") +
    (hasTech ? `<details class="tech-details"><summary>Technical details (JSON)</summary>` +
      `<pre>${esc(JSON.stringify(det, null, 2)).slice(0, 3000)}</pre></details>` : "");
}
async function scanPhishing() {
  const text = document.getElementById("ph-text").value;
  const out = "ph-out";
  const r = await (await fetch("/api/scan/phishing", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({text, channel: "paste"})})).json();
  render(out, r);
}

// ---------- Gmail dashboard ----------
function fmtTime(iso) {
  if (!iso) return "";
  try { return new Date(iso).toLocaleString(); } catch (e) { return String(iso); }
}
function gmailCard(r, idx) {
  const from = r.from || "(unknown sender)";
  const subject = r.subject || "(no subject)";
  const level = r.risk_level || "SAFE";
  const score = (r.risk_score == null ? 0 : r.risk_score);
  const reasons = Array.isArray(r.reasons) && r.reasons.length ? r.reasons : ["No suspicious indicators detected — this does not guarantee the message is safe."];
  const when = r.scanned_at ? fmtTime(r.scanned_at) : (r.date ? esc(r.date) : "");
  const labels = Array.isArray(r.labels) ? r.labels : [];
  const isSpam = labels.some(l => String(l).toUpperCase() === "SPAM");
  const isDanger = level === "HIGH" || level === "CRITICAL";
  // AI recommendation button only for suspicious (MEDIUM) or dangerous mail.
  const aiEligible = ["MEDIUM", "HIGH", "CRITICAL"].includes(level);
  const i = (idx == null ? -1 : idx);
  const aiBlock = aiEligible
    ? `<div class="gm-ai-actions">` +
        `<button type="button" class="btn ai-btn" data-idx="${i}" onclick="aiEmailAdvice(this)">🤖 AI actions</button>` +
        `<span class="muted small">Analyze this email & recommend safe next steps</span>` +
      `</div>` +
      `<div class="gm-ai-panel" id="gm-ai-panel-${i}" hidden></div>`
    : "";
  return `<article class="gm-card risk-${esc(level)}">` +
    `<div class="gm-card-head"><span><span class="badge ${esc(level)}">${esc(level)}</span>` +
    (isSpam ? `<span class="spam-tag">SPAM</span>` : "") +
    (isDanger ? `<span class="badge ${esc(level)}">⚠️ Dangerous</span>` : "") +
    `</span><span class="gm-score">Score ${esc(score)}/100</span></div>` +
    `<div class="gm-subject">${esc(subject)}</div>` +
    `<div class="gm-meta muted small">From: ${esc(from)}${when ? " · " + esc(when) : ""}${isSpam ? " · in Spam" : ""}</div>` +
    `<ul class="gm-reasons">${reasons.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>` +
    aiBlock +
    `</article>`;
}
// ---------- AI email analysis + recommended actions ----------
async function aiEmailAdvice(btn) {
  const idx = parseInt(btn.dataset.idx, 10);
  const r = (window._gmResults || [])[idx];
  const panel = document.getElementById("gm-ai-panel-" + idx);
  if (!r || !panel) return;
  btn.disabled = true;
  panel.hidden = false;
  panel.innerHTML = `<div class="gm-loading"><span class="spinner" aria-hidden="true"></span> ` +
    `AI analyzing email and building recommendations…</div>`;
  try {
    const resp = await fetch("/api/ai/email-advice", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        from: r.from, subject: r.subject, date: r.date, snippet: r.snippet || "",
        reasons: r.reasons, details: r.details,
        risk_level: r.risk_level, risk_score: r.risk_score, gmail_id: r.gmail_id,
      }),
    });
    const raw = await resp.text();
    let a = null;
    try { a = JSON.parse(raw); } catch (e) { a = null; }
    if (!a) {
      // HTML error page (typically a stale server or an unhandled exception).
      const hint = resp.status === 404
        ? "The AI endpoint is not loaded. Restart the Flask server (Stop-Guard.ps1 then Run-Guard.ps1, or re-run python app.py) so the new /api/ai/email-advice route is registered."
        : ((raw || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 180) || "Server returned a non-JSON response.");
      throw new Error(`HTTP ${resp.status} ${resp.statusText} — ${hint}`);
    }
    if (!resp.ok) throw new Error(a.error || `HTTP ${resp.status}`);
    panel.innerHTML = renderAiAdvice(a, r);
  } catch (e) {
    panel.innerHTML = `<div class="gm-error">AI analysis failed: ${esc((e && e.message) || e)}</div>`;
  } finally {
    btn.disabled = false;
  }
}
function renderAiAdvice(a, r) {
  const actions = Array.isArray(a.actions) ? a.actions : [];
  const src = a.source === "ai" ? "AI (LLM)" : "Rule-based (offline)";
  const gmailLink = r.gmail_id
    ? `<a class="btn btn-secondary" target="_blank" rel="noopener" ` +
      `href="https://mail.google.com/mail/u/0/#all/${encodeURIComponent(r.gmail_id)}">Open in Gmail</a>`
    : "";
  const items = actions.map(x => {
    const title = typeof x === "string" ? x : (x.title || "");
    const why = typeof x === "string" ? "" : (x.why || "");
    const copy = why ? `${title} — ${why}` : title;
    return `<div class="ai-action"><div class="ai-action-text"><b>${esc(title)}</b>` +
      (why ? `<div class="muted small">${esc(why)}</div>` : "") + `</div>` +
      `<button type="button" class="btn btn-secondary ai-copy" data-copy="${esc(copy)}" ` +
      `onclick="copyAiText(this)">Copy</button></div>`;
  }).join("");
  const allCopy = [a.summary || ""].concat(actions.map(x => typeof x === "string" ? x : (x.title || "")))
    .filter(Boolean).join("\n");
  return `<div class="ai-panel">` +
    `<div class="ai-panel-head"><b>🤖 Recommended actions</b><span class="ai-src">${esc(src)}</span></div>` +
    `<p class="ai-summary">${esc(a.summary || "")}</p>` +
    `<div class="ai-actions">${items || '<p class="muted small">No specific actions returned.</p>'}</div>` +
    `<div class="btnrow">${gmailLink}` +
    `<button type="button" class="btn btn-secondary" data-copy="${esc(allCopy)}" ` +
    `onclick="copyAiText(this)">Copy all</button></div>` +
    `<p class="muted small ai-note">${esc(a.note || "Guidance only — the risk verdict comes from heuristics/VirusTotal.")}</p>` +
    `</div>`;
}
async function copyAiText(btn) {
  const text = btn.dataset.copy || "";
  try {
    await navigator.clipboard.writeText(text);
    const old = btn.textContent;
    btn.textContent = "Copied ✓";
    setTimeout(() => { btn.textContent = old; }, 1200);
  } catch (e) {
    try { window.prompt("Copy:", text); } catch (e2) { /* ignore */ }
  }
}
function gmailScanOptions() {
  const val = id => { const el = document.getElementById(id); return el ? el.value : null; };
  const limitRaw = val("gm-limit") || "10";
  const limit = limitRaw === "all" ? "all" : (parseInt(limitRaw, 10) || 10);
  const mailbox = val("gm-mailbox") || "inbox";
  const newerEl = document.getElementById("gm-newer");
  const newer_than = newerEl ? (newerEl.value || null) : "7d";
  const unreadEl = document.getElementById("gm-unread");
  const spamEl = document.getElementById("gm-spam");
  return {limit, mailbox, unread_only: !!(unreadEl && unreadEl.checked), newer_than,
          include_spam: spamEl ? !!spamEl.checked : false,
          notify_levels: getGmailNotifyLevels()};
}
// Multi-select Windows-notification levels (Gmail section buttons only).
// Default HIGH + CRITICAL preserves historic behavior; persisted locally.
function getGmailNotifyLevels() {
  try {
    const btns = Array.from(document.querySelectorAll(".lvl-btn[data-level]"));
    if (btns.length) {
      const sel = btns.filter(b => b.classList.contains("active"))
        .map(b => b.dataset.level).filter(Boolean);
      if (sel.length) return sel;
    }
    const saved = JSON.parse(localStorage.getItem("gm-notify-levels") || "null");
    if (Array.isArray(saved) && saved.length) return saved;
  } catch (e) { /* fall through to default */ }
  return ["HIGH", "CRITICAL"];
}
function initGmailNotifyButtons() {
  const btns = Array.from(document.querySelectorAll(".lvl-btn[data-level]"));
  if (!btns.length) return;
  try {
    const saved = JSON.parse(localStorage.getItem("gm-notify-levels") || "null");
    if (Array.isArray(saved) && saved.length) {
      btns.forEach(b => {
        const on = saved.includes(b.dataset.level);
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
    }
  } catch (e) { /* keep template defaults */ }
  btns.forEach(b => {
    b.addEventListener("click", () => {
      b.classList.toggle("active");
      const on = b.classList.contains("active");
      b.setAttribute("aria-pressed", on ? "true" : "false");
      try { localStorage.setItem("gm-notify-levels", JSON.stringify(getGmailNotifyLevels())); } catch (e) {}
      syncGmailBgConfig();
    });
  });
}
function gmailScopeLabel(o) {
  const n = o.limit === "all" ? "All matching emails"
    : `Last ${o.limit} emails`;
  const m = o.mailbox === "all" ? "all mail" : "inbox";
  const d = !o.newer_than ? "any time" : {"1d":"last 24 hours","7d":"last 7 days","30d":"last 30 days"}[o.newer_than] || o.newer_than;
  const s = o.include_spam ? " · incl. spam" : "";
  return `${n} · ${m}${o.unread_only ? " · unread only" : ""} · ${d}${s}`;
}
function setGmailScope(msg) {
  const el = document.getElementById("gm-scope");
  if (el) el.textContent = msg || "";
}
function setGmailProgress(pct, text) {
  const wrap = document.getElementById("gm-progress");
  const bar = document.getElementById("gm-progress-bar");
  const lt = document.getElementById("gm-loading-text");
  if (lt && text) lt.textContent = text;
  if (!wrap || !bar) return;
  if (pct == null) { wrap.hidden = true; bar.style.width = "0%"; return; }
  wrap.hidden = false;
  bar.style.width = `${Math.max(0, Math.min(100, pct))}%`;
}
let gmailAborter = null;
function cancelGmailScan() {
  if (gmailAborter) gmailAborter.abort();
}
function setGmailNotice(msg) {
  const n = document.getElementById("gmail-notice");
  if (n) n.textContent = msg || "";
}
function showGmailError(html) {
  const box = document.getElementById("gm-error");
  if (!box) return;
  if (!html) { box.hidden = true; box.innerHTML = ""; return; }
  box.hidden = false; box.innerHTML = html;
}
async function refreshGmailStatus() {
  const badge = document.getElementById("gmail-status");
  if (!badge) return null;
  try {
    const st = await (await fetch("/api/gmail/status", {cache:"no-store"})).json();
    if (st.connected) {
      badge.innerHTML = `<p><span class="badge SAFE">● Gmail Connected</span>` +
        (st.email ? `<span class="muted small"> ${esc(st.email)}</span>` : "") + `</p>`;
      badge.dataset.connected = "1"; badge.dataset.expired = "0";
    } else if (st.revoked) {
      badge.innerHTML = `<p><span class="badge HIGH">● Authorization revoked</span> ` +
        `<span class="muted small">Gmail access was revoked. Please reconnect.</span></p>` +
        `<div class="btnrow"><a class="btn" href="/api/gmail/login">Reconnect Gmail</a></div>`;
      badge.dataset.connected = "0"; badge.dataset.expired = "1";
    } else if (st.expired) {
      badge.innerHTML = `<p><span class="badge HIGH">● Session expired</span> ` +
        `<span class="muted small">Your Gmail authorization expired. Please reconnect.</span></p>` +
        `<div class="btnrow"><a class="btn" href="/api/gmail/login">Reconnect Gmail</a></div>`;
      badge.dataset.connected = "0"; badge.dataset.expired = "1";
    } else {
      badge.innerHTML = `<p><span class="badge MEDIUM">● Not connected</span> ` +
        `<span class="muted small">Connect Gmail to auto-scan your inbox.</span></p>`;
      badge.dataset.connected = "0"; badge.dataset.expired = "0";
    }
    return st;
  } catch (e) { /* keep server-rendered state on failure */ return null; }
}
function isGmailConnected() {
  const badge = document.getElementById("gmail-status");
  return badge && badge.dataset.connected === "1";
}
function showGmailDanger(html, level) {
  const box = document.getElementById("gm-danger");
  if (!box) return;
  if (!html) { box.hidden = true; box.innerHTML = ""; box.className = "gm-danger"; return; }
  box.hidden = false;
  box.className = "gm-danger " + (level === "CRITICAL" ? "crit" : "high");
  box.innerHTML = html;
}
function browserAlert(title, body) {
  try {
    if (!("Notification" in window)) return;
    if (Notification.permission === "granted") {
      new Notification(title, {body: String(body || "").slice(0, 200)});
    }
  } catch (e) { /* never break scanning */ }
}
function ensureBrowserAlertPermission() {
  try {
    if (("Notification" in window) && Notification.permission === "default") {
      Notification.requestPermission().catch(() => {});
    }
  } catch (e) { /* ignore */ }
}
// ---- background guard sync (server keeps scanning while minimized) ----
function syncGmailBgConfig() {
  try {
    const o = gmailScanOptions();
    const intBox = document.getElementById("gm-interval");
    const secs = Math.max(30, parseInt((intBox && intBox.value) || "60", 10) || 60);
    fetch("/api/gmail/bg-config", {method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({notify_levels: o.notify_levels,
        include_spam: o.include_spam, interval_sec: Math.max(30, secs)})})
      .then(() => refreshGmailBgStatus()).catch(() => {});
  } catch (e) { /* never break scanning */ }
}
async function refreshGmailBgStatus() {
  const el = document.getElementById("gm-bg-status");
  if (!el) return;
  try {
    const st = await (await fetch("/api/gmail/bg-status", {cache: "no-store"})).json();
    const lv = (st.notify_levels || []).join("+") || "HIGH+CRITICAL";
    const last = st.last_run ? fmtTime(st.last_run) : "not yet";
    el.textContent = st.enabled
      ? `Background guard: ON (works minimized, checks ~every ${st.interval_sec}s for ${lv}) — last check ${last}${st.last_notified ? " · Windows alert sent" : ""}${st.last_error ? " · note: " + st.last_error : ""}`
      : "Background guard: OFF.";
  } catch (e) { el.textContent = "Background guard: status unavailable."; }
}
async function refreshAiStatus() {
  const el = document.getElementById("gm-ai-status");
  if (!el) return;
  try {
    const st = await (await fetch("/api/ai/status", {cache: "no-store"})).json();
    el.textContent = st.configured
      ? `AI analysis: ON (LLM ${st.model || ""}) — alert summaries + email action recommendations enabled.`
      : "AI analysis: rule-based (offline). Set AI_API_KEY in .env to enable LLM summaries & recommendations.";
  } catch (e) { el.textContent = "AI analysis: status unavailable."; }
}
async function gmailBgRunNow() {
  const el = document.getElementById("gm-bg-status");
  try {
    if (el) el.textContent = "Background guard: scanning now…";
    const r = await (await fetch("/api/gmail/bg-run", {method: "POST"})).json();
    if (r.ok) {
      setGmailNotice(`Background scan: ${r.scanned} checked, ${r.new_threats} new threat(s)${r.notified ? " · Windows alert sent" : ""}.`);
      scanGmail({auto: true});
    } else {
      setGmailNotice(`Background scan note: ${r.reason || "not connected"}.`);
    }
  } catch (e) {
    setGmailNotice("Background scan failed: network error.");
  }
  refreshGmailBgStatus();
}
async function gmailTestAlert() {
  try {
    const levels = getGmailNotifyLevels();
    const level = levels.includes("CRITICAL") ? "CRITICAL" : (levels[0] || "HIGH");
    const r = await (await fetch("/api/notify/test", {method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({level})})).json();
    setGmailNotice(`Test alert sent (${r.level}, via ${r.backend}) — minimize the browser and it still arrives, as long as Flask runs.`);
  } catch (e) {
    setGmailNotice("Test alert failed: network error.");
  }
}
let gmailScanning = false;
async function scanGmail(autoOpts) {
  const loading = document.getElementById("gm-loading");
  const empty = document.getElementById("gm-empty");
  const cards = document.getElementById("gm-cards");
  const raw = document.getElementById("gm-raw");
  const cancelBtn = document.getElementById("btn-gmail-cancel");
  const scanBtn = document.getElementById("btn-gmail-scan");
  if (!cards) return null;
  if (gmailScanning) return null; // polling never overlaps a running scan
  const isAuto = !!(autoOpts && autoOpts.auto);
  const opts = (autoOpts && autoOpts.opts) || gmailScanOptions();
  const scopeTxt = gmailScopeLabel(opts);
  gmailScanning = true;
  if (loading) loading.hidden = false;
  if (cancelBtn) cancelBtn.hidden = false;
  if (scanBtn) scanBtn.disabled = true;
  setGmailProgress(8, `Scanning ${scopeTxt}… (fetching message list)`);
  setGmailScope(`Scope: ${scopeTxt} — working…`);
  showGmailError("");
  setGmailNotice("");
  gmailAborter = new AbortController();
  // Fake staged progress while the server works (real per-email progress
  // would need streaming; the bar here reflects elapsed effort + cancel).
  let pct = 8;
  const ticker = setInterval(() => {
    pct = Math.min(92, pct + (opts.limit === "all" ? 4 : 9));
    setGmailProgress(pct, `Scanning ${scopeTxt}… (${pct}% — large scans may take a while; you can Cancel)`);
  }, 700);
  try {
    const resp = await fetch("/api/gmail/scan", {method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify(opts), signal: gmailAborter.signal});
    const r = await resp.json();
    if (raw) raw.textContent = JSON.stringify(r, null, 2).slice(0, 8000);
    if (!resp.ok) {
      if (resp.status === 401) {
        await refreshGmailStatus();
        const revoked = r.revoked ? "Authorization was revoked. " : "";
        showGmailError(`<b>Not connected to Gmail.</b> ${esc(revoked + (r.error || "Please connect first."))} ` +
          `<a class="btn" href="/api/gmail/login">Reconnect Gmail</a>`);
      } else if (resp.status === 429 || resp.status === 503 || r.retryable) {
        showGmailError(`<b>Scan throttled.</b> ${esc(r.error || "Gmail quota/rate limit hit.")} Please wait a minute and try a smaller scope.`);
      } else {
        showGmailError(`<b>Scan failed.</b> ${esc(r.error || "Unknown error. Please try again.")}`);
      }
      setGmailScope(`Scope: ${scopeTxt} — failed.`);
      return;
    }
    const results = Array.isArray(r.results) ? r.results : [];
    // Deduplicate by gmail_id (fallback: from+subject), tolerate missing fields.
    const seen = new Set();
    const unique = results.filter(it => {
      const key = (it && it.gmail_id) || `${(it||{}).from}|${(it||{}).subject}`;
      if (seen.has(key)) return false;
      seen.add(key); return true;
    });
    const scope = r.scope || opts;
    const found = (r.found != null ? r.found : unique.length);
    const scopeForLabel = {limit: (scope.limit != null ? scope.limit : opts.limit), mailbox: scope.mailbox || opts.mailbox, unread_only: scope.unread_only != null ? scope.unread_only : opts.unread_only, newer_than: scope.newer_than !== undefined ? scope.newer_than : opts.newer_than, include_spam: scope.include_spam != null ? scope.include_spam : opts.include_spam};
    const summary = `Scope: ${gmailScopeLabel(scopeForLabel)} — found ${found}, processed ${r.processed != null ? r.processed : unique.length}, skipped ${r.skipped != null ? r.skipped : 0}` +
      ((r.created != null || r.updated != null) ? ` (new ${r.created || 0}, updated ${r.updated || 0})` : "") +
      (r.truncated ? " · truncated by page guard — narrow the date range" : "") +
      (r.notified ? ` · Windows notification sent (${r.new_threats || ""} new threat(s))` : "");
    setGmailScope(summary);
    if (!unique.length) {
      if (empty) empty.hidden = false;
      cards.innerHTML = "";
      showGmailDanger("");
      setGmailNotice(`Scanned ${r.scanned || 0} email(s) — nothing to display.`);
      return r;
    }
    if (empty) empty.hidden = true;
    window._gmResults = unique; // AI action panels look results up by index
    const notifySel = (r.notify_levels && r.notify_levels.length ? r.notify_levels : (opts.notify_levels || ["HIGH", "CRITICAL"])).map(s => String(s).toUpperCase());
    const watch = unique.filter(x => notifySel.includes(String(x.risk_level || "").toUpperCase()));
    const dangers = unique.filter(x => x.risk_level === "HIGH" || x.risk_level === "CRITICAL");
    const spams = unique.filter(x => Array.isArray(x.labels) && x.labels.some(l => String(l).toUpperCase() === "SPAM"));
    const dangerTxt = dangers.length ? `⚠️ ${dangers.length} dangerous email(s) detected` : "";
    const spamTxt = spams.length ? ` · ${spams.length} spam email(s) shown` : "";
    cards.innerHTML = `<p class="muted small">Scanned ${unique.length} email(s)${dangerTxt ? " · <b>" + esc(dangerTxt) + "</b>" : ""}${esc(spamTxt)} · ${esc(fmtTime(r.scanned_at))}${isAuto ? " · auto" : ""}</p>` +
      unique.map((r, i) => gmailCard(r, i)).join("");
    setGmailProgress(100, "Done.");
    // ---- danger alert: in-page banner + browser notification ----
    // (Windows Action Center toast is already sent server-side for NEW
    // threats at the SELECTED notify levels; this surfaces it instantly
    // in-page without any refresh, including on background auto-scans.
    // HIGH/CRITICAL banner styling is kept; LOW/MEDIUM reuse HIGH style.)
    if (watch.length && r.new_threats) {
      const rank = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3};
      const sorted = watch.slice().sort((a, b) => (rank[a.risk_level] ?? 9) - (rank[b.risk_level] ?? 9));
      const top = sorted[0].risk_level;
      const first = sorted[0];
      showGmailDanger(`🚨 <b>${esc(top)} threat detected</b> — ${esc(first.from || "")} | ${esc(first.subject || "")}` +
        (sorted.length > 1 ? ` (+${sorted.length - 1} more)` : "") +
        (r.notified ? ` · Windows alert sent` : ` · already known`), top);
      browserAlert(`${top} threat in Gmail`,
        `${first.from || ""} | ${first.subject || ""} — ${(first.reasons || [])[0] || ""}`);
    } else if (dangers.length) {
      const top = dangers.some(x => x.risk_level === "CRITICAL") ? "CRITICAL" : "HIGH";
      const first = dangers[0];
      showGmailDanger(`🚨 <b>${esc(top)} threat detected</b> — ${esc(first.from || "")} | ${esc(first.subject || "")}` +
        (dangers.length > 1 ? ` (+${dangers.length - 1} more)` : "") +
        (r.notified ? ` · Windows alert sent` : ` · already known`), top);
    } else {
      showGmailDanger("");
    }
    syncGmailBgConfig();
    return r;
  } catch (e) {
    if (e && e.name === "AbortError") {
      setGmailScope(`Scope: ${scopeTxt} — cancelled by user.`);
      setGmailNotice("Scan cancelled.");
    } else {
      showGmailError(`<b>Scan failed.</b> Network error: ${esc(e && e.message || e)}. Please try again.`);
    }
    return null;
  } finally {
    clearInterval(ticker);
    gmailAborter = null;
    gmailScanning = false;
    if (loading) loading.hidden = true;
    setGmailProgress(null);
    if (cancelBtn) cancelBtn.hidden = true;
    if (scanBtn) scanBtn.disabled = false;
  }
}
let lastMalwareResult = null;
function setMwStatus(msg) {
  const n = document.getElementById("mw-status");
  if (n) n.textContent = msg || "";
}
function setMwReportVisible(visible) {
  const b = document.getElementById("btn-mw-report");
  if (b) b.hidden = !visible;
}
async function scanMalware() {
  const inp = document.getElementById("mw-file");
  const f = inp && inp.files[0];
  if (!f) return alert("Choose a file first.");
  const btn = document.getElementById("btn-mw-analyze");
  setMwReportVisible(false);
  lastMalwareResult = null;
  setMwStatus("Analyzing (static analysis only, file is never executed)…");
  if (btn) btn.disabled = true;
  try {
    const fd = new FormData(); fd.append("file", f);
    const resp = await fetch("/api/scan/malware", {method:"POST", body:fd});
    const r = await resp.json();
    if (!resp.ok || r.error) {
      render("mw-out", {risk_level:"MEDIUM", risk_score:0, reasons:[r.error || "Analysis failed."], details:{}});
      setMwStatus("Analysis failed. See details above.");
      return;
    }
    r.filename = f.name;
    lastMalwareResult = r;
    render("mw-out", r);
    setMwReportVisible(true);
    setMwStatus(`Analysis complete — ${r.risk_level} (${r.risk_score}/100). You can download the PDF report.`);
  } catch (e) {
    setMwStatus(`Analysis failed: network error (${(e && e.message) || e}). Please try again.`);
  } finally {
    if (btn) btn.disabled = false;
  }
}
async function downloadMalwareReport() {
  if (!lastMalwareResult) return alert("Analyze a file first.");
  const btn = document.getElementById("btn-mw-report");
  setMwStatus("Generating PDF report…");
  if (btn) btn.disabled = true;
  try {
    const payload = {
      filename: lastMalwareResult.filename || ((lastMalwareResult.details || {}).filename) || "analysis",
      risk_level: lastMalwareResult.risk_level,
      risk_score: lastMalwareResult.risk_score,
      reasons: lastMalwareResult.reasons,
      details: lastMalwareResult.details,
      scan_id: lastMalwareResult.scan_id,
    };
    const resp = await fetch("/api/report/malware", {
      method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)});
    if (!resp.ok) {
      let msg = "Report generation failed.";
      try { msg = (await resp.json()).error || msg; } catch (e) { /* keep default */ }
      setMwStatus(msg);
      return;
    }
    const blob = await resp.blob();
    const cd = resp.headers.get("Content-Disposition") || "";
    const m = /filename="([^"]+)"/.exec(cd);
    const name = m ? m[1] : "CyberShield_Malware_Report.pdf";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setMwStatus(`Report downloaded (${name}).`);
  } catch (e) {
    setMwStatus(`Report download failed: network error (${(e && e.message) || e}). Please try again.`);
  } finally {
    if (btn) btn.disabled = false;
  }
}
async function scanNetwork() {
  const target = document.getElementById("net-target").value, port = document.getElementById("net-port").value;
  const r = await (await fetch("/api/scan/network", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({target, port})})).json();
  render("net-out", r);
}
async function scanPcap() {
  const f = document.getElementById("pcap-file").files[0];
  if (!f) return alert("Choose a .pcap file first.");
  const fd = new FormData(); fd.append("file", f);
  const r = await (await fetch("/api/scan/pcap", {method:"POST", body:fd})).json();
  render("pcap-out", r);
}
// ---- auto-scan without page refresh: initial scan + polling ----
let gmailAutoTimer = null;
function setGmailAutoStatus(msg) {
  const el = document.getElementById("gm-auto-status");
  if (el) el.textContent = msg || "";
}
function stopGmailAuto() {
  if (gmailAutoTimer) { clearInterval(gmailAutoTimer); gmailAutoTimer = null; }
}
function startGmailAuto() {
  stopGmailAuto();
  const autoBox = document.getElementById("gm-auto");
  const intBox = document.getElementById("gm-interval");
  if (!autoBox || !autoBox.checked) { setGmailAutoStatus("Auto-scan off."); return; }
  const secs = Math.max(15, parseInt((intBox && intBox.value) || "60", 10) || 60);
  setGmailAutoStatus(`Auto-scan on — checking every ${secs >= 60 ? (secs / 60) + " min" : secs + "s"} without refresh.`);
  gmailAutoTimer = setInterval(async () => {
    const box = document.getElementById("gm-auto");
    if (!box || !box.checked) { stopGmailAuto(); setGmailAutoStatus("Auto-scan off."); return; }
    if (!isGmailConnected() || gmailScanning || document.hidden) return;
    setGmailAutoStatus(`Auto-checking… (${new Date().toLocaleTimeString()})`);
    await scanGmail({auto: true});
    setGmailAutoStatus(`Auto-scan on — last check ${new Date().toLocaleTimeString()}.`);
  }, secs * 1000);
}
// Sync connection banner from server truth on load (?gmail=connected|error|expired|disconnected).
document.addEventListener("DOMContentLoaded", async () => {
  const q = new URLSearchParams(window.location.search).get("gmail");
  if (q === "connected") setGmailNotice("Gmail connected successfully.");
  else if (q === "error") showGmailError("<b>Gmail authorization failed.</b> Please try connecting again.");
  else if (q === "disconnected") setGmailNotice("Gmail disconnected.");
  ensureBrowserAlertPermission();
  initGmailNotifyButtons();
  refreshGmailBgStatus();
  refreshAiStatus();
  const st = await refreshGmailStatus();
  const autoBox = document.getElementById("gm-auto");
  const intBox = document.getElementById("gm-interval");
  if (autoBox) autoBox.addEventListener("change", () => {
    if (autoBox.checked && isGmailConnected()) { scanGmail({auto: true}); startGmailAuto(); }
    else { stopGmailAuto(); setGmailAutoStatus("Auto-scan off."); }
  });
  if (intBox) intBox.addEventListener("change", () => { if (autoBox && autoBox.checked) startGmailAuto(); syncGmailBgConfig(); });
  // Keep the background-guard line fresh while the page is visible
  // (it keeps working minimized — this line just reports its last check).
  setInterval(() => { if (!document.hidden) refreshGmailBgStatus(); }, 30000);
  // Auto-read on page open: no click, no refresh needed afterwards.
  if (st && st.connected && document.getElementById("gm-cards")) {
    startGmailAuto();
    await scanGmail({auto: true});
    setGmailAutoStatus(autoBox && autoBox.checked ? `Auto-scan on — last check ${new Date().toLocaleTimeString()}.` : "Auto-scan off.");
  } else if (autoBox) {
    setGmailAutoStatus("");
  }
});
