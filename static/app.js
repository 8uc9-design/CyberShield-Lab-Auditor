/* CyberShield Lab & Auditor — Main SPA Controller */
let currentLang = "en";
let currentLab = "ddos";
let defenseEnabled = true;
let appConfig = {};
let latestAudit = null;
let auditHistory = [];
let ddosLogInterval = null;
let portScanTimers = [];
let activeModalFixCmd = "";

const LAB_META = {
  ddos: {
    target_en: "Target: Academic Portal • Method: SYN Flood",
    target_ar: "الهدف: بوابة الجامعة • الهجوم: SYN Flood",
    def_sub_en: "(Rate Limiting + SYN Cookies)",
    def_sub_ar: "(تحديد المعدل + SYN Cookies)",
    pills_on: [
      { label: "SYN Cookies", val: "Enabled", cls: "emerald" },
      { label: "Rate Limit", val: "5,000 req/s", cls: "" },
    ],
    pills_off: [
      { label: "SYN Cookies", val: "Disabled", cls: "crimson" },
      { label: "Rate Limit", val: "Unlimited", cls: "crimson" },
    ],
    concept_en:
      "A TCP SYN Flood exhausts a server's half-open connection queue by sending massive spoofed SYN packets without completing the 3-way handshake. Enabling SYN Cookies + Rate Limiting drops abusive floods at the firewall edge while preserving legitimate student sessions.",
    concept_ar:
      "هجوم SYN Flood يغرق خادم الجامعة بطلبات اتصال TCP غير مكتملة (Half-Open) مما يستهلك الموارد ويوقف الخدمة. تفعيل SYN Cookies وتحديد معدل الطلبات يحجب الحزم الخبيثة عند الجدار الناري ويحافظ على استقرار جلسات الطلاب.",
  },
  sqli: {
    target_en: "Target: SQLite Auth Engine • Method: SQL Injection",
    target_ar: "الهدف: قاعدة بيانات SQLite • الهجوم: حقن SQL",
    def_sub_en: "(WAF + Parameterized Queries)",
    def_sub_ar: "(جدار WAF + الاستعلامات المُعاملَة)",
    pills_on: [
      { label: "Query Binding", val: "Parameterized (?)", cls: "emerald" },
      { label: "WAF Rules", val: "Active", cls: "emerald" },
    ],
    pills_off: [
      { label: "Query Binding", val: "Raw String Concat", cls: "crimson" },
      { label: "WAF Rules", val: "Disabled", cls: "crimson" },
    ],
    concept_en:
      "SQL Injection occurs when untrusted user input is directly concatenated into a database query, allowing attackers to alter SQL logic and bypass authentication. Parameterized Queries separate code from data so payloads are strictly treated as literal text.",
    concept_ar:
      "يحدث حقن SQL عند دمج مدخلات المستخدم مباشرة داخل استعلام قاعدة البيانات، مما يسمح بتغيير منطق الاستعلام وتجاوز تسجيل الدخول. الاستعلامات المُعاملَة (Parameterized Queries) تفصل الكود عن البيانات فتمنع الاختراق جذرياً.",
  },
  mitm: {
    target_en: "Target: Dept LAN • Method: ARP Spoofing / MITM",
    target_ar: "الهدف: شبكة المختبر • الهجوم: انتحال ARP",
    def_sub_en: "(HTTPS/TLS 1.3 + Dynamic ARP Inspection)",
    def_sub_ar: "(تشفير HTTPS/TLS + فحص ARP الديناميكي)",
    pills_on: [
      { label: "Transport", val: "TLS 1.3 AES-256", cls: "emerald" },
      { label: "Switch DAI", val: "Enforced", cls: "emerald" },
    ],
    pills_off: [
      { label: "Transport", val: "Cleartext HTTP", cls: "crimson" },
      { label: "Switch DAI", val: "Disabled", cls: "crimson" },
    ],
    concept_en:
      "In an ARP Spoofing (MITM) attack, an attacker sends forged ARP replies on the LAN to redirect traffic through their machine and sniff plaintext HTTP credentials. Dynamic ARP Inspection (DAI) drops forged ARP frames and HTTPS/TLS encrypts all payloads end-to-end.",
    concept_ar:
      "في هجوم انتحال ARP، يرسل المهاجم ردود ARP مزورة لتحويل حركة الشبكة عبر جهازه وسرقة كلمات المرور غير المشفرة. تفعيل فحص ARP الديناميكي (DAI) يرفض الحزم المزورة، بينما تشفير HTTPS/TLS يحمي البيانات بالكامل.",
  },
  portscan: {
    target_en: "Target: 10.10.20.15 • Method: TCP SYN Port Sweep",
    target_ar: "الهدف: 10.10.20.15 • الهجوم: فحص المنافذ SYN",
    def_sub_en: "(Strict Firewall + IDS Auto-Ban)",
    def_sub_ar: "(جدار ناري صارم + حظر IDS تلقائي)",
    pills_on: [
      { label: "Firewall Policy", val: "Default Deny", cls: "emerald" },
      { label: "IDS Auto-Ban", val: "> 4 probes / 3s", cls: "emerald" },
    ],
    pills_off: [
      { label: "Firewall Policy", val: "Permissive", cls: "crimson" },
      { label: "IDS Auto-Ban", val: "Disabled", cls: "crimson" },
    ],
    concept_en:
      "Attackers perform reconnaissance port scans (e.g. Nmap SYN scan) to enumerate open services like Telnet, RDP, or exposed databases. Combining a Default-Deny Firewall with an Intrusion Prevention System (IPS) detects sweep patterns and automatically bans the scanner IP.",
    concept_ar:
      "يقوم المهاجمون بمسح المنافذ لاكتشاف الخدمات المفتوحة والضعيفة مثل Telnet و RDP وقواعد البيانات المكشوفة. الجمع بين جدار ناري بسياسة المنع الافتراضي ونظام كشف ومنع التسلل (IDS/IPS) يكتشف المسح ويحظر عنوان المهاجم تلقائياً.",
  },
};

const VIRTUAL_PORTS = [
  { port: 21, svc: "FTP", banner: "vsFTPd 2.3.4 (Cleartext)", risky: true },
  { port: 22, svc: "SSH", banner: "OpenSSH 8.9p1", risky: false },
  { port: 23, svc: "Telnet", banner: "Linux telnetd (Critical!)", risky: true },
  { port: 80, svc: "HTTP", banner: "Apache/2.4.49", risky: true },
  { port: 443, svc: "HTTPS", banner: "TLS 1.3 Academic Portal", risky: false },
  { port: 3306, svc: "MySQL", banner: "MySQL 8.0 Exposed", risky: true },
  { port: 3389, svc: "RDP", banner: "MS Terminal Services", risky: true },
  { port: 8080, svc: "Admin UI", banner: "Tomcat Dev Console", risky: true },
];

/* ==================== INIT & NAVIGATION ==================== */
document.addEventListener("DOMContentLoaded", async () => {
  bindNavigation();
  bindLanguageSwitch();
  bindLabControls();
  bindToolkitControls();
  bindSettingsForm();

  await loadConfig();
  await loadAuditHistory();
  applyLanguage(appConfig.default_lang || "en");
  selectLab("ddos");
  runCryptoPassword();
  addLabLog("info", "[SYSTEM] CyberShield Local SOC Engine initialized. Ready for department demonstration.");
});

function bindNavigation() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
}

function switchView(viewName) {
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
  document.querySelectorAll(".view-section").forEach((s) => s.classList.toggle("active", s.id === `view-${viewName}`));
  if (viewName === "toolkit" && !window._netSnapshotLoaded) {
    loadLiveNetworkSnapshot();
  }
}

function openSpecificLab(labName) {
  switchView("lab");
  selectLab(labName);
}

/* ==================== CONFIG & I18N ==================== */
async function loadConfig() {
  try {
    const res = await fetch("/api/config");
    appConfig = await res.json();
    populateSettingsForm();
    renderBranding();
  } catch (e) {
    console.error("Failed to load config", e);
  }
}

function renderBranding() {
  const isAr = currentLang === "ar";
  const college = isAr ? appConfig.college_ar : appConfig.college_en;
  const dept = isAr ? appConfig.department_ar : appConfig.department_en;
  const student = isAr ? appConfig.student_ar : appConfig.student_en;
  const stage = isAr ? appConfig.stage_ar : appConfig.stage_en;
  const platform = isAr ? appConfig.platform_name_ar : appConfig.platform_name_en;

  document.getElementById("headerPlatformTitle").textContent = platform || "CyberShield Lab & Auditor";
  document.getElementById("headerDeptSubtitle").textContent = `${college} | ${dept}`;
  document.getElementById("headerStudentText").textContent = `${student} • ${stage}`;
  document.getElementById("footerAttribution").textContent = isAr
    ? `تطوير: ${student} — ${college}`
    : `Built by ${student} — ${college}`;
}

function bindLanguageSwitch() {
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });
}

function t(key) {
  return (window.I18N[currentLang] && window.I18N[currentLang][key]) || window.I18N.en[key] || key;
}

function applyLanguage(lang) {
  currentLang = lang === "ar" ? "ar" : "en";
  document.documentElement.lang = currentLang;
  document.documentElement.dir = currentLang === "ar" ? "rtl" : "ltr";

  document.getElementById("btnLangAr").classList.toggle("active", currentLang === "ar");
  document.getElementById("btnLangEn").classList.toggle("active", currentLang === "en");

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    if (window.I18N[currentLang][key]) {
      el.textContent = window.I18N[currentLang][key];
    }
  });

  renderBranding();
  updateLabUIState();
  if (latestAudit) renderAuditResult(latestAudit);
  renderReportsHistory();
}

/* ==================== INTERACTIVE CYBER LAB ==================== */
function bindLabControls() {
  document.querySelectorAll("#view-lab .lab-tab").forEach((tab) => {
    tab.addEventListener("click", () => selectLab(tab.dataset.lab));
  });

  const defToggle = document.getElementById("defenseToggle");
  defToggle.addEventListener("change", () => {
    defenseEnabled = defToggle.checked;
    window.LabCanvas.setDefense(defenseEnabled);
    updateLabUIState();
    addLabLog(
      defenseEnabled ? "allow" : "alert",
      defenseEnabled
        ? `[DEFENSE] Active protection ENABLED for ${currentLab.toUpperCase()} lab.`
        : `[WARNING] Active protection DISABLED — System is now VULNERABLE!`
    );
  });

  document.getElementById("btnLaunchAttack").addEventListener("click", handleLabAction);

  // Live SQL query preview as user types
  const updateSqlPreview = () => {
    const u = document.getElementById("sqliUsername").value;
    const p = document.getElementById("sqliPassword").value;
    const box = document.getElementById("sqliExecutedSql");
    if (defenseEnabled) {
      box.textContent = `SELECT id, username, full_name, role, department FROM users WHERE username = ? AND password = ?\n-- Bound Params: [${JSON.stringify(u)}, "***"]`;
    } else {
      box.textContent = `SELECT id, username, full_name, role, password FROM users WHERE username = '${u}' AND password = '${p}'`;
    }
  };
  document.getElementById("sqliUsername").addEventListener("input", updateSqlPreview);
  document.getElementById("sqliPassword").addEventListener("input", updateSqlPreview);
}

function stopActiveLabLoops() {
  if (ddosLogInterval) {
    clearInterval(ddosLogInterval);
    ddosLogInterval = null;
  }
  portScanTimers.forEach((id) => clearTimeout(id));
  portScanTimers = [];
}

function selectLab(labName) {
  stopActiveLabLoops();
  currentLab = labName;
  window.LabCanvas.setLab(labName);
  window.LabCanvas.setDefense(defenseEnabled);

  document.querySelectorAll("#view-lab .lab-tab").forEach((tb) => tb.classList.toggle("active", tb.dataset.lab === labName));

  // Toggle secondary bottom panel per lab
  document.getElementById("panelTrafficChart").classList.toggle("hidden", labName !== "ddos");
  document.getElementById("panelSqliSandbox").classList.toggle("hidden", labName !== "sqli");
  document.getElementById("panelMitmSniffer").classList.toggle("hidden", labName !== "mitm");
  document.getElementById("panelPortScan").classList.toggle("hidden", labName !== "portscan");

  if (labName === "portscan") renderPortMatrix(null);

  updateLabUIState();
  addLabLog("info", `[LAB] Loaded scenario: ${labName.toUpperCase()} (${defenseEnabled ? "Defense ON" : "Vulnerable Mode"})`);
}

function updateLabUIState() {
  const meta = LAB_META[currentLab];
  const isAr = currentLang === "ar";
  document.getElementById("labTargetMeta").textContent = isAr ? meta.target_ar : meta.target_en;
  document.getElementById("labConceptText").textContent = isAr ? meta.concept_ar : meta.concept_en;

  document.getElementById("defenseStatusTitle").textContent = defenseEnabled ? t("defense_on") : t("defense_off");
  document.getElementById("defenseStatusSub").textContent = isAr ? meta.def_sub_ar : meta.def_sub_en;

  const pills = defenseEnabled ? meta.pills_on : meta.pills_off;
  document.getElementById("defensePills").innerHTML = pills
    .map((p) => `<span class="pill-box">${p.label}: <b class="${p.cls}">${p.val}</b></span>`)
    .join("");

  // Attack Button label
  const btnText = document.getElementById("btnLaunchAttackText");
  const badge = document.getElementById("topologyStatusBadge");
  const attacking = window.LabCanvas.isAttacking();

  if (currentLab === "ddos") {
    btnText.textContent = attacking ? t("btn_stop_attack") : t("btn_launch_attack");
  } else if (currentLab === "sqli") {
    btnText.textContent = t("btn_exec_sqli");
  } else if (currentLab === "mitm") {
    btnText.textContent = t("btn_send_mitm");
  } else {
    btnText.textContent = t("btn_start_scan");
  }

  badge.textContent = attacking ? "● ATTACK ACTIVE" : defenseEnabled ? "● PROTECTED" : "● VULNERABLE";
  badge.classList.toggle("attack", attacking);

  // Update MITM chip
  const mitmChip = document.getElementById("mitmProtocolChip");
  if (mitmChip) {
    mitmChip.textContent = defenseEnabled ? "HTTPS / TLS 1.3 + DAI" : "HTTP (Unencrypted)";
    mitmChip.className = `chip ${defenseEnabled ? "emerald" : "crimson"}`;
  }
}

async function handleLabAction() {
  if (currentLab === "ddos") {
    const next = !window.LabCanvas.isAttacking();
    window.LabCanvas.setAttacking(next);
    stopActiveLabLoops();
    if (next) {
      addLabLog("alert", "[ATTACK] Botnet SYN Flood launched (12.4 Gbps) -> Academic Portal!");
      const botIps = ["192.168.45.12", "45.134.26.9", "185.220.101.4", "103.42.91.18", "192.168.45.18"];
      ddosLogInterval = setInterval(() => {
        const ip = botIps[Math.floor(Math.random() * botIps.length)];
        if (defenseEnabled) {
          addLabLog("blocked", `[BLOCKED] ${ip} — SYN Flood / Rate Limit Exceeded (SYN Cookie Verified)`);
          if (Math.random() < 0.4) addLabLog("allow", `[ALLOW] 10.0.12.${Math.floor(Math.random() * 90 + 10)} — Authorized Student Session`);
        } else {
          addLabLog("alert", `[CRITICAL] ${ip} — Half-open SYN backlog 98% FULL! Service timeout (503)`);
        }
      }, 950);
    } else {
      addLabLog("info", "[SIMULATION] SYN Flood simulation stopped. Traffic returning to baseline.");
    }
    updateLabUIState();
    return;
  }

  if (currentLab === "sqli") {
    await executeSqliLab();
    return;
  }

  if (currentLab === "mitm") {
    executeMitmLab();
    return;
  }

  if (currentLab === "portscan") {
    executePortScanLab();
  }
}

function setSqliPreset(user, pass) {
  document.getElementById("sqliUsername").value = user;
  document.getElementById("sqliPassword").value = pass;
  document.getElementById("sqliUsername").dispatchEvent(new Event("input"));
}

async function executeSqliLab() {
  const username = document.getElementById("sqliUsername").value;
  const password = document.getElementById("sqliPassword").value;

  const res = await fetch("/api/lab/sqli", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password, defense_enabled: defenseEnabled }),
  });
  const data = await res.json();

  const isCompromised = data.status === "compromised" || data.status === "sql_error";
  const isBlocked = data.status === "blocked_by_waf";
  window.LabCanvas.triggerBurst(isCompromised || isBlocked);

  const sqlBox = document.getElementById("sqliExecutedSql");
  sqlBox.textContent = data.bound_params
    ? `${data.executed_sql}\n-- Bound Params: ${JSON.stringify(data.bound_params)}`
    : data.executed_sql;

  const banner = document.getElementById("sqliResultBanner");
  banner.textContent = currentLang === "ar" ? data.message_ar : data.message_en;
  banner.className = `result-banner ${isCompromised ? "danger" : "safe"}`;

  const wrap = document.getElementById("sqliTableWrap");
  const tbody = document.getElementById("sqliResultBody");
  if (data.rows_returned && data.rows_returned.length > 0) {
    wrap.classList.remove("hidden");
    tbody.innerHTML = data.rows_returned
      .map(
        (r) => `<tr>
        <td>${escapeHtml(r.id)}</td>
        <td><b>${escapeHtml(r.username)}</b></td>
        <td>${escapeHtml(r.full_name)}</td>
        <td>${escapeHtml(r.role)}</td>
        <td class="${r.password ? "crimson" : "emerald"}">${escapeHtml(r.password || "Hidden (Safe)")}</td>
      </tr>`
      )
      .join("");
  } else {
    wrap.classList.add("hidden");
  }

  addLabLog(
    isCompromised ? "alert" : isBlocked ? "blocked" : "allow",
    isCompromised
      ? `[BREACH] SQLi succeeded! ${data.rows_returned.length} records leaked from SQLite.`
      : isBlocked
      ? `[WAF BLOCK] SQLi signature detected (${data.waf_reason}). Query prevented.`
      : `[SQL SAFE] Parameterized query executed cleanly (status: ${data.status}).`
  );
  updateLabUIState();
}

function executeMitmLab() {
  const user = document.getElementById("mitmUser").value || "user@example.local";
  const pass = document.getElementById("mitmPass").value || "Secret123";
  window.LabCanvas.triggerBurst(true);
  const box = document.getElementById("mitmCapturedBox");

  if (!defenseEnabled) {
    box.style.color = "#FCA5A5";
    box.textContent =
      `[ARP POISONED] 192.168.10.1 is-at AA:BB:CC:DE:AD:01 (Attacker MAC)\n` +
      `[HTTP CAPTURED - PLAINTEXT LEAKED!]\n` +
      `POST /portal/login HTTP/1.1\n` +
      `Host: portal.example.local\n` +
      `Content-Type: application/x-www-form-urlencoded\n\n` +
      `username=${encodeURIComponent(user)}&password=${encodeURIComponent(pass)}`;
    addLabLog("alert", `[MITM LEAK] Attacker intercepted plaintext credentials for ${user} over HTTP!`);
  } else {
    const fakeCipher = Array.from({ length: 48 }, () =>
      Math.floor(Math.random() * 256)
        .toString(16)
        .padStart(2, "0")
    ).join(" ");
    box.style.color = "#6EE7B7";
    box.textContent =
      `[DAI ACTIVE] Switch dropped forged ARP reply from AA:BB:CC:DE:AD:01\n` +
      `[TLS 1.3 HANDSHAKE VERIFIED] Cipher: TLS_AES_256_GCM_SHA384\n` +
      `[INTERCEPTED PAYLOAD — UNREADABLE CIPHERTEXT]\n` +
      `${fakeCipher.toUpperCase()}\n\n` +
      `Result: 0 bytes of plaintext credentials exposed.`;
    addLabLog("blocked", `[DAI + TLS] Forged ARP dropped & credentials encrypted via TLS 1.3 AES-256.`);
  }
  updateLabUIState();
}

function renderPortMatrix(states) {
  const grid = document.getElementById("portGrid");
  grid.innerHTML = VIRTUAL_PORTS.map((p) => {
    const st = states ? states[p.port] : "PENDING";
    let cls = "";
    let badge = `<span class="chip">IDLE</span>`;
    if (st === "OPEN_RISK") {
      cls = "open-risk";
      badge = `<span class="sev-badge sev-Critical">OPEN (RISK)</span>`;
    } else if (st === "OPEN_SAFE") {
      cls = "open-safe";
      badge = `<span class="sev-badge sev-Pass">OPEN (TLS)</span>`;
    } else if (st === "FILTERED") {
      cls = "filtered";
      badge = `<span class="chip cyan">FILTERED</span>`;
    } else if (st === "BANNED") {
      cls = "filtered";
      badge = `<span class="chip crimson">IDS BANNED</span>`;
    }
    return `<div class="port-tile ${cls}">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong>:${p.port} ${p.svc}</strong>
        ${badge}
      </div>
      <span class="muted small">${st === "OPEN_RISK" || st === "OPEN_SAFE" ? p.banner : "No banner leaked"}</span>
    </div>`;
  }).join("");
}

function executePortScanLab() {
  stopActiveLabLoops();
  window.LabCanvas.setIdsBanned(false);
  window.LabCanvas.triggerBurst(true);
  const portStates = {};
  renderPortMatrix(portStates);

  const idsChip = document.getElementById("idsBanChip");
  idsChip.textContent = defenseEnabled ? "IDS Watching Sweep..." : "IDS Offline (Vulnerable)";
  idsChip.className = `chip ${defenseEnabled ? "cyan" : "crimson"}`;

  addLabLog("alert", "[SCAN] Starting TCP SYN sweep against Lab Server 10.10.20.15...");

  VIRTUAL_PORTS.forEach((item, idx) => {
    const timer = setTimeout(() => {
      if (defenseEnabled) {
        if (idx >= 4) {
          window.LabCanvas.setIdsBanned(true);
          portStates[item.port] = "BANNED";
          idsChip.textContent = "IPS AUTO-BANNED SCANNER IP!";
          idsChip.className = "chip emerald";
          if (idx === 4) {
            addLabLog("blocked", "[IPS AUTO-BAN] Port sweep threshold exceeded (>4 ports). Scanner IP 10.10.99.44 BANNED!");
          }
        } else if (item.port === 443) {
          portStates[item.port] = "OPEN_SAFE";
          addLabLog("allow", `[FIREWALL] Port 443 (HTTPS) permitted — TLS endpoint only.`);
        } else {
          portStates[item.port] = "FILTERED";
          addLabLog("blocked", `[FIREWALL DROP] Probe to TCP:${item.port} (${item.svc}) silently dropped.`);
        }
      } else {
        portStates[item.port] = item.risky ? "OPEN_RISK" : "OPEN_SAFE";
        addLabLog("alert", `[EXPOSED] TCP:${item.port} (${item.svc}) OPEN — Banner: ${item.banner}`);
      }
      renderPortMatrix(portStates);
    }, (idx + 1) * 340);
    portScanTimers.push(timer);
  });
}

function addLabLog(type, text) {
  const el = document.getElementById("labEventLog");
  const now = new Date().toTimeString().slice(0, 8);
  const line = document.createElement("div");
  line.className = `log-line ${type}`;
  line.textContent = `${text} | ${now}`;
  el.prepend(line);
  while (el.children.length > 45) el.removeChild(el.lastChild);
}

/* ==================== REAL WINDOWS SECURITY AUDITOR ==================== */
async function loadAuditHistory() {
  try {
    const res = await fetch("/api/audit/history");
    auditHistory = await res.json();
    if (auditHistory.length > 0) {
      latestAudit = auditHistory[0];
      renderAuditResult(latestAudit);
      renderReportsHistory();
    }
  } catch (e) {
    console.error("History fetch failed", e);
  }
}

async function runSystemAudit() {
  const btn = document.getElementById("btnRunAudit");
  const btnText = document.getElementById("btnRunAuditText");
  btn.disabled = true;
  btnText.textContent = t("btn_scanning");

  try {
    const res = await fetch("/api/audit/run", { method: "POST" });
    const data = await res.json();
    latestAudit = data;
    auditHistory.unshift(data);
    renderAuditResult(data);
    renderReportsHistory();
  } catch (err) {
    alert("Audit error: " + err.message);
  } finally {
    btn.disabled = false;
    btnText.textContent = t("btn_run_audit");
  }
}

function renderAuditResult(data) {
  const isAr = currentLang === "ar";

  // Score Gauge Animation (circumference ~ 465)
  const score = Number(data.score || 0);
  const offset = 465 - (465 * score) / 100;
  document.getElementById("scoreGaugeArc").style.strokeDashoffset = String(offset);
  document.getElementById("auditScoreVal").textContent = String(score);
  document.getElementById("auditGradeBadge").textContent = isAr ? `التقدير ${data.grade}` : `Grade ${data.grade}`;
  document.getElementById("overviewLastScore").textContent = `${score}/100`;

  // Host metadata
  document.getElementById("auditHostOs").textContent = data.host.os_name || "Windows Workstation";
  document.getElementById("auditHostMeta").textContent = `IP: ${data.host.ip_address} | Host: ${data.host.hostname}`;
  document.getElementById("auditTimestamp").textContent = `${data.audit_id} • ${data.timestamp}`;
  document.getElementById("findingsCountChip").textContent = isAr
    ? `${data.total_checks} فحص مكتمل (${data.passed_checks} ناجح)`
    : `${data.total_checks} Checks Audited (${data.passed_checks} Passed)`;

  // KPI 1: Firewall
  const fw = data.summary.firewall;
  const fwActive = fw.status === "active";
  document.getElementById("kpiFwVal").textContent = fwActive
    ? isAr ? "مفعّل بالكامل" : "Active"
    : isAr ? "يحتاج مراجعة" : "Partial / Off";
  document.getElementById("kpiFwVal").className = `kpi-val ${fwActive ? "emerald" : "crimson"}`;
  document.getElementById("kpiFwSub").textContent = `${fw.active_count}/${fw.total} Profiles Active`;
  document.getElementById("kpiFwDot").className = `status-dot ${fwActive ? "" : "red"}`;

  // KPI 2: Defender
  const av = data.summary.defender;
  const avOk = av.status === "protected";
  document.getElementById("kpiAvVal").textContent = avOk
    ? isAr ? "محمي بالكامل" : "Protected"
    : isAr ? "معرّض للخطر" : "At Risk";
  document.getElementById("kpiAvVal").className = `kpi-val ${avOk ? "emerald" : "crimson"}`;
  document.getElementById("kpiAvSub").textContent = av.product || "Windows Defender";
  document.getElementById("kpiAvDot").className = `status-dot ${avOk ? "" : "red"}`;

  // KPI 3: Open Ports
  const pts = data.summary.ports;
  const flagged = pts.flagged_count || 0;
  document.getElementById("kpiPortsVal").textContent = isAr
    ? `${flagged} منافذ حساسة`
    : `${flagged} Flagged`;
  document.getElementById("kpiPortsVal").className = `kpi-val ${flagged === 0 ? "emerald" : "amber"}`;
  document.getElementById("kpiPortsSub").textContent = isAr
    ? `${pts.total_listening} منفذ يستمع إجمالاً`
    : `${pts.total_listening} total listening ports`;
  document.getElementById("kpiPortsDot").className = `status-dot ${flagged === 0 ? "" : "amber"}`;

  // KPI 4: Password Policy
  const pwd = data.summary.password_policy;
  document.getElementById("kpiPwdVal").textContent = pwd.passed
    ? isAr ? "متوافق وآمن" : "Compliant"
    : isAr ? "يحتاج تقوية" : "Needs Review";
  document.getElementById("kpiPwdVal").className = `kpi-val ${pwd.passed ? "emerald" : "crimson"}`;
  document.getElementById("kpiPwdSub").textContent = isAr
    ? `أقل طول: ${pwd.min_length} أحرف`
    : `Min Length: ${pwd.min_length} chars`;
  document.getElementById("kpiPwdDot").className = `status-dot ${pwd.passed ? "" : "red"}`;

  // Findings Table
  const tbody = document.getElementById("auditFindingsBody");
  tbody.innerHTML = data.findings
    .map(
      (f, idx) => `<tr>
      <td>
        <strong>${escapeHtml(isAr ? f.name_ar : f.name_en)}</strong>
        <div class="muted small">${escapeHtml(f.cis)}</div>
      </td>
      <td>${escapeHtml(isAr ? f.category_ar : f.category_en)}</td>
      <td><span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
      <td>${escapeHtml(isAr ? f.status_ar : f.status_en)}</td>
      <td><button class="fix-btn" onclick="openFixModal(${idx})">${escapeHtml(t("btn_view_fix"))}</button></td>
    </tr>`
    )
    .join("");
}

function openFixModal(idx) {
  if (!latestAudit || !latestAudit.findings[idx]) return;
  const f = latestAudit.findings[idx];
  const isAr = currentLang === "ar";
  activeModalFixCmd = f.fix_command;

  document.getElementById("modalCisTag").textContent = f.cis;
  document.getElementById("modalTitle").textContent = isAr ? f.name_ar : f.name_en;
  document.getElementById("modalDesc").textContent = isAr ? f.description_ar : f.description_en;
  document.getElementById("modalFixCmd").textContent = f.fix_command;
  document.getElementById("fixModal").classList.remove("hidden");
}

function closeFixModal() {
  document.getElementById("fixModal").classList.add("hidden");
}

async function copyFixCommand() {
  try {
    await navigator.clipboard.writeText(activeModalFixCmd);
    const btn = document.querySelector("#fixModal .btn-cyan");
    const old = btn.textContent;
    btn.textContent = t("copied_cmd");
    setTimeout(() => (btn.textContent = old), 1400);
  } catch (e) {
    console.error(e);
  }
}

/* ==================== REPORTS & OFFICIAL PDF PRINT ==================== */
function renderReportsHistory() {
  const tbody = document.getElementById("reportsHistoryBody");
  if (!auditHistory.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${escapeHtml(t("no_reports_yet"))}</td></tr>`;
    return;
  }
  tbody.innerHTML = auditHistory
    .map(
      (item, idx) => `<tr>
      <td><code>${escapeHtml(item.audit_id)}</code></td>
      <td>${escapeHtml(item.timestamp)}</td>
      <td>${escapeHtml(item.host.hostname)} (${escapeHtml(item.host.ip_address)})</td>
      <td><strong>${item.score}/100</strong> <span class="chip cyan">${escapeHtml(item.grade)}</span></td>
      <td>
        <button class="fix-btn" onclick="loadHistoryReport(${idx})">${currentLang === "ar" ? "عرض وطباعة PDF" : "Load & Print PDF"}</button>
      </td>
    </tr>`
    )
    .join("");
}

function loadHistoryReport(idx) {
  if (!auditHistory[idx]) return;
  latestAudit = auditHistory[idx];
  renderAuditResult(latestAudit);
  exportPrintableReport();
}

function exportPrintableReport() {
  if (!latestAudit) {
    alert(currentLang === "ar" ? "يرجى تشغيل فحص النظام أولاً قبل تصدير التقرير." : "Please run a system audit first before exporting a report.");
    return;
  }
  const isAr = currentLang === "ar";
  const college = isAr ? appConfig.college_ar : appConfig.college_en;
  const dept = isAr ? appConfig.department_ar : appConfig.department_en;
  const student = isAr ? appConfig.student_ar : appConfig.student_en;
  const stage = isAr ? appConfig.stage_ar : appConfig.stage_en;

  const rowsHtml = latestAudit.findings
    .map(
      (f) => `<tr>
      <td><strong>${escapeHtml(isAr ? f.name_ar : f.name_en)}</strong><br/><small>${escapeHtml(f.cis)}</small></td>
      <td>${escapeHtml(f.severity)}</td>
      <td>${escapeHtml(isAr ? f.status_ar : f.status_en)}</td>
      <td><span class="print-cmd">${escapeHtml(f.fix_command)}</span></td>
    </tr>`
    )
    .join("");

  document.getElementById("printableReport").innerHTML = `
    <div class="print-header">
      <div>
        <h1 style="margin:0;font-size:20px;">${escapeHtml(college)}</h1>
        <p style="margin:4px 0 0;font-size:13px;color:#334155;">${escapeHtml(dept)}</p>
        <p style="margin:4px 0 0;font-size:12px;color:#0369a1;"><strong>CyberShield Lab &amp; Auditor</strong> — ${isAr ? "تقرير التدقيق الأمني الرسمي للجهاز" : "Official Workstation Security Audit Report"}</p>
      </div>
      <div style="text-align:end;font-size:12px;">
        <div><strong>${isAr ? "رقم التقرير:" : "Report ID:"}</strong> ${escapeHtml(latestAudit.audit_id)}</div>
        <div><strong>${isAr ? "التاريخ:" : "Date:"}</strong> ${escapeHtml(latestAudit.timestamp)}</div>
        <div><strong>${isAr ? "إعداد المبادرة:" : "Prepared by:"}</strong> ${escapeHtml(student)} (${escapeHtml(stage)})</div>
      </div>
    </div>

    <div class="print-score-box">
      <div><strong>${isAr ? "التقييم الأمني:" : "Security Score:"}</strong> <span style="font-size:20px;color:#0891b2;">${latestAudit.score} / 100 (${escapeHtml(latestAudit.grade)})</span></div>
      <div><strong>${isAr ? "الجهاز:" : "Host:"}</strong> ${escapeHtml(latestAudit.host.hostname)} (${escapeHtml(latestAudit.host.ip_address)})</div>
      <div><strong>${isAr ? "النظام:" : "OS:"}</strong> ${escapeHtml(latestAudit.host.os_name)}</div>
    </div>

    <table class="print-table">
      <thead>
        <tr>
          <th>${isAr ? "الفحص والمعيار (CIS)" : "Security Check (CIS)"}</th>
          <th>${isAr ? "الخطورة" : "Severity"}</th>
          <th>${isAr ? "الحالة الحالية" : "Current Status"}</th>
          <th>${isAr ? "أمر الإصلاح (PowerShell)" : "Remediation Command"}</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  `;

  window.print();
}

/* ==================== SETTINGS ==================== */
function populateSettingsForm() {
  document.getElementById("cfgCollegeEn").value = appConfig.college_en || "";
  document.getElementById("cfgCollegeAr").value = appConfig.college_ar || "";
  document.getElementById("cfgDeptEn").value = appConfig.department_en || "";
  document.getElementById("cfgDeptAr").value = appConfig.department_ar || "";
  document.getElementById("cfgStudentEn").value = appConfig.student_en || "";
  document.getElementById("cfgStudentAr").value = appConfig.student_ar || "";
  document.getElementById("cfgStageEn").value = appConfig.stage_en || "";
  document.getElementById("cfgStageAr").value = appConfig.stage_ar || "";
}

function bindSettingsForm() {
  document.getElementById("settingsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      college_en: document.getElementById("cfgCollegeEn").value,
      college_ar: document.getElementById("cfgCollegeAr").value,
      department_en: document.getElementById("cfgDeptEn").value,
      department_ar: document.getElementById("cfgDeptAr").value,
      student_en: document.getElementById("cfgStudentEn").value,
      student_ar: document.getElementById("cfgStudentAr").value,
      stage_en: document.getElementById("cfgStageEn").value,
      stage_ar: document.getElementById("cfgStageAr").value,
    };
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    appConfig = await res.json();
    renderBranding();
    const msg = document.getElementById("settingsSaveMsg");
    msg.textContent = t("saved_ok");
    setTimeout(() => (msg.textContent = ""), 2500);
  });
}

function downloadHardeningScript() {
  if (!latestAudit) {
    alert(currentLang === "ar" ? "يرجى تشغيل التدقيق الأمني أولاً." : "Please run a system audit first.");
    return;
  }
  window.location.href = "/api/audit/hardening-script";
}

/* ==================== LIVE CYBER TOOLKIT ==================== */
function bindToolkitControls() {
  document.querySelectorAll(".toolkit-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const tool = tab.dataset.tool;
      document.querySelectorAll(".toolkit-tab").forEach((t) => t.classList.toggle("active", t.dataset.tool === tool));
      document.querySelectorAll(".tool-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tool-panel-${tool}`));
    });
  });

  const pwdInput = document.getElementById("pwdTestInput");
  if (pwdInput) {
    pwdInput.addEventListener("input", () => runCryptoPassword());
  }
}

async function loadLiveNetworkSnapshot() {
  const btn = document.getElementById("btnRefreshNet");
  const badge = document.getElementById("arpGuardBadge");
  if (btn) btn.disabled = true;
  if (badge) badge.textContent = currentLang === "ar" ? "جاري القراءة..." : "Inspecting OS...";

  try {
    const res = await fetch("/api/net/snapshot");
    const data = await res.json();
    window._netSnapshotLoaded = true;

    // Network Adapters
    const ifaceRow = document.getElementById("netInterfacesRow");
    if (data.interfaces && data.interfaces.length > 0) {
      window._detectedLocalIp = data.interfaces[0].IPv4 || "127.0.0.1";
      window._detectedGateway = data.interfaces[0].Gateway && data.interfaces[0].Gateway !== "N/A" ? data.interfaces[0].Gateway : "192.168.1.1";
      ifaceRow.innerHTML = data.interfaces
        .map(
          (i) => `<div class="iface-tile">
          <strong class="cyan">${escapeHtml(i.InterfaceAlias)}</strong>
          <span>IPv4: <b>${escapeHtml(i.IPv4)}</b></span>
          <span class="muted">Gateway: ${escapeHtml(i.Gateway)} | DNS: ${escapeHtml(i.DNS || "Auto")}</span>
        </div>`
        )
        .join("");
    }

    // ARP Spoofing Guard
    const alertBox = document.getElementById("arpAlertBox");
    alertBox.classList.remove("hidden");
    if (data.arp_alerts && data.arp_alerts.length > 0) {
      badge.textContent = currentLang === "ar" ? "تنبيه ARP مكرر!" : "ARP ANOMALY DETECTED";
      badge.className = "chip crimson";
      alertBox.className = "result-banner danger";
      alertBox.textContent = data.arp_alerts.map((a) => (currentLang === "ar" ? a.message_ar : a.message_en)).join(" | ");
    } else {
      badge.textContent = currentLang === "ar" ? "جدول ARP سليم (لا يوجد انتحال)" : "ARP Table Clean (No Spoofing)";
      badge.className = "chip emerald";
      alertBox.className = "result-banner safe";
      alertBox.textContent =
        currentLang === "ar"
          ? `تم فحص ${data.arp_entries.length} سجل ARP حقيقي على الشبكة المحلية — لا توجد عناوين MAC مكررة أو مؤشرات هجوم ARP Spoofing.`
          : `Inspected ${data.arp_entries.length} real LAN ARP entries — Zero duplicate MAC mappings or ARP Spoofing indicators detected.`;
    }

    // Live TCP Connections
    document.getElementById("connCountChip").textContent = `${data.established_count} Est. / ${data.listening_count} Listen`;
    const connBody = document.getElementById("liveConnBody");
    connBody.innerHTML = data.connections
      .map(
        (c) => `<tr>
        <td><strong>${escapeHtml(c.process)}</strong> <span class="muted small">(${c.pid})</span></td>
        <td><code>${escapeHtml(c.local)}</code></td>
        <td><code>${escapeHtml(c.remote)}</code></td>
        <td><span class="sev-badge ${c.flagged ? "sev-High" : c.state === "Established" ? "sev-Pass" : "sev-Low"}">${escapeHtml(c.state)}</span></td>
      </tr>`
      )
      .join("");

    // Live ARP Table
    document.getElementById("arpCountChip").textContent = `${data.arp_entries.length} Entries`;
    const arpBody = document.getElementById("liveArpBody");
    arpBody.innerHTML = data.arp_entries
      .map(
        (a) => `<tr>
        <td><code>${escapeHtml(a.ip)}</code></td>
        <td><code>${escapeHtml(a.mac)}</code></td>
        <td><span class="chip">${escapeHtml(a.type)}</span></td>
      </tr>`
      )
      .join("");
  } catch (e) {
    console.error(e);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function setScanTarget(ip) {
  document.getElementById("scanTargetIp").value = ip;
}

async function runRealPortScan() {
  const target = document.getElementById("scanTargetIp").value.trim();
  const btn = document.getElementById("btnStartRealScan");
  const banner = document.getElementById("scanSummaryBanner");
  btn.disabled = true;
  btn.textContent = currentLang === "ar" ? "جاري الفحص..." : "Scanning...";

  try {
    const res = await fetch("/api/net/portscan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();
    banner.classList.remove("hidden");
    if (!data.ok) {
      banner.className = "result-banner danger";
      banner.textContent = data.error;
      return;
    }

    banner.className = "result-banner safe";
    banner.textContent =
      currentLang === "ar"
        ? `اكتمل فحص ${data.scanned_count} منفذ على ${data.target} خلال ${data.duration_ms}ms — تم العثور على ${data.open_count} منفذ مفتوح.`
        : `Scanned ${data.scanned_count} TCP ports on ${data.target} in ${data.duration_ms}ms — Found ${data.open_count} OPEN port(s).`;

    const tbody = document.getElementById("realScanBody");
    tbody.innerHTML = data.results
      .map(
        (r) => `<tr>
        <td><strong>:${r.port}</strong></td>
        <td>${escapeHtml(r.service)}</td>
        <td><span class="sev-badge ${r.state === "OPEN" ? "sev-Low" : "sev-Pass"}">${escapeHtml(r.state)}</span></td>
        <td>${r.latency_ms} ms</td>
        <td><code class="small">${escapeHtml(r.banner || "—")}</code></td>
        <td><span class="sev-badge sev-${escapeHtml(r.risk === "Info" ? "Low" : r.risk)}">${escapeHtml(r.risk)}</span></td>
      </tr>`
      )
      .join("");
  } finally {
    btn.disabled = false;
    btn.textContent = t("btn_run_scan");
  }
}

function setTlsDomain(domain) {
  document.getElementById("tlsDomainInput").value = domain;
  runTlsInspection();
}

async function runTlsInspection() {
  const domain = document.getElementById("tlsDomainInput").value.trim();
  const btn = document.getElementById("btnInspectTls");
  const errBanner = document.getElementById("tlsErrorBanner");
  const area = document.getElementById("tlsResultArea");

  btn.disabled = true;
  btn.textContent = currentLang === "ar" ? "جاري الفحص..." : "Inspecting...";
  errBanner.classList.add("hidden");

  try {
    const res = await fetch("/api/net/tls", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain }),
    });
    const data = await res.json();
    if (!data.ok) {
      errBanner.textContent = data.error;
      errBanner.classList.remove("hidden");
      area.classList.add("hidden");
      return;
    }

    area.classList.remove("hidden");
    document.getElementById("tlsProtoChip").textContent = `${data.tls.protocol} (${data.tls.cipher_bits}-bit)`;
    document.getElementById("tlsGradeChip").textContent = `Grade ${data.header_grade} (${data.header_score}/100)`;

    const metaRows = [
      ["Target Domain", data.host],
      ["TLS Protocol", data.tls.protocol],
      ["Cipher Suite", data.tls.cipher_suite],
      ["Certificate CN", data.tls.common_name],
      ["Issuer CA", data.tls.issuer_org],
      ["Expires On", `${data.tls.expires_on} (${data.tls.days_remaining} days left)`],
      ["HTTP Status / Server", `HTTP ${data.http_status} | ${data.server_header}`],
    ];
    document.getElementById("tlsMetaGrid").innerHTML = metaRows
      .map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
      .join("");

    document.getElementById("tlsHeadersBody").innerHTML = data.headers
      .map(
        (h) => `<tr>
        <td><strong>${escapeHtml(h.header)}</strong></td>
        <td><span class="sev-badge ${h.present ? "sev-Pass" : "sev-High"}">${h.present ? "Present" : "Missing"}</span></td>
        <td class="small muted">${escapeHtml(h.present ? h.value : h.description)}</td>
      </tr>`
      )
      .join("");
  } finally {
    btn.disabled = false;
    btn.textContent = t("btn_inspect_tls");
  }
}

async function runCryptoHash() {
  const text = document.getElementById("hashInputText").value;
  const expected_hash = document.getElementById("hashExpectedInput").value;
  const res = await fetch("/api/net/crypto", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "hash", text, expected_hash }),
  });
  const data = await res.json();
  document.getElementById("hashOutputBox").textContent =
    `MD5    : ${data.hashes.md5}\n` +
    `SHA-1  : ${data.hashes.sha1}\n` +
    `SHA-256: ${data.hashes.sha256}\n` +
    `SHA-512: ${data.hashes.sha512}`;

  const banner = document.getElementById("hashIntegrityBanner");
  if (data.integrity_checked) {
    banner.classList.remove("hidden");
    if (data.integrity_match) {
      banner.className = "result-banner safe";
      banner.textContent = `INTEGRITY VERIFIED: Exact match with ${data.integrity_match} digest!`;
    } else {
      banner.className = "result-banner danger";
      banner.textContent = "INTEGRITY MISMATCH: Data has been altered or hash does not match!";
    }
  } else {
    banner.classList.add("hidden");
  }
}

function testPwdPreset(val) {
  document.getElementById("pwdTestInput").value = val;
  runCryptoPassword();
}

async function runCryptoPassword() {
  const password = document.getElementById("pwdTestInput").value;
  const res = await fetch("/api/net/crypto", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "password", password }),
  });
  const data = await res.json();
  const chip = document.getElementById("pwdRatingChip");
  chip.textContent = `${data.rating} (${data.entropy_bits} bits)`;
  chip.className = `chip ${data.rating.includes("Strong") ? "emerald" : data.rating === "Moderate" ? "cyan" : "crimson"}`;

  document.getElementById("pwdMetricsBox").innerHTML = [
    ["Length / Charset Pool", `${data.length} chars / ${data.pool_size} symbols`],
    ["Shannon Pool Entropy", `${data.entropy_bits} bits`],
    ["Est. Offline GPU Crack Time", data.crack_time_gpu],
  ]
    .map(([k, v]) => `<div class="kv-row"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
    .join("");

  const wBox = document.getElementById("pwdWeaknessList");
  wBox.innerHTML = data.weaknesses.length
    ? data.weaknesses.map((w) => `• ${escapeHtml(w)}`).join("<br/>")
    : `<span class="emerald">✔ Meets NIST / CIS strong password guidelines.</span>`;
}

function loadSampleJwt() {
  // Sample educational JWT with alg: none & expired exp claim
  const h = btoa(JSON.stringify({ alg: "none", typ: "JWT" })).replace(/=+$/, "");
  const p = btoa(
    JSON.stringify({
      sub: "mohammed",
      role: "demo_user",
      project: "CyberShield Lab & Auditor",
      exp: 1700000000,
    })
  ).replace(/=+$/, "");
  document.getElementById("jwtInput").value = `${h}.${p}.`;
  runJwtDecode();
}

async function runJwtDecode() {
  const token = document.getElementById("jwtInput").value.trim();
  const res = await fetch("/api/net/crypto", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "jwt", token }),
  });
  const data = await res.json();
  const warn = document.getElementById("jwtWarnBanner");
  warn.classList.remove("hidden");
  if (!data.ok) {
    warn.className = "result-banner danger";
    warn.textContent = data.error;
    return;
  }
  document.getElementById("jwtHeaderOut").textContent = JSON.stringify(data.header, null, 2);
  document.getElementById("jwtPayloadOut").textContent = JSON.stringify(data.payload, null, 2);

  if (data.warnings && data.warnings.length > 0) {
    warn.className = "result-banner danger";
    warn.textContent = data.warnings.join(" | ");
  } else {
    warn.className = "result-banner safe";
    warn.textContent = "JWT structure decoded cleanly with valid signature segment and expiration claim.";
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
