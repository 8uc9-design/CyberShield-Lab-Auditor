/* CyberShield Lab & Auditor — topology + traffic monitor (v3.1 "Obsidian" renderer).
 * HiDPI-aware, ResizeObserver-driven, delta-time animation, Bezier links, RTL mirroring, dark/light themes.
 * Public API: window.LabCanvas (see bottom of file). No dependencies. */
(function () {
  "use strict";

  const W = 860, H = 340; // logical topology space
  const PALETTES = {
    dark: {
      c: { cyan: "#5aa9ff", green: "#3ecf8e", red: "#f2555a", amber: "#f5a524", violet: "#a594ff", pink: "#f472b6", gray: "#6f6f7a", accent: "#7c86ff" },
      ui: { dot: "rgba(255,255,255,0.075)", vignette: "rgba(124,134,255,0.07)", link: "rgba(255,255,255,0.13)", flow: "rgba(124,134,255,0.55)",
        nodeTop: "#1e1e25", nodeBot: "#121216", nodeEdge: "rgba(255,255,255,0.10)", nodeHi: "rgba(255,255,255,0.09)",
        pill: "rgba(17,17,21,0.92)", pillEdge: "rgba(255,255,255,0.10)", text: "#f2f2f4", text2: "#a3a3ad", text3: "#6f6f7a",
        grid: "rgba(255,255,255,0.06)", core: "#ffffff", glow: 0.42, blend: "lighter" },
    },
    light: {
      c: { cyan: "#2563eb", green: "#0e9f6e", red: "#dc2c3c", amber: "#c27803", violet: "#7c3aed", pink: "#db2777", gray: "#8b8b96", accent: "#4f46e5" },
      ui: { dot: "rgba(10,10,20,0.10)", vignette: "rgba(79,70,229,0.05)", link: "rgba(10,10,20,0.16)", flow: "rgba(79,70,229,0.55)",
        nodeTop: "#ffffff", nodeBot: "#f6f6f9", nodeEdge: "rgba(10,10,20,0.12)", nodeHi: "rgba(255,255,255,1)",
        pill: "rgba(255,255,255,0.95)", pillEdge: "rgba(10,10,20,0.11)", text: "#0b0b10", text2: "#54545f", text3: "#8b8b96",
        grid: "rgba(10,10,20,0.07)", core: "#ffffff", glow: 0.22, blend: "source-over" },
    },
  };
  const COLORS = Object.assign({}, PALETTES.dark.c);
  let UI = PALETTES.dark.ui;
  const FONT = '"Inter", "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif';
  const FONT_AR = '"IBM Plex Sans Arabic", "Noto Sans Arabic", "Dubai", "Segoe UI", Tahoma, sans-serif';
  const MONO = '"JetBrains Mono", "Cascadia Code", Consolas, Menlo, monospace';
  const isAr = (s) => /[\u0600-\u06FF]/.test(s);

  const ICONS = {
    user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c0-4.4 3.6-7.5 8-7.5s8 3.1 8 7.5",
    users: "M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M16 4.2a3.4 3.4 0 010 6.6M18 14.3c2.2.7 3.5 2.8 3.5 5.7",
    skull: "M12 3a8 8 0 00-8 8c0 2.6 1.3 4.4 3 5.5V20h10v-3.5c1.7-1.1 3-2.9 3-5.5a8 8 0 00-8-8zM8.5 11a1.5 1.5 0 103 0 1.5 1.5 0 00-3 0zM12.5 11a1.5 1.5 0 103 0 1.5 1.5 0 00-3 0zM10 20v-2.5M14 20v-2.5",
    shield: "M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3zM9 12l2 2 4-4",
    shieldOff: "M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3zM9 9l6 6M15 9l-6 6",
    server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01M12 7h4M12 17h4",
    db: "M4 5c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
    switch: "M3 8h18v8H3zM7 12h.01M11 12h.01M15 12h.01M7 8V5M17 8V5M7 16v3M17 16v3",
    globe: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18",
    browser: "M3 5h18v14H3zM3 9h18M6 7h.01M8.5 7h.01",
    radar: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7a5 5 0 100 10 5 5 0 000-10zM12 12l6-6",
    lock: "M5 11h14v10H5zM8 11V7a4 4 0 018 0v4",
    mail: "M3 6h18v12H3zM3 7l9 6 9-6",
  };
  const PATHS = {};
  for (const k in ICONS) PATHS[k] = new Path2D(ICONS[k]);

  const L = (en, ar) => ({ en, ar });

  /* ---------------------------------------------------------------- state */
  const S = {
    lab: "ddos",
    lang: "en",
    theme: "dark",
    def: { main: true, encode: false, csp: false },
    attacking: false,
    idsBanned: false,
    nodes: {},
    edges: [],
    packets: [],
    sparks: [],
    rings: [],
    flashes: {}, // nodeKey -> {color, t}
    emit: { bot: 0, user: 0 },
    time: 0,
    // DDoS model
    sla: 99.9, backlog: 2, inbound: 2.4, dropped: 0,
    sampleT: 0,
    incoming: new Array(61).fill(2.4),
    blocked: new Array(61).fill(0.1),
    allowed: new Array(61).fill(2.3),
    statsCb: null, statsT: 0,
    reduced: window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  };

  let topo, tctx, chart, cctx, dpr = 1, tw = W, th = H, cw = 600, ch = 210;
  const sprites = {};

  function glowSprite(color, r) {
    const key = color + r;
    if (sprites[key]) return sprites[key];
    const size = r * 2;
    const c = document.createElement("canvas");
    c.width = c.height = Math.ceil(size * 2);
    const g = c.getContext("2d");
    const grad = g.createRadialGradient(size, size, 0, size, size, size);
    grad.addColorStop(0, color + "ee");
    grad.addColorStop(0.2, color + "99");
    grad.addColorStop(0.5, color + "2a");
    grad.addColorStop(1, color + "00");
    g.fillStyle = grad;
    g.fillRect(0, 0, c.width, c.height);
    sprites[key] = c;
    return c;
  }

  function rrect(ctx, x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  /* ---------------------------------------------------------------- node layouts per lab */
  function nodeDefs() {
    const d = S.def;
    const atk = S.attacking;
    switch (S.lab) {
      case "ddos":
        return {
          nodes: {
            users: { x: 120, y: 84, icon: "users", color: COLORS.green, label: L("Students", "الطلاب"), sub: L("420 req/s", "420 طلب/ث") },
            bot: { x: 120, y: 228, icon: "skull", color: COLORS.red, label: L("Botnet", "شبكة روبوتات"), sub: atk ? L("12.4 Gbps SYN", "SYN ‎12.4 Gbps") : L("Idle", "خامل") },
            fw: { x: 430, y: 156, icon: d.main ? "shield" : "shieldOff", color: d.main ? COLORS.cyan : COLORS.gray, label: L("Edge firewall", "جدار الحافة"), sub: d.main ? L("SYN cookies · rate limit", "SYN Cookies · تحديد المعدّل") : L("Bypassed", "متجاوَز") },
            srv: { x: 740, y: 156, icon: "server", color: S.sla < 80 ? COLORS.red : S.sla < 95 ? COLORS.amber : COLORS.green, label: L("Academic portal", "البوابة الأكاديمية"), sub: L(`SLA ${S.sla.toFixed(1)}%`, `الخدمة ${S.sla.toFixed(1)}%`) },
          },
          edges: [["users", "fw"], ["bot", "fw"], ["fw", "srv"]],
        };
      case "sqli":
        return {
          nodes: {
            web: { x: 120, y: 150, icon: "browser", color: COLORS.amber, label: L("Attacker browser", "متصفح المهاجم"), sub: L("/portal/login", "/portal/login") },
            waf: { x: 430, y: 150, icon: d.main ? "shield" : "shieldOff", color: d.main ? COLORS.cyan : COLORS.gray, label: L("WAF + auth server", "WAF + خادم المصادقة"), sub: d.main ? L("Prepared statements", "استعلامات مُهيّأة") : L("String concatenation", "دمج النصوص") },
            db: { x: 740, y: 150, icon: "db", color: COLORS.violet, label: L("SQLite: users", "SQLite: المستخدمون"), sub: L("5 accounts", "5 حسابات") },
          },
          edges: [["web", "waf"], ["waf", "db"]],
        };
      case "mitm":
        return {
          nodes: {
            victim: { x: 120, y: 92, icon: "user", color: COLORS.green, label: L("Student PC", "حاسوب الطالب"), sub: L("192.168.10.25", "192.168.10.25") },
            sw: { x: 430, y: 92, icon: "switch", color: d.main ? COLORS.cyan : COLORS.gray, label: L("Access switch", "محوّل الوصول"), sub: d.main ? L("DAI enabled", "DAI مفعّل") : L("No ARP inspection", "بلا فحص ARP") },
            gw: { x: 740, y: 92, icon: "globe", color: COLORS.cyan, label: L("Gateway", "البوابة"), sub: L("192.168.10.1", "192.168.10.1") },
            atk: { x: 430, y: 236, icon: "skull", color: COLORS.red, label: L("Attacker", "المهاجم"), sub: L("192.168.10.66", "192.168.10.66") },
          },
          edges: [["victim", "sw"], ["sw", "gw"], ["sw", "atk"]],
        };
      case "portscan":
        return {
          nodes: {
            scanner: { x: 120, y: 150, icon: "radar", color: S.idsBanned ? COLORS.gray : COLORS.red, label: L("Scanner", "الماسح"), sub: S.idsBanned ? L("BANNED", "محظور") : L("10.10.99.44", "10.10.99.44") },
            ips: { x: 430, y: 150, icon: d.main ? "shield" : "shieldOff", color: d.main ? COLORS.cyan : COLORS.gray, label: L("Firewall + IPS", "جدار ناري + IPS"), sub: d.main ? L("Default deny", "رفض افتراضي") : L("Allow all", "سماح للجميع") },
            target: { x: 740, y: 150, icon: "server", color: COLORS.violet, label: L("Lab server", "خادم المختبر"), sub: L("10.10.20.15", "10.10.20.15") },
          },
          edges: [["scanner", "ips"], ["ips", "target"]],
        };
      case "xss":
      default: {
        const shielded = d.encode || d.csp;
        return {
          nodes: {
            atk: { x: 120, y: 80, icon: "skull", color: COLORS.red, label: L("Attacker", "المهاجم"), sub: L("evil.example", "evil.example") },
            victim: { x: 430, y: 226, icon: "browser", color: shielded ? COLORS.green : COLORS.amber, label: L("Victim browser", "متصفح الضحية"), sub: d.csp ? L("CSP enforced", "CSP مُطبّقة") : L("No CSP", "بلا CSP") },
            srv: { x: 740, y: 80, icon: "server", color: d.encode ? COLORS.cyan : COLORS.violet, label: L("Library server", "خادم المكتبة"), sub: d.encode ? L("html.escape()", "html.escape()") : L("Raw reflection", "انعكاس خام") },
          },
          edges: [["atk", "victim"], ["victim", "srv"], ["atk", "srv", true]],
        };
      }
    }
  }

  function refreshNodes() {
    const def = nodeDefs();
    S.nodes = def.nodes;
    S.edges = def.edges;
  }

  const mx = (x) => (S.lang === "ar" ? W - x : x); // mirror for RTL
  function pos(key) {
    const n = S.nodes[key];
    return n ? { x: mx(n.x), y: n.y } : { x: W / 2, y: H / 2 };
  }

  /* ---------------------------------------------------------------- Bezier geometry
   * Every link is a horizontal-tangent cubic: c1=(mid,a.y), c2=(mid,b.y). The curve is symmetric, so a
   * packet travelling b→a follows exactly the same path as a→b. */
  function curve(a, b) {
    const m = (a.x + b.x) / 2;
    return [a.x, a.y, m, a.y, m, b.y, b.x, b.y];
  }
  function bez(c, t) {
    const u = 1 - t;
    const x = u * u * u * c[0] + 3 * u * u * t * c[2] + 3 * u * t * t * c[4] + t * t * t * c[6];
    const y = u * u * u * c[1] + 3 * u * u * t * c[3] + 3 * u * t * t * c[5] + t * t * t * c[7];
    const dx = 3 * u * u * (c[2] - c[0]) + 6 * u * t * (c[4] - c[2]) + 3 * t * t * (c[6] - c[4]);
    const dy = 3 * u * u * (c[3] - c[1]) + 6 * u * t * (c[5] - c[3]) + 3 * t * t * (c[7] - c[5]);
    return [x, y, dx, dy];
  }
  function curveLen(c) {
    const chord = Math.hypot(c[6] - c[0], c[7] - c[1]);
    const net = Math.hypot(c[2] - c[0], c[3] - c[1]) + Math.hypot(c[4] - c[2], c[5] - c[3]) + Math.hypot(c[6] - c[4], c[7] - c[5]);
    return (chord + net) / 2 || 1;
  }
  function strokeCurve(ctx, c) {
    ctx.beginPath();
    ctx.moveTo(c[0], c[1]);
    ctx.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]);
    ctx.stroke();
  }

  /* ---------------------------------------------------------------- packets */
  function send(route, opts = {}) {
    if (!route.every((k) => S.nodes[k])) return;
    if (S.packets.length > 420) S.packets.splice(0, S.packets.length - 420);
    S.packets.push({
      route, seg: 0, t: 0,
      speed: opts.speed || 340,
      color: opts.color || COLORS.cyan,
      size: opts.size || 3.2,
      blockAt: opts.blockAt == null ? -1 : opts.blockAt, // index in route where the packet dies
      jitter: (Math.random() - 0.5) * (opts.spread == null ? 12 : opts.spread),
      done: opts.done || null,
      trail: opts.trail !== false,
    });
  }

  function spark(x, y, color, n = 9) {
    if (S.sparks.length > 300) return;
    for (let i = 0; i < n; i++) {
      const a = Math.random() * Math.PI * 2;
      const v = 40 + Math.random() * 110;
      S.sparks.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, life: 0.45 + Math.random() * 0.3, age: 0, color });
    }
  }
  function ring(key, color, max = 64) {
    const p = pos(key);
    S.rings.push({ x: p.x, y: p.y, r: 30, max, color, age: 0, life: 0.95 });
  }
  function flash(key, color, dur = 0.9) { S.flashes[key] = { color, t: dur, dur }; }

  function updatePackets(dt) {
    for (let i = S.packets.length - 1; i >= 0; i--) {
      const p = S.packets[i];
      const len = curveLen(curve(pos(p.route[p.seg]), pos(p.route[p.seg + 1])));
      p.t += (p.speed * dt) / len;
      if (p.t >= 1) {
        p.seg++;
        p.t = 0;
        if (p.seg === p.blockAt) {
          const q = pos(p.route[p.seg]);
          spark(q.x, q.y, p.color, 7);
          S.packets.splice(i, 1);
          continue;
        }
        if (p.seg >= p.route.length - 1) {
          if (p.done) p.done();
          S.packets.splice(i, 1);
        }
      }
    }
  }

  /* ---------------------------------------------------------------- DDoS model */
  function updateDdos(dt) {
    if (S.lab !== "ddos") {
      // Recover quietly in the background so a later visit starts healthy.
      S.backlog += (2 - S.backlog) * Math.min(1, dt * 0.8);
      S.sla += (99.9 - S.sla) * Math.min(1, dt * 0.8);
      S.inbound = 2.4;
      return;
    }
    const atk = S.attacking, def = S.def.main;
    let targetBacklog = 2, targetIn = 2.4 + Math.sin(S.time * 1.7) * 0.15;
    if (atk) {
      targetIn = 12.4 + Math.sin(S.time * 3.1) * 0.8;
      targetBacklog = def ? 9 + Math.sin(S.time * 2.3) * 3 : 100;
    }
    const rate = atk && !def ? 0.28 : 1.3;
    S.backlog += (targetBacklog - S.backlog) * Math.min(1, dt * rate);
    S.inbound += (targetIn - S.inbound) * Math.min(1, dt * 2.4);
    const targetSla = S.backlog > 75 ? Math.max(18, 100 - (S.backlog - 60) * 2.0) : S.backlog > 40 ? 99.5 - (S.backlog - 40) * 0.3 : 99.6 + Math.sin(S.time) * 0.2;
    S.sla += (targetSla - S.sla) * Math.min(1, dt * (atk && !def ? 0.9 : 1.6));
    S.sla = Math.max(0, Math.min(99.99, S.sla));
    if (atk && def) S.dropped += Math.round(dt * 48000 * (0.9 + Math.random() * 0.2));

    // emitters
    S.emit.user += dt * 4.5;
    while (S.emit.user >= 1) {
      S.emit.user--;
      const overloaded = S.backlog > 70;
      send(["users", "fw", "srv"], { color: COLORS.green, speed: 300, blockAt: overloaded && Math.random() < 0.7 ? 2 : -1, size: 3 });
    }
    if (atk) {
      S.emit.bot += dt * (S.reduced ? 10 : 34);
      while (S.emit.bot >= 1) {
        S.emit.bot--;
        send(["bot", "fw", "srv"], { color: COLORS.red, speed: 420 + Math.random() * 120, blockAt: def ? (Math.random() < 0.94 ? 1 : -1) : -1, size: 2.6, spread: 22 });
      }
    }

    // chart sampling (1 Hz)
    S.sampleT += dt;
    if (S.sampleT >= 1) {
      S.sampleT -= 1;
      const inc = S.inbound;
      const blk = atk && def ? inc - 2.3 : 0.05 + Math.random() * 0.05;
      const alw = atk && !def ? Math.max(0.3, 2.4 * (S.sla / 100)) : Math.min(inc, 2.3 + Math.random() * 0.15);
      S.incoming.push(inc); S.incoming.shift();
      S.blocked.push(Math.max(0, blk)); S.blocked.shift();
      S.allowed.push(alw); S.allowed.shift();
    }
  }

  /* ---------------------------------------------------------------- drawing: topology */
  function drawBackdrop(ctx) {
    // dot-matrix grid in device-independent canvas space, so it stays crisp at any letterbox scale
    ctx.fillStyle = UI.dot;
    const step = 18;
    const r = 0.9;
    for (let x = step / 2; x < tw; x += step) {
      for (let y = step / 2; y < th; y += step) {
        ctx.fillRect(x - r / 2, y - r / 2, r, r);
      }
    }
    const g = ctx.createRadialGradient(tw / 2, th * 0.45, 0, tw / 2, th * 0.45, Math.max(tw, th) * 0.6);
    g.addColorStop(0, UI.vignette);
    g.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, tw, th);
  }

  function drawEdges(ctx) {
    ctx.save();
    ctx.lineCap = "round";
    for (const [a, b, dashed] of S.edges) {
      const c = curve(pos(a), pos(b));
      ctx.strokeStyle = UI.link;
      ctx.lineWidth = 1.25;
      ctx.setLineDash(dashed ? [2, 6] : []);
      strokeCurve(ctx, c);
      if (!dashed && !S.reduced) {
        ctx.strokeStyle = UI.flow;
        ctx.globalAlpha = 0.5;
        ctx.lineWidth = 1.25;
        ctx.setLineDash([1, 15]);
        ctx.lineDashOffset = -S.time * 26;
        strokeCurve(ctx, c);
        ctx.globalAlpha = 1;
      }
    }
    ctx.setLineDash([]);
    ctx.restore();
  }

  const NODE = 56, NR = 16;
  function drawNode(ctx, key, n) {
    const p = pos(key);
    const fl = S.flashes[key];
    const color = fl ? fl.color : n.color;
    const muted = color === COLORS.gray;
    const k = fl ? fl.t / fl.dur : 0;
    const half = NODE / 2;
    const x = p.x - half, y = p.y - half;

    // soft halo
    if (!muted) {
      const g = glowSprite(color, 48);
      const gs = 70 + k * 40 + Math.sin(S.time * 2 + p.x * 0.01) * 3;
      ctx.globalAlpha = UI.glow * (0.65 + k * 0.9);
      ctx.drawImage(g, p.x - gs, p.y - gs, gs * 2, gs * 2);
      ctx.globalAlpha = 1;
    }
    // drop shadow + body
    ctx.save();
    ctx.shadowColor = S.theme === "light" ? "rgba(16,16,40,0.14)" : "rgba(0,0,0,0.55)";
    ctx.shadowBlur = 18;
    ctx.shadowOffsetY = 6;
    rrect(ctx, x, y, NODE, NODE, NR);
    const body = ctx.createLinearGradient(0, y, 0, y + NODE);
    body.addColorStop(0, UI.nodeTop);
    body.addColorStop(1, UI.nodeBot);
    ctx.fillStyle = body;
    ctx.fill();
    ctx.restore();
    // tinted inner wash
    rrect(ctx, x, y, NODE, NODE, NR);
    const wash = ctx.createLinearGradient(0, y, 0, y + NODE);
    wash.addColorStop(0, color + (muted ? "00" : "1f"));
    wash.addColorStop(1, color + "05");
    ctx.fillStyle = wash;
    ctx.fill();
    // hairline border (colour-tinted) + top-edge light reflection
    rrect(ctx, x + 0.5, y + 0.5, NODE - 1, NODE - 1, NR - 0.5);
    ctx.lineWidth = 1;
    ctx.strokeStyle = fl ? color : muted ? UI.nodeEdge : color + "66";
    ctx.stroke();
    ctx.save();
    rrect(ctx, x + 1.5, y + 1.5, NODE - 3, NODE - 3, NR - 1.5);
    ctx.clip();
    ctx.strokeStyle = UI.nodeHi;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x + NR, y + 2);
    ctx.lineTo(x + NODE - NR, y + 2);
    ctx.stroke();
    ctx.restore();
    // icon
    ctx.save();
    const s = 1.0;
    ctx.translate(p.x - 12 * s, p.y - 12 * s);
    ctx.scale(s, s);
    ctx.strokeStyle = muted ? UI.text3 : color;
    ctx.lineWidth = 1.7;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.stroke(PATHS[n.icon]);
    ctx.restore();
    // status dot (top-end corner)
    const sx = S.lang === "ar" ? x + 7 : x + NODE - 7, sy = y + 7;
    ctx.beginPath(); ctx.arc(sx, sy, 5.5, 0, Math.PI * 2); ctx.fillStyle = UI.nodeTop; ctx.fill();
    ctx.beginPath(); ctx.arc(sx, sy, 3.2, 0, Math.PI * 2); ctx.fillStyle = muted ? UI.text3 : color; ctx.fill();

    drawPill(ctx, p, n, color, muted);
  }

  function drawPill(ctx, p, n, color, muted) {
    const label = n.label[S.lang] || n.label.en;
    const sub = n.sub ? n.sub[S.lang] || n.sub.en : "";
    const lf = `600 12.5px ${isAr(label) ? FONT_AR : FONT}`;
    const sf = isAr(sub) ? `500 11px ${FONT_AR}` : `500 10.5px ${MONO}`;
    ctx.direction = S.lang === "ar" ? "rtl" : "ltr";
    ctx.font = lf;
    const lw = ctx.measureText(label).width;
    ctx.font = sf;
    const sw = sub ? ctx.measureText(sub).width : 0;
    const w = Math.max(lw, sw) + 24;
    const h = sub ? 40 : 26;
    const below = p.y + NODE / 2 + 10;
    const top = below + h > H - 4 ? p.y - NODE / 2 - 10 - h : below;
    let left = p.x - w / 2;
    left = Math.max(4, Math.min(W - 4 - w, left));
    const cx = left + w / 2;
    ctx.save();
    ctx.shadowColor = S.theme === "light" ? "rgba(16,16,40,0.08)" : "rgba(0,0,0,0.4)";
    ctx.shadowBlur = 10;
    ctx.shadowOffsetY = 2;
    rrect(ctx, left, top, w, h, 10);
    ctx.fillStyle = UI.pill;
    ctx.fill();
    ctx.restore();
    rrect(ctx, left + 0.5, top + 0.5, w - 1, h - 1, 9.5);
    ctx.strokeStyle = UI.pillEdge;
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.font = lf;
    ctx.fillStyle = UI.text;
    ctx.fillText(label, cx, top + (sub ? 14 : h / 2 + 0.5));
    if (sub) {
      ctx.font = sf;
      ctx.fillStyle = muted ? UI.text3 : color;
      ctx.fillText(sub, cx, top + 29);
    }
    ctx.textBaseline = "alphabetic";
  }

  function drawPackets(ctx) {
    const light = S.theme === "light";
    for (const p of S.packets) {
      const a = pos(p.route[p.seg]);
      const b = pos(p.route[p.seg + 1]);
      if (!b) continue;
      const c = curve(a, b);
      const at = (t) => {
        const [x, y, dx, dy] = bez(c, t);
        const l = Math.hypot(dx, dy) || 1;
        const j = p.jitter * Math.sin(Math.PI * t);
        return [x - (dy / l) * j, y + (dx / l) * j];
      };
      const [x, y] = at(p.t);
      if (p.trail) {
        const span = 22 / curveLen(c);
        ctx.lineCap = "round";
        let prev = [x, y];
        for (let i = 1; i <= 4; i++) {
          const tt = p.t - span * (i / 4);
          if (tt < 0) break;
          const q = at(tt);
          ctx.globalAlpha = 0.55 * (1 - i / 5);
          ctx.strokeStyle = p.color;
          ctx.lineWidth = p.size * (1 - i / 6);
          ctx.beginPath(); ctx.moveTo(prev[0], prev[1]); ctx.lineTo(q[0], q[1]); ctx.stroke();
          prev = q;
        }
        ctx.globalAlpha = 1;
      }
      const spr = glowSprite(p.color, 12);
      const s = p.size * (light ? 3 : 4);
      ctx.globalAlpha = light ? 0.55 : 0.9;
      ctx.drawImage(spr, x - s, y - s, s * 2, s * 2);
      ctx.globalAlpha = 1;
      ctx.fillStyle = light ? p.color : UI.core;
      ctx.beginPath();
      ctx.arc(x, y, p.size * (light ? 0.62 : 0.48), 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function drawFx(ctx, dt) {
    for (let i = S.sparks.length - 1; i >= 0; i--) {
      const s = S.sparks[i];
      s.age += dt;
      if (s.age >= s.life) { S.sparks.splice(i, 1); continue; }
      s.x += s.vx * dt; s.y += s.vy * dt; s.vx *= 0.92; s.vy *= 0.92;
      ctx.globalAlpha = 1 - s.age / s.life;
      ctx.fillStyle = s.color;
      ctx.beginPath(); ctx.arc(s.x, s.y, 1.3, 0, Math.PI * 2); ctx.fill();
    }
    ctx.globalAlpha = 1;
    for (let i = S.rings.length - 1; i >= 0; i--) {
      const r = S.rings[i];
      r.age += dt;
      if (r.age >= r.life) { S.rings.splice(i, 1); continue; }
      const k = r.age / r.life;
      const e = 1 - Math.pow(1 - k, 3);
      const half = r.r + (r.max - r.r) * e;
      ctx.strokeStyle = r.color;
      ctx.globalAlpha = (1 - k) * 0.85;
      ctx.lineWidth = 1.5;
      rrect(ctx, r.x - half, r.y - half, half * 2, half * 2, NR + (half - 28) * 0.6);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    for (const k in S.flashes) {
      S.flashes[k].t -= dt;
      if (S.flashes[k].t <= 0) delete S.flashes[k];
    }
  }

  function drawOverlay(ctx) {
    // lab-specific decorations
    if (S.lab === "portscan" && S.idsBanned) {
      const p = pos("scanner");
      ctx.strokeStyle = COLORS.violet;
      ctx.lineWidth = 1.25;
      ctx.setLineDash([4, 5]);
      ctx.lineDashOffset = S.time * 20;
      rrect(ctx, p.x - 40, p.y - 40, 80, 80, 24); ctx.stroke();
      ctx.setLineDash([]);
    }
    if (S.lab === "mitm" && !S.def.main && S.attacking) {
      // poisoned path: victim → attacker → gateway
      const v = pos("victim"), a = pos("atk"), g = pos("gw");
      ctx.strokeStyle = COLORS.red;
      ctx.globalAlpha = 0.7;
      ctx.lineWidth = 1.25;
      ctx.setLineDash([5, 6]);
      ctx.lineDashOffset = -S.time * 40;
      ctx.beginPath(); ctx.moveTo(v.x, v.y); ctx.bezierCurveTo(v.x, a.y, (v.x + a.x) / 2, a.y, a.x, a.y); ctx.bezierCurveTo((a.x + g.x) / 2, a.y, g.x, a.y, g.x, g.y); ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 1;
    }
    if (S.lab === "xss" && S.def.csp) {
      const v = pos("victim");
      ctx.strokeStyle = COLORS.green;
      ctx.globalAlpha = 0.6;
      ctx.lineWidth = 1.25;
      ctx.setLineDash([3, 5]);
      ctx.lineDashOffset = S.time * 14;
      rrect(ctx, v.x - 42, v.y - 42, 84, 84, 26); ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 1;
    }
  }

  function drawTopology(dt) {
    const ctx = tctx;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, tw, th);
    drawBackdrop(ctx);
    // fit logical space into the canvas (letterbox)
    const k = Math.min(tw / W, th / H);
    const ox = (tw - W * k) / 2, oy = (th - H * k) / 2;
    ctx.translate(ox, oy);
    ctx.scale(k, k);

    drawEdges(ctx);
    drawOverlay(ctx);
    ctx.globalCompositeOperation = UI.blend;
    drawPackets(ctx);
    ctx.globalCompositeOperation = "source-over";
    for (const key in S.nodes) drawNode(ctx, key, S.nodes[key]);
    ctx.globalCompositeOperation = UI.blend;
    drawFx(ctx, dt);
    ctx.globalCompositeOperation = "source-over";
  }

  /* ---------------------------------------------------------------- drawing: chart (minimal gradient-area) */
  function smoothPath(ctx, pts, moveFirst) {
    for (let i = 0; i < pts.length; i++) {
      if (i === 0) { if (moveFirst) ctx.moveTo(pts[0][0], pts[0][1]); else ctx.lineTo(pts[0][0], pts[0][1]); }
      else {
        const [x0, y0] = pts[i - 1], [x1, y1] = pts[i];
        const xm = (x0 + x1) / 2;
        ctx.bezierCurveTo(xm, y0, xm, y1, x1, y1);
      }
    }
  }
  function drawChart() {
    if (!cctx || S.lab !== "ddos") return;
    const ctx = cctx;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cw, ch);
    const padL = 38, padR = 16, padT = 16, padB = 26;
    const gw = cw - padL - padR, gh = ch - padT - padB;
    const maxV = 15;
    ctx.font = `500 10.5px ${MONO}`;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.lineWidth = 1;
    for (let v = 0; v <= maxV; v += 5) {
      const y = Math.round(padT + gh - (v / maxV) * gh) + 0.5;
      ctx.strokeStyle = UI.grid;
      ctx.setLineDash(v === 0 ? [] : [2, 4]);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(cw - padR, y); ctx.stroke();
      ctx.fillStyle = UI.text3;
      ctx.fillText(String(v), padL - 10, y);
    }
    ctx.setLineDash([]);
    ctx.textAlign = "center";
    ctx.textBaseline = "alphabetic";
    ctx.fillStyle = UI.text3;
    ["-60s", "-45s", "-30s", "-15s", "now"].forEach((lbl, i) => {
      ctx.textAlign = i === 0 ? "left" : i === 4 ? "right" : "center";
      ctx.fillText(lbl, padL + (gw * i) / 4, ch - 8);
    });
    const step = gw / 59;
    const shift = (S.sampleT % 1) * step; // smooth scrolling between samples
    const series = [
      [S.incoming, COLORS.red, 0.2],
      [S.blocked, COLORS.cyan, 0.16],
      [S.allowed, COLORS.green, 0.2],
    ];
    ctx.save();
    ctx.beginPath(); ctx.rect(padL, padT - 6, gw, gh + 7); ctx.clip();
    const heads = [];
    for (const [arr, color, alpha] of series) {
      const pts = arr.map((v, i) => [padL + i * step - shift, padT + gh - (Math.min(v, maxV) / maxV) * gh]);
      const grad = ctx.createLinearGradient(0, padT, 0, padT + gh);
      grad.addColorStop(0, color + Math.round(alpha * 255).toString(16).padStart(2, "0"));
      grad.addColorStop(1, color + "00");
      ctx.beginPath();
      ctx.moveTo(pts[0][0], padT + gh);
      smoothPath(ctx, pts, false);
      ctx.lineTo(pts[pts.length - 1][0], padT + gh);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.beginPath();
      smoothPath(ctx, pts, true);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.75;
      ctx.lineJoin = "round";
      ctx.stroke();
      // head = the visible point nearest the right edge
      let hi = pts.length - 1;
      while (hi > 0 && pts[hi][0] > padL + gw) hi--;
      heads.push([pts[hi][0], pts[hi][1], color]);
    }
    ctx.restore();
    for (const [x, y, color] of heads) {
      ctx.beginPath(); ctx.arc(x, y, 6.5, 0, Math.PI * 2); ctx.fillStyle = color + "2e"; ctx.fill();
      ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fillStyle = color; ctx.fill();
      ctx.lineWidth = 1.5; ctx.strokeStyle = UI.nodeTop; ctx.stroke();
    }
  }

  /* ---------------------------------------------------------------- sizing */
  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2.5);
    if (topo) {
      const r = topo.getBoundingClientRect();
      if (r.width > 0) {
        tw = r.width; th = r.height;
        topo.width = Math.round(tw * dpr);
        topo.height = Math.round(th * dpr);
      }
    }
    if (chart) {
      const r = chart.getBoundingClientRect();
      if (r.width > 0) {
        cw = r.width; ch = r.height;
        chart.width = Math.round(cw * dpr);
        chart.height = Math.round(ch * dpr);
      }
    }
  }

  /* ---------------------------------------------------------------- main loop */
  let last = 0, nodeT = 0;
  function frame(now) {
    requestAnimationFrame(frame);
    const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016);
    last = now;
    S.time += dt;
    updateDdos(dt);
    nodeT += dt;
    if (nodeT > 0.2) { nodeT = 0; refreshNodes(); }
    const visible = topo && topo.offsetParent !== null && !document.hidden;
    if (visible) {
      updatePackets(dt);
      drawTopology(dt);
      drawChart();
    } else if (S.packets.length) {
      S.packets.length = 0; // don't accumulate while the lab is not on screen
    }
    S.statsT += dt;
    if (S.statsCb && S.statsT > 0.2) { S.statsT = 0; S.statsCb(getStats()); }
  }

  function getStats() {
    return { lab: S.lab, sla: S.sla, backlog: S.backlog, inbound: S.inbound, dropped: S.dropped, attacking: S.attacking, defense: { ...S.def }, banned: S.idsBanned };
  }

  /* ---------------------------------------------------------------- scripted bursts used by app.js */
  function burst(kind, extra) {
    const R = COLORS;
    switch (S.lab) {
      case "sqli":
        if (kind === "attack-blocked") { for (let i = 0; i < 6; i++) setTimeout(() => send(["web", "waf", "db"], { color: R.red, blockAt: 1, speed: 380 }), i * 70); flash("waf", R.cyan); ring("waf", R.cyan); }
        else if (kind === "breach") {
          for (let i = 0; i < 6; i++) setTimeout(() => send(["web", "waf", "db"], { color: R.red, speed: 400 }), i * 70);
          setTimeout(() => { flash("db", R.red, 1.4); ring("db", R.red, 80); for (let i = 0; i < 10; i++) setTimeout(() => send(["db", "waf", "web"], { color: R.amber, speed: 360 }), i * 60); }, 650);
        } else { for (let i = 0; i < 3; i++) setTimeout(() => send(["web", "waf", "db"], { color: R.green, speed: 380, done: () => send(["db", "waf", "web"], { color: R.cyan, speed: 380 }) }), i * 90); }
        break;
      case "mitm":
        S.attacking = true;
        if (kind === "leak") {
          flash("atk", R.red, 1.6);
          for (let i = 0; i < 4; i++) setTimeout(() => send(["atk", "sw", "victim"], { color: R.red, speed: 320, size: 2.4 }), i * 90);
          for (let i = 0; i < 8; i++) setTimeout(() => send(["victim", "sw", "atk", "sw", "gw"], { color: R.amber, speed: 330 }), 400 + i * 110);
          setTimeout(() => ring("atk", R.red, 80), 900);
        } else {
          for (let i = 0; i < 4; i++) setTimeout(() => send(["atk", "sw", "victim"], { color: R.red, speed: 320, blockAt: 1, size: 2.4 }), i * 90);
          setTimeout(() => { flash("sw", R.cyan); ring("sw", R.cyan); }, 300);
          for (let i = 0; i < 8; i++) setTimeout(() => send(["victim", "sw", "gw"], { color: R.green, speed: 330 }), 450 + i * 110);
        }
        setTimeout(() => { S.attacking = false; }, 2600);
        break;
      case "portscan":
        if (kind === "probe") send(["scanner", "ips", "target"], { color: R.red, speed: 520, size: 2.6, blockAt: extra === "drop" || extra === "ban" ? 1 : -1, spread: 30, done: extra === "open" ? () => { flash("target", R.amber, 0.5); send(["target", "ips", "scanner"], { color: R.amber, speed: 520, size: 2.4 }); } : null });
        if (kind === "ban") { flash("ips", R.violet, 1.5); ring("ips", R.violet, 90); ring("scanner", R.violet, 70); }
        break;
      case "xss":
        if (kind === "link") { flash("atk", R.red, 0.6); send(["atk", "victim"], { color: R.red, speed: 360, size: 3.6, spread: 0 }); }
        else if (kind === "request") send(["victim", "srv"], { color: R.cyan, speed: 420, spread: 0, done: () => send(["srv", "victim"], { color: extra ? R.amber : R.green, speed: 420, spread: 0 }) });
        else if (kind === "exec") { flash("victim", R.red, 1.4); ring("victim", R.red, 80); }
        else if (kind === "exfil") { for (let i = 0; i < 5; i++) setTimeout(() => send(["victim", "atk"], { color: R.red, speed: 380, size: 3 }), i * 90); }
        else if (kind === "blocked") { flash("victim", R.green, 1.2); ring("victim", R.green, 70); spark(pos("victim").x, pos("victim").y, R.green, 16); }
        break;
      default:
        break;
    }
  }

  function init(topoCanvas, chartCanvas) {
    topo = topoCanvas; chart = chartCanvas;
    tctx = topo.getContext("2d");
    cctx = chart ? chart.getContext("2d") : null;
    refreshNodes();
    resize();
    if ("ResizeObserver" in window) {
      const ro = new ResizeObserver(() => resize());
      ro.observe(topo);
      if (chart) ro.observe(chart);
    } else window.addEventListener("resize", resize);
    window.matchMedia && matchMedia(`(resolution: ${dpr}dppx)`).addEventListener?.("change", resize);
    requestAnimationFrame(frame);
  }

  window.LabCanvas = {
    init,
    setLab(lab) { S.lab = lab; S.packets.length = 0; S.sparks.length = 0; S.rings.length = 0; S.flashes = {}; S.attacking = false; S.idsBanned = false; refreshNodes(); },
    setDefense(map) { Object.assign(S.def, map); refreshNodes(); },
    setAttacking(v) { S.attacking = !!v; refreshNodes(); },
    isAttacking() { return S.attacking; },
    setIdsBanned(v) { S.idsBanned = !!v; refreshNodes(); },
    setLang(lang) { S.lang = lang === "ar" ? "ar" : "en"; S.packets.length = 0; refreshNodes(); },
    setTheme(theme) {
      S.theme = theme === "light" ? "light" : "dark";
      Object.assign(COLORS, PALETTES[S.theme].c);
      UI = PALETTES[S.theme].ui;
      S.packets.length = 0; S.sparks.length = 0; S.rings.length = 0; S.flashes = {};
      refreshNodes();
    },
    burst,
    getStats,
    onStats(cb) { S.statsCb = cb; },
    resize,
  };
})();
