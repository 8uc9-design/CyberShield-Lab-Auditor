/* CyberShield Lab & Auditor — 60fps Interactive Network Topology & Real-Time Traffic Canvas */
(function () {
  const topoCanvas = document.getElementById("topologyCanvas");
  const chartCanvas = document.getElementById("trafficChartCanvas");
  const tCtx = topoCanvas ? topoCanvas.getContext("2d") : null;
  const cCtx = chartCanvas ? chartCanvas.getContext("2d") : null;

  const state = {
    lab: "ddos", // ddos | sqli | mitm | portscan
    attacking: false,
    defenseOn: true,
    burstTimer: 0,
    packets: [],
    sparks: [],
    labels: [],
    tick: 0,
    // Traffic monitor rolling 60 samples
    incoming: Array(60).fill(2.4),
    blocked: Array(60).fill(0.4),
    allowed: Array(60).fill(2.0),
    sampleTimer: 0,
    serverSla: 99.8,
    idsBanned: false,
  };

  function getNodes() {
    if (state.lab === "ddos") {
      return {
        topLeft: { x: 140, y: 95, label: "Legitimate Users", sub: "Active: 420 req/s", color: "#10B981", icon: "user" },
        botLeft: {
          x: 140,
          y: 230,
          label: "Botnet Attacker",
          sub: state.attacking ? "Attacking: 12.4 Gbps" : "Standby (Idle)",
          color: "#EF4444",
          icon: "skull",
        },
        middle: {
          x: 425,
          y: 162,
          label: "Firewall / Rate Limiter",
          sub: state.defenseOn
            ? state.attacking
              ? "ACTIVE (Mitigating)"
              : "ACTIVE (Monitoring)"
            : "BYPASSED (OFF)",
          color: state.defenseOn ? "#06B6D4" : "#64748B",
          icon: "shield",
        },
        right: {
          x: 705,
          y: 162,
          label: "University Server",
          sub:
            state.attacking && !state.defenseOn
              ? `OVERLOADED: ${state.serverSla.toFixed(1)}% SLA`
              : `Healthy: ${state.serverSla.toFixed(1)}% SLA`,
          color: state.attacking && !state.defenseOn ? "#EF4444" : "#10B981",
          icon: "server",
        },
      };
    }

    if (state.lab === "sqli") {
      return {
        topLeft: { x: 135, y: 162, label: "Browser / Attacker", sub: "Login Portal Client", color: state.attacking ? "#EF4444" : "#06B6D4", icon: "user" },
        botLeft: null,
        middle: {
          x: 425,
          y: 162,
          label: "WAF + Auth Server",
          sub: state.defenseOn ? "WAF + Parameterized SQL" : "Raw String SQL (Vulnerable)",
          color: state.defenseOn ? "#06B6D4" : "#F59E0B",
          icon: "shield",
        },
        right: {
          x: 705,
          y: 162,
          label: "SQLite Academic DB",
          sub: state.attacking && !state.defenseOn ? "DATA EXPOSED!" : "users table (Protected)",
          color: state.attacking && !state.defenseOn ? "#EF4444" : "#10B981",
          icon: "db",
        },
      };
    }

    if (state.lab === "mitm") {
      return {
        topLeft: { x: 135, y: 105, label: "Student Laptop", sub: "192.168.10.24", color: "#10B981", icon: "user" },
        botLeft: {
          x: 425,
          y: 252,
          label: "MITM Attacker (ARP)",
          sub: state.attacking && !state.defenseOn ? "Sniffing Plaintext!" : state.defenseOn ? "ARP Spoof Dropped" : "Listening on LAN",
          color: "#EF4444",
          icon: "skull",
        },
        middle: {
          x: 425,
          y: 105,
          label: "Dept Switch / Router",
          sub: state.defenseOn ? "DAI + TLS 1.3 Active" : "HTTP / No ARP Check",
          color: state.defenseOn ? "#06B6D4" : "#F59E0B",
          icon: "shield",
        },
        right: {
          x: 705,
          y: 105,
          label: "Academic Portal",
          sub: state.defenseOn ? "HTTPS :443 (AES-256)" : "HTTP :80 (Cleartext)",
          color: state.defenseOn ? "#10B981" : "#F59E0B",
          icon: "server",
        },
      };
    }

    // portscan
    return {
      topLeft: {
        x: 135,
        y: 162,
        label: "Port Scanner",
        sub: state.idsBanned ? "IP AUTO-BANNED!" : state.attacking ? "TCP SYN Sweep..." : "Ready (nmap mode)",
        color: "#EF4444",
        icon: "skull",
      },
      botLeft: null,
      middle: {
        x: 425,
        y: 162,
        label: "Firewall & IDS/IPS",
        sub: state.defenseOn ? (state.idsBanned ? "IPS BLOCKED IP" : "IDS Watching Ports") : "Permissive (No IDS)",
        color: state.defenseOn ? "#06B6D4" : "#64748B",
        icon: "shield",
      },
      right: {
        x: 705,
        y: 162,
        label: "Lab Server 10.10.20.15",
        sub: state.defenseOn ? "Only :443 Open" : "8 Ports Exposed!",
        color: state.defenseOn ? "#10B981" : "#F59E0B",
        icon: "server",
      },
    };
  }

  function quadPoint(p0, p1, p2, t) {
    const u = 1 - t;
    return {
      x: u * u * p0.x + 2 * u * t * p1.x + t * t * p2.x,
      y: u * u * p0.y + 2 * u * t * p1.y + t * t * p2.y,
    };
  }

  function spawnSpark(x, y, color, text) {
    for (let i = 0; i < 8; i++) {
      const a = Math.random() * Math.PI * 2;
      const spd = 1 + Math.random() * 2.5;
      state.sparks.push({ x, y, vx: Math.cos(a) * spd, vy: Math.sin(a) * spd, life: 1, color });
    }
    if (text) {
      state.labels.push({ x: x - 48, y: y - 16 + (Math.random() * 32 - 16), text, life: 1.0 });
    }
  }

  function drawGrid(ctx, w, h) {
    ctx.strokeStyle = "rgba(148, 163, 184, 0.05)";
    ctx.lineWidth = 1;
    for (let x = 0; x < w; x += 28) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }
    for (let y = 0; y < h; y += 28) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }
  }

  function drawCurvePath(ctx, p0, ctrl, p2, color, glow) {
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(p0.x, p0.y);
    ctx.quadraticCurveTo(ctrl.x, ctrl.y, p2.x, p2.y);
    ctx.strokeStyle = color;
    ctx.lineWidth = glow ? 4 : 2;
    if (glow) {
      ctx.shadowColor = color;
      ctx.shadowBlur = 12;
    }
    ctx.stroke();
    ctx.restore();
  }

  function drawNode(ctx, node) {
    if (!node) return;
    const size = 54;
    const x = node.x - size / 2;
    const y = node.y - size / 2;

    ctx.save();
    ctx.shadowColor = node.color;
    ctx.shadowBlur = 18;
    ctx.fillStyle = "rgba(11, 17, 32, 0.92)";
    ctx.strokeStyle = node.color;
    ctx.lineWidth = 2;

    // Rounded rect
    const r = 12;
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + size, y, x + size, y + size, r);
    ctx.arcTo(x + size, y + size, x, y + size, r);
    ctx.arcTo(x, y + size, x, y, r);
    ctx.arcTo(x, y, x + size, y, r);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    ctx.restore();

    // Inner simple vector icon
    ctx.save();
    ctx.strokeStyle = node.color;
    ctx.fillStyle = node.color;
    ctx.lineWidth = 2;
    const cx = node.x;
    const cy = node.y;

    if (node.icon === "shield") {
      ctx.beginPath();
      ctx.moveTo(cx, cy - 14);
      ctx.lineTo(cx + 12, cy - 9);
      ctx.lineTo(cx + 10, cy + 4);
      ctx.quadraticCurveTo(cx, cy + 15, cx, cy + 15);
      ctx.quadraticCurveTo(cx, cy + 15, cx - 10, cy + 4);
      ctx.lineTo(cx - 12, cy - 9);
      ctx.closePath();
      ctx.stroke();
    } else if (node.icon === "server") {
      ctx.strokeRect(cx - 12, cy - 12, 24, 9);
      ctx.strokeRect(cx - 12, cy + 1, 24, 9);
      ctx.fillRect(cx - 8, cy - 8, 3, 2);
      ctx.fillRect(cx - 8, cy + 5, 3, 2);
    } else if (node.icon === "db") {
      ctx.beginPath();
      ctx.ellipse(cx, cy - 9, 12, 5, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(cx - 12, cy - 9);
      ctx.lineTo(cx - 12, cy + 9);
      ctx.ellipse(cx, cy + 9, 12, 5, 0, Math.PI, 0, true);
      ctx.lineTo(cx + 12, cy - 9);
      ctx.stroke();
    } else if (node.icon === "skull") {
      ctx.beginPath();
      ctx.arc(cx, cy - 2, 10, 0, Math.PI * 2);
      ctx.stroke();
      ctx.fillRect(cx - 5, cy - 4, 3, 3);
      ctx.fillRect(cx + 2, cy - 4, 3, 3);
      ctx.beginPath();
      ctx.moveTo(cx - 5, cy + 10);
      ctx.lineTo(cx + 5, cy + 10);
      ctx.stroke();
    } else {
      ctx.strokeRect(cx - 12, cy - 10, 24, 15);
      ctx.beginPath();
      ctx.moveTo(cx - 6, cy + 10);
      ctx.lineTo(cx + 6, cy + 10);
      ctx.stroke();
    }
    ctx.restore();

    // Labels
    ctx.fillStyle = "#F1F5F9";
    ctx.font = "600 13px 'Segoe UI', sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(node.label, node.x, node.y + 44);

    ctx.fillStyle = node.color;
    ctx.font = "500 11px 'Segoe UI', sans-serif";
    ctx.fillText(node.sub, node.x, node.y + 60);
  }

  function spawnPackets(nodes) {
    state.tick++;

    if (state.lab === "ddos") {
      // Legitimate traffic always flows gently
      if (state.tick % 24 === 0) {
        state.packets.push({
          type: "good",
          stage: 1,
          t: 0,
          speed: 0.015,
          color: "#10B981",
          blockedAtMid: false,
        });
      }
      // Attack flood when active
      if (state.attacking && state.tick % 5 === 0) {
        state.packets.push({
          type: "bad",
          stage: 1,
          t: 0,
          speed: 0.025 + Math.random() * 0.012,
          color: "#EF4444",
          blockedAtMid: state.defenseOn,
        });
      }
    } else if (state.lab === "mitm") {
      if (state.tick % 32 === 0 || (state.burstTimer > 0 && state.tick % 10 === 0)) {
        const diverted = state.attacking && !state.defenseOn;
        state.packets.push({
          type: diverted ? "mitm_hijack" : "good",
          stage: 1,
          t: 0,
          speed: 0.014,
          color: state.defenseOn ? "#06B6D4" : diverted ? "#EF4444" : "#F59E0B",
          blockedAtMid: false,
        });
      }
      if (state.attacking && state.tick % 28 === 0) {
        // ARP Spoof packet from attacker upward
        state.packets.push({
          type: "arp_spoof",
          stage: 1,
          t: 0,
          speed: 0.02,
          color: "#EF4444",
          blockedAtMid: state.defenseOn,
        });
      }
    } else if (state.lab === "sqli" || state.lab === "portscan") {
      if (state.burstTimer > 0 && state.tick % 8 === 0) {
        state.packets.push({
          type: "bad",
          stage: 1,
          t: 0,
          speed: 0.022,
          color: state.attacking ? "#EF4444" : "#10B981",
          blockedAtMid: state.defenseOn && state.attacking,
        });
      } else if (state.tick % 48 === 0) {
        state.packets.push({
          type: "good",
          stage: 1,
          t: 0,
          speed: 0.013,
          color: "#10B981",
          blockedAtMid: false,
        });
      }
    }

    if (state.burstTimer > 0) state.burstTimer--;
  }

  function renderTopology() {
    if (!tCtx) return;
    const w = topoCanvas.width;
    const h = topoCanvas.height;
    tCtx.clearRect(0, 0, w, h);
    drawGrid(tCtx, w, h);

    const nodes = getNodes();
    spawnPackets(nodes);

    // Draw paths
    if (state.lab === "ddos") {
      drawCurvePath(tCtx, nodes.topLeft, { x: 280, y: 95 }, nodes.middle, "rgba(16, 185, 129, 0.35)", true);
      drawCurvePath(
        tCtx,
        nodes.botLeft,
        { x: 280, y: 230 },
        nodes.middle,
        state.attacking ? "rgba(239, 68, 68, 0.55)" : "rgba(239, 68, 68, 0.18)",
        state.attacking
      );
      drawCurvePath(
        tCtx,
        nodes.middle,
        { x: 565, y: 162 },
        nodes.right,
        state.attacking && !state.defenseOn ? "rgba(239, 68, 68, 0.55)" : "rgba(6, 182, 212, 0.42)",
        true
      );
    } else if (state.lab === "mitm") {
      drawCurvePath(tCtx, nodes.topLeft, { x: 280, y: 105 }, nodes.middle, "rgba(16, 185, 129, 0.38)", true);
      drawCurvePath(tCtx, nodes.middle, { x: 565, y: 105 }, nodes.right, state.defenseOn ? "rgba(6, 182, 212, 0.45)" : "rgba(245, 158, 11, 0.4)", true);
      drawCurvePath(
        tCtx,
        nodes.topLeft,
        { x: 250, y: 240 },
        nodes.botLeft,
        state.attacking && !state.defenseOn ? "rgba(239, 68, 68, 0.65)" : "rgba(239, 68, 68, 0.16)",
        state.attacking && !state.defenseOn
      );
      drawCurvePath(
        tCtx,
        nodes.botLeft,
        { x: 425, y: 180 },
        nodes.middle,
        state.attacking ? "rgba(239, 68, 68, 0.5)" : "rgba(148, 163, 184, 0.12)",
        state.attacking
      );
    } else {
      drawCurvePath(tCtx, nodes.topLeft, { x: 280, y: 162 }, nodes.middle, "rgba(6, 182, 212, 0.36)", true);
      drawCurvePath(tCtx, nodes.middle, { x: 565, y: 162 }, nodes.right, "rgba(16, 185, 129, 0.36)", true);
    }

    // Update & render moving packets
    for (let i = state.packets.length - 1; i >= 0; i--) {
      const p = state.packets[i];
      p.t += p.speed;

      let pos = { x: 0, y: 0 };
      if (state.lab === "ddos") {
        if (p.stage === 1) {
          const start = p.type === "good" ? nodes.topLeft : nodes.botLeft;
          const ctrl = p.type === "good" ? { x: 280, y: 95 } : { x: 280, y: 230 };
          pos = quadPoint(start, ctrl, nodes.middle, Math.min(1, p.t));
        } else {
          pos = quadPoint(nodes.middle, { x: 565, y: 162 }, nodes.right, Math.min(1, p.t));
        }
      } else if (state.lab === "mitm") {
        if (p.type === "arp_spoof") {
          pos = quadPoint(nodes.botLeft, { x: 425, y: 180 }, nodes.middle, Math.min(1, p.t));
        } else if (p.type === "mitm_hijack") {
          if (p.stage === 1) pos = quadPoint(nodes.topLeft, { x: 250, y: 240 }, nodes.botLeft, Math.min(1, p.t));
          else if (p.stage === 2) pos = quadPoint(nodes.botLeft, { x: 425, y: 180 }, nodes.middle, Math.min(1, p.t));
          else pos = quadPoint(nodes.middle, { x: 565, y: 105 }, nodes.right, Math.min(1, p.t));
        } else {
          if (p.stage === 1) pos = quadPoint(nodes.topLeft, { x: 280, y: 105 }, nodes.middle, Math.min(1, p.t));
          else pos = quadPoint(nodes.middle, { x: 565, y: 105 }, nodes.right, Math.min(1, p.t));
        }
      } else {
        if (p.stage === 1) pos = quadPoint(nodes.topLeft, { x: 280, y: 162 }, nodes.middle, Math.min(1, p.t));
        else pos = quadPoint(nodes.middle, { x: 565, y: 162 }, nodes.right, Math.min(1, p.t));
      }

      // Draw glowing packet dot
      tCtx.save();
      tCtx.shadowColor = p.color;
      tCtx.shadowBlur = 12;
      tCtx.fillStyle = p.color;
      tCtx.beginPath();
      tCtx.arc(pos.x, pos.y, p.type === "bad" ? 4.5 : 4, 0, Math.PI * 2);
      tCtx.fill();
      tCtx.restore();

      if (p.t >= 1) {
        if (p.type === "arp_spoof") {
          if (p.blockedAtMid) spawnSpark(nodes.middle.x, nodes.middle.y + 18, "#06B6D4", "[DAI DROP]");
          state.packets.splice(i, 1);
        } else if (p.type === "mitm_hijack") {
          if (p.stage < 3) {
            p.stage++;
            p.t = 0;
          } else {
            state.packets.splice(i, 1);
          }
        } else if (p.stage === 1) {
          if (p.blockedAtMid) {
            spawnSpark(nodes.middle.x - 26, nodes.middle.y, "#EF4444", Math.random() < 0.35 ? "[BLOCKED]" : null);
            state.packets.splice(i, 1);
          } else {
            p.stage = 2;
            p.t = 0;
          }
        } else {
          state.packets.splice(i, 1);
        }
      }
    }

    // Sparks
    for (let i = state.sparks.length - 1; i >= 0; i--) {
      const s = state.sparks[i];
      s.x += s.vx;
      s.y += s.vy;
      s.life -= 0.04;
      if (s.life <= 0) {
        state.sparks.splice(i, 1);
        continue;
      }
      tCtx.fillStyle = s.color;
      tCtx.globalAlpha = s.life;
      tCtx.fillRect(s.x, s.y, 2.5, 2.5);
      tCtx.globalAlpha = 1;
    }

    // Floating [BLOCKED] badges
    for (let i = state.labels.length - 1; i >= 0; i--) {
      const l = state.labels[i];
      l.y -= 0.45;
      l.life -= 0.022;
      if (l.life <= 0) {
        state.labels.splice(i, 1);
        continue;
      }
      tCtx.save();
      tCtx.globalAlpha = l.life;
      tCtx.fillStyle = "rgba(239, 68, 68, 0.2)";
      tCtx.strokeStyle = "rgba(239, 68, 68, 0.7)";
      tCtx.lineWidth = 1;
      tCtx.fillRect(l.x - 36, l.y - 11, 72, 18);
      tCtx.strokeRect(l.x - 36, l.y - 11, 72, 18);
      tCtx.fillStyle = "#FCA5A5";
      tCtx.font = "700 10px Consolas, monospace";
      tCtx.textAlign = "center";
      tCtx.fillText(l.text, l.x, l.y + 2);
      tCtx.restore();
    }

    // Draw nodes on top
    drawNode(tCtx, nodes.topLeft);
    drawNode(tCtx, nodes.botLeft);
    drawNode(tCtx, nodes.middle);
    drawNode(tCtx, nodes.right);
  }

  function updateTrafficData() {
    state.sampleTimer++;
    if (state.sampleTimer % 18 !== 0) return;

    const baseGood = 2.1 + Math.random() * 0.9;
    let inc = baseGood;
    let blk = 0.2 + Math.random() * 0.2;
    let alw = baseGood;

    if (state.attacking) {
      const spike = 9.5 + Math.random() * 4.5;
      inc = baseGood + spike;
      if (state.defenseOn) {
        blk = spike * 0.96;
        alw = baseGood + 0.35;
        state.serverSla = Math.min(99.8, state.serverSla + 0.4);
      } else {
        blk = 0.2;
        alw = inc;
        state.serverSla = Math.max(14.2, state.serverSla - 6.5);
      }
    } else {
      state.serverSla = Math.min(99.9, state.serverSla + 2.5);
    }

    state.incoming.push(inc);
    state.blocked.push(blk);
    state.allowed.push(alw);
    if (state.incoming.length > 60) {
      state.incoming.shift();
      state.blocked.shift();
      state.allowed.shift();
    }
  }

  function drawLineSeries(ctx, data, color, fillAlpha, padL, padT, chartW, chartH, maxY) {
    ctx.save();
    ctx.beginPath();
    data.forEach((val, idx) => {
      const x = padL + (idx / (data.length - 1)) * chartW;
      const y = padT + chartH - (Math.min(maxY, val) / maxY) * chartH;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.3;
    ctx.shadowColor = color;
    ctx.shadowBlur = 8;
    ctx.stroke();

    // Subtle gradient fill
    ctx.lineTo(padL + chartW, padT + chartH);
    ctx.lineTo(padL, padT + chartH);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padT, 0, padT + chartH);
    grad.addColorStop(0, fillAlpha);
    grad.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = grad;
    ctx.shadowBlur = 0;
    ctx.fill();
    ctx.restore();
  }

  function renderChart() {
    if (!cCtx) return;
    updateTrafficData();
    const w = chartCanvas.width;
    const h = chartCanvas.height;
    const padL = 52;
    const padR = 16;
    const padT = 16;
    const padB = 26;
    const chartW = w - padL - padR;
    const chartH = h - padT - padB;
    const maxY = 16;

    cCtx.clearRect(0, 0, w, h);

    // Y Grid
    cCtx.strokeStyle = "rgba(148, 163, 184, 0.1)";
    cCtx.fillStyle = "#64748B";
    cCtx.font = "11px 'Segoe UI', sans-serif";
    cCtx.textAlign = "right";
    [0, 5, 10, 15].forEach((val) => {
      const y = padT + chartH - (val / maxY) * chartH;
      cCtx.beginPath();
      cCtx.moveTo(padL, y);
      cCtx.lineTo(w - padR, y);
      cCtx.stroke();
      cCtx.fillText(`${val} Gbps`, padL - 8, y + 4);
    });

    // X Axis ticks
    cCtx.textAlign = "center";
    ["0s", "10s", "20s", "30s", "40s", "50s", "60s"].forEach((lbl, idx) => {
      const x = padL + (idx / 6) * chartW;
      cCtx.fillText(lbl, x, h - 7);
    });

    drawLineSeries(cCtx, state.incoming, "#EF4444", "rgba(239,68,68,0.18)", padL, padT, chartW, chartH, maxY);
    drawLineSeries(cCtx, state.blocked, "#06B6D4", "rgba(6,182,212,0.16)", padL, padT, chartW, chartH, maxY);
    drawLineSeries(cCtx, state.allowed, "#10B981", "rgba(16,185,129,0.14)", padL, padT, chartW, chartH, maxY);
  }

  function loop() {
    renderTopology();
    renderChart();
    requestAnimationFrame(loop);
  }

  window.LabCanvas = {
    setLab(labName) {
      state.lab = labName;
      state.attacking = false;
      state.idsBanned = false;
      state.packets = [];
      state.labels = [];
      state.serverSla = 99.8;
    },
    setAttacking(flag) {
      state.attacking = flag;
      if (flag) state.burstTimer = 90;
    },
    triggerBurst(isAttack) {
      state.attacking = isAttack;
      state.burstTimer = 75;
    },
    setDefense(flag) {
      state.defenseOn = flag;
      if (!flag) state.idsBanned = false;
    },
    setIdsBanned(flag) {
      state.idsBanned = flag;
    },
    isAttacking() {
      return state.attacking;
    },
  };

  if (tCtx && cCtx) {
    requestAnimationFrame(loop);
  }
})();
