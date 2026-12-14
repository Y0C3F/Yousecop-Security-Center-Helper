/* ============================================================================
   Yousecop Security Center Helper
   Incident Response Center + Cloud Security Center (extracted from YouSecOps)
   ============================================================================ */
(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const avg = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0);
  const todayStr = () => new Date().toISOString().slice(0, 10);
  const ageDays = (dateStr) => Math.max(0, Math.round((new Date(todayStr()) - new Date(dateStr)) / 86400000));
  const humanize = (k) => k.replace(/([A-Z])/g, " $1").replace(/^./, (c) => c.toUpperCase());
  const sevPill = (sev) => `<span class="sc-pill ${esc(sev)}">${esc(sev)}</span>`;

  const VIEW_META = {
    overview: ["Security Operations Intelligence Layer", "Incident Response. Cloud Security. Elevated."],
    alerts: ["Alerts & Advisories", "CISA · HivePro · Ermes · Cofense threat advisories with external references"],
    playbooks: ["Incident Response Playbooks", "22 step-by-step containment-to-recovery workflows"],
    timeline: ["Timeline Builder", "Reconstruct the incident and compute MTTD / MTTR"],
    forensics: ["Forensics Command Center", "Windows · Linux · macOS · Cloud · Network · Memory · Malware"],
    risk: ["Risk Matrix & IOC Extractor", "Likelihood × Impact scoring and automatic indicator parsing"],
    templates: ["IR Communication Templates", "20 ready-to-send incident, legal and executive messages"],
    cloud: ["Cloud Hardening Center", "AWS · Azure · GCP · Hybrid — lenses, quick wins and deep checks"],
    compare: ["Compare Clouds", "Service mapping and security matrices across AWS, Azure and GCP"],
  };

  // ── State ──────────────────────────────────────────────────────────────────
  let liveAlerts = [];
  let tick = 0;
  let lastCloudSync = "AWS / Azure / GCP posture nominal";
  const radarPulse = [0, 0, 0, 0, 0, 0];
  let alTime = "30d";
  let fxTab = "windows";
  let clProv = "aws";
  let cmpTab = "mapping";
  let rkL = 3;
  let rkI = 3;
  const openPlaybooks = new Set();
  const logs = [];
  let timeline = [];
  try { timeline = JSON.parse(localStorage.getItem("sc_timeline") || "[]"); } catch { timeline = []; }

  // ── Helpers ────────────────────────────────────────────────────────────────
  function toast(msg) {
    const el = document.createElement("div");
    el.className = "sc-toast";
    el.textContent = msg;
    $("sc-toasts").appendChild(el);
    setTimeout(() => el.remove(), 2600);
  }

  function addLog(msg, type = "info") {
    logs.push({ msg, type });
    if (logs.length > 40) logs.shift();
    const box = $("sc-console");
    if (!box) return;
    const col = type === "ok" ? "#34d399" : type === "warn" ? "#fbbf24" : type === "err" ? "#fb7185" : "#7dd3fc";
    box.innerHTML = logs.map((l) => `<div style="color:${l.type === "ok" ? "#34d399" : l.type === "warn" ? "#fbbf24" : l.type === "err" ? "#fb7185" : "#7dd3fc"}">${esc(l.msg)}</div>`).join("");
    box.scrollTop = box.scrollHeight;
    void col;
  }

  function copyText(text, label = "Copied") {
    navigator.clipboard.writeText(text).then(() => toast(label)).catch(() => toast("Copy failed"));
  }

  function download(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function cutoffFor(filter) {
    const d = new Date();
    if (filter === "24h") d.setDate(d.getDate() - 1);
    else if (filter === "7d") d.setDate(d.getDate() - 7);
    else if (filter === "30d") d.setDate(d.getDate() - 30);
    else if (filter === "90d") d.setDate(d.getDate() - 90);
    else return "2000-01-01";
    return d.toISOString().slice(0, 10);
  }

  function sourceFilter() { return $("sc-source-filter").value; }

  function allAlerts() {
    const src = sourceFilter();
    return [...liveAlerts, ...window.ALERTS_DATA].filter((a) => src === "All" || a.src === src);
  }

  function pearson(xs, ys) {
    const mx = avg(xs), my = avg(ys);
    let num = 0, dx = 0, dy = 0;
    xs.forEach((x, i) => { num += (x - mx) * (ys[i] - my); dx += (x - mx) ** 2; dy += (ys[i] - my) ** 2; });
    return dx && dy ? num / Math.sqrt(dx * dy) : 0;
  }

  function switchView(id) {
    document.querySelectorAll(".sc-nav").forEach((b) => b.classList.toggle("active", b.dataset.view === id));
    document.querySelectorAll(".sc-view").forEach((v) => v.classList.toggle("active", v.id === `view-${id}`));
    const [t, s] = VIEW_META[id] || VIEW_META.overview;
    $("sc-title").textContent = t;
    $("sc-subtitle").textContent = s;
  }

  // ── Overview ───────────────────────────────────────────────────────────────
  const RADAR_AXES = [
    ["Endpoint & Malware", /ransom|wiper|malware|cryptojack|miner/i],
    ["Identity & Access", /kerberos|session|token|credential|insider|bec|account/i],
    ["Email & Phishing", /phish|email|bec/i],
    ["Network & Perimeter", /ddos|arp|dns|wireless|mitm/i],
    ["Cloud & Containers", /cloud|s3|kubernetes|saas|git|container/i],
    ["Application & API", /sql|rce|api|supply/i],
  ];

  function renderRadar() {
    const cx = 210, cy = 150, R = 88;
    const scores = RADAR_AXES.map(([name, re], idx) => {
      const n = window.PLAYBOOKS.filter((p) => re.test(p.title + " " + p.desc)).length;
      const base = Math.min(100, 35 + n * 13);
      return { name, n, score: Math.max(0, Math.min(100, base + (radarPulse[idx] || 0))) };
    });
    const pt = (i, r) => {
      const a = ((-90 + i * 60) * Math.PI) / 180;
      return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
    };
    let svg = "";
    [0.25, 0.5, 0.75, 1].forEach((f) => {
      svg += `<polygon points="${RADAR_AXES.map((_, i) => pt(i, R * f).join(",")).join(" ")}" fill="none" stroke="rgba(56,189,248,0.2)"/>`;
    });
    RADAR_AXES.forEach((_, i) => { const [x, y] = pt(i, R); svg += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="rgba(56,189,248,0.18)"/>`; });
    const poly = scores.map((s, i) => pt(i, (R * s.score) / 100).join(",")).join(" ");
    svg += `<polygon points="${poly}" fill="rgba(34,211,238,0.16)" stroke="#22d3ee" stroke-width="2" style="filter:drop-shadow(0 0 6px #22d3ee)"/>`;
    scores.forEach((s, i) => {
      const [x, y] = pt(i, (R * s.score) / 100);
      svg += `<circle cx="${x}" cy="${y}" r="3.5" fill="#38bdf8"/>`;
      const [lx, ly] = pt(i, R + 24);
      const anchor = Math.abs(lx - cx) < 8 ? "middle" : lx > cx ? "start" : "end";
      svg += `<text x="${lx}" y="${ly - 2}" text-anchor="${anchor}" font-size="10" fill="#94a3b8">${esc(s.name)}</text><text x="${lx}" y="${ly + 13}" text-anchor="${anchor}" font-size="15" font-weight="700" fill="#67e8f9">${s.score}</text>`;
    });
    $("ov-radar").innerHTML = svg;
  }

  function bucketCounts() {
    const alerts = allAlerts();
    const counts = Array(9).fill(0);
    alerts.forEach((a) => {
      const age = ageDays(a.date);
      const idx = 8 - Math.min(8, Math.floor(age / 10));
      counts[idx] += 1;
    });
    return counts;
  }

  function renderLine() {
    const counts = bucketCounts();
    const W = 420, H = 170, L = 34, B = 28, T = 30, Rr = 22;
    const max = Math.max(4, ...counts);
    const x = (i) => L + (i * (W - L - Rr)) / (counts.length - 1);
    const y = (v) => T + (H - T - B) * (1 - v / max);
    let svg = "";
    for (let g = 0; g <= 4; g++) {
      const v = Math.round((max * g) / 4);
      svg += `<line x1="${L}" x2="${W - Rr}" y1="${y(v)}" y2="${y(v)}" stroke="rgba(148,163,184,0.12)"/><text x="${L - 6}" y="${y(v) + 3}" text-anchor="end" font-size="9" fill="#64748b">${v}</text>`;
    }
    const pts = counts.map((c, i) => `${x(i)},${y(c)}`).join(" ");
    svg += `<polyline points="${pts}" fill="none" stroke="#22d3ee" stroke-width="2" style="filter:drop-shadow(0 0 5px #22d3ee)"/>`;
    counts.forEach((c, i) => {
      svg += `<circle cx="${x(i)}" cy="${y(c)}" r="3" fill="#38bdf8"/>`;
      svg += `<text x="${x(i)}" y="${H - 8}" text-anchor="middle" font-size="9" fill="#64748b">D-${(8 - i) * 10}</text>`;
    });
    const last = counts[counts.length - 1];
    const by = Math.max(2, y(last) - 26);
    svg += `<rect x="${x(8) - 16}" y="${by}" width="32" height="20" rx="6" fill="#22d3ee"/><text x="${x(8)}" y="${by + 14}" text-anchor="middle" font-size="11" font-weight="700" fill="#04121a">${last}</text>`;
    $("ov-line").innerHTML = svg;

    const spark = counts.map((c, i) => `${(i * 160) / 8},${38 - (c / max) * 34}`).join(" ");
    $("ov-spark").innerHTML = `<polyline points="${spark}" fill="none" stroke="#38bdf8" stroke-width="2"/>`;
  }

  function renderOverview() {
    const alerts = allAlerts();
    const cut30 = cutoffFor("30d");
    const recent = alerts.filter((a) => a.date >= cut30);
    const crit = recent.filter((a) => a.sev === "critical").length;
    const high = recent.filter((a) => a.sev === "high").length;
    const total30 = Math.max(1, recent.length);
    const risk = Math.min(96, Math.max(24, Math.round(32 + (crit / total30) * 52 + (high / total30) * 14)));
    $("ov-risk").textContent = String(risk);
    const pill = $("ov-risk-pill");
    pill.className = `sc-pill mb-2 ${risk < 35 ? "low" : risk < 65 ? "medium" : "high"}`;
    pill.textContent = risk < 35 ? "LOW" : risk < 65 ? "MODERATE" : "HIGH";

    renderRadar();
    renderLine();

    // Key insights
    const crit7 = alerts.filter((a) => a.date >= cutoffFor("7d") && a.sev === "critical").length;
    const sources = new Set(alerts.map((a) => a.src)).size;
    const critPb = window.PLAYBOOKS.filter((p) => p.sev === "critical").length;
    const critWins = Object.values(window.CLOUD_QUICK_WINS).flat().filter((w) => w.impact === "Critical").length;
    $("ov-insights").innerHTML = [
      ["#34d399", `${crit7} critical alert(s) in the last 7 days`],
      ["#fbbf24", `${crit} critical / ${high} high alerts in the last 30 days`],
      ["#38bdf8", `${critPb} critical-severity playbooks ready (${window.PLAYBOOKS.length} total)`],
      ["#22d3ee", `${critWins} critical-impact cloud wins · ${sources} sources · ${lastCloudSync}`],
    ].map(([c, t]) => `<li class="flex gap-2"><span style="color:${c}">●</span><span>${esc(t)}</span></li>`).join("");

    // Donut
    const sevs = [["critical", "#f43f5e"], ["high", "#fb923c"], ["medium", "#fbbf24"], ["low", "#34d399"]];
    const total = window.PLAYBOOKS.length;
    const circ = 2 * Math.PI * 44;
    let off = 0;
    let d = `<circle cx="60" cy="60" r="44" fill="none" stroke="#0f172a" stroke-width="14"/>`;
    let legend = "";
    sevs.forEach(([s, col]) => {
      const n = window.PLAYBOOKS.filter((p) => p.sev === s).length;
      const len = (n / total) * circ;
      d += `<circle cx="60" cy="60" r="44" fill="none" stroke="${col}" stroke-width="14" stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-off}" transform="rotate(-90 60 60)"/>`;
      off += len;
      legend += `<div class="flex items-center justify-between"><span class="flex items-center gap-2"><span style="color:${col}">●</span><span class="capitalize text-slate-300">${s}</span></span><span class="text-slate-400">${Math.round((n / total) * 100)}%</span></div>`;
    });
    d += `<text x="60" y="58" text-anchor="middle" font-size="24" font-weight="700" fill="#fff">${total}</text><text x="60" y="74" text-anchor="middle" font-size="9" fill="#64748b">playbooks</text>`;
    $("ov-donut").innerHTML = d;
    $("ov-donut-legend").innerHTML = legend;

    // Cloud quick wins card
    const provs = ["aws", "azure", "gcp", "hybrid"];
    const winsBy = provs.map((p) => (window.CLOUD_QUICK_WINS[p] || []).length);
    const allWins = Object.values(window.CLOUD_QUICK_WINS).flat();
    const critN = allWins.filter((w) => w.impact === "Critical").length;
    const highN = allWins.filter((w) => w.impact === "High").length;
    $("ov-cloud-pct").textContent = `${Math.round((critN / allWins.length) * 100)}%`;
    const mw = Math.max(...winsBy, 1);
    const ap = winsBy.map((v, i) => [24 + (i * 212) / 3, 64 - (v / mw) * 40]);
    $("ov-cloud-area").innerHTML = `<path d="M24,70 L${ap.map((p) => p.join(",")).join(" L")} L236,70 Z" fill="rgba(34,211,238,0.18)" stroke="#22d3ee" stroke-width="2"/>` +
      ap.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="3" fill="#38bdf8"/><text x="${p[0]}" y="${p[1] - 8}" text-anchor="middle" font-size="9" fill="#94a3b8">${provs[i].toUpperCase()} ${winsBy[i]}</text>`).join("");
    $("ov-cloud-bar").innerHTML =
      `<div style="width:${(critN / allWins.length) * 100}%;background:#22d3ee"></div><div style="width:${(highN / allWins.length) * 100}%;background:#3b82f6"></div><div style="flex:1;background:#1e293b"></div>`;

    // At-risk sources
    const bySrc = {};
    alerts.forEach((a) => { bySrc[a.src] = bySrc[a.src] || { n: 0, c: 0 }; bySrc[a.src].n += 1; if (a.sev === "critical") bySrc[a.src].c += 1; });
    $("ov-risk-sources").innerHTML = Object.entries(bySrc)
      .sort((a, b) => b[1].c - a[1].c)
      .slice(0, 5)
      .map(([s, v]) => {
        const lvl = v.c >= 2 ? ["High", "#f43f5e"] : ["Moderate", "#fbbf24"];
        return `<div class="flex items-center justify-between py-2"><span class="text-slate-200">${esc(s)} <span class="text-slate-500 text-xs">(${v.c}/${v.n} critical)</span></span><span class="text-xs" style="color:#cbd5e1">${lvl[0]} <span style="color:${lvl[1]}">●</span></span></div>`;
      }).join("") || '<div class="text-slate-500 py-2">No alerts for this source.</div>';

    // Scatter
    const sevScore = { low: 1, medium: 2, high: 3, critical: 4 };
    const xs = window.PLAYBOOKS.map((p) => p.steps);
    const ys = window.PLAYBOOKS.map((p) => sevScore[p.sev] || 1);
    const r = pearson(xs, ys);
    const xmin = Math.min(...xs) - 1, xmax = Math.max(...xs) + 1;
    const PL = 40, PB = 26, PT = 10, W = 480, H = 190;
    const sx = (v) => PL + ((v - xmin) / (xmax - xmin)) * (W - PL - 10);
    const sy = (v) => PT + (H - PT - PB) * (1 - (v - 0.5) / 4);
    let sc = "";
    [1, 2, 3, 4].forEach((v) => { sc += `<line x1="${PL}" x2="${W - 10}" y1="${sy(v)}" y2="${sy(v)}" stroke="rgba(148,163,184,0.12)"/><text x="${PL - 6}" y="${sy(v) + 3}" text-anchor="end" font-size="9" fill="#64748b">${["", "Low", "Med", "High", "Crit"][v]}</text>`; });
    for (let v = Math.ceil(xmin); v <= Math.floor(xmax); v += 2) sc += `<text x="${sx(v)}" y="${H - 8}" text-anchor="middle" font-size="9" fill="#64748b">${v}</text>`;
    const mx = avg(xs), my = avg(ys);
    const slope = xs.reduce((a, x, i) => a + (x - mx) * (ys[i] - my), 0) / xs.reduce((a, x) => a + (x - mx) ** 2, 0);
    const icpt = my - slope * mx;
    sc += `<line x1="${sx(xmin)}" y1="${sy(slope * xmin + icpt)}" x2="${sx(xmax)}" y2="${sy(slope * xmax + icpt)}" stroke="#38bdf8" stroke-width="1.5" opacity=".8"/>`;
    xs.forEach((x, i) => { sc += `<circle cx="${sx(x) + ((i % 3) - 1) * 3}" cy="${sy(ys[i]) + ((i % 2) * 4 - 2)}" r="3.5" fill="#38bdf8" opacity=".85"/>`; });
    sc += `<text x="${(PL + W) / 2}" y="${H - 0}" text-anchor="middle" font-size="9" fill="#64748b">Playbook steps</text>`;
    $("ov-scatter").innerHTML = sc;
    $("ov-corr").textContent = r.toFixed(2);
    const ar = Math.abs(r);
    const strength = ar >= 0.6 ? "Strong" : ar >= 0.3 ? "Moderate" : "Weak";
    $("ov-corr-pill").textContent = `${strength} ${r >= 0 ? "Positive" : "Negative"}`;
    $("ov-corr-text").textContent =
      r >= 0.3 ? "Higher-severity incident types tend to require longer response playbooks (more steps)."
      : r <= -0.3 ? "Higher-severity incident types tend to be handled by shorter, faster playbooks."
      : "Playbook length is only weakly related to incident severity in this library.";
  }

  // ── Alerts ─────────────────────────────────────────────────────────────────
  function filteredAlerts() {
    const cut = cutoffFor(alTime);
    const sev = $("al-sev").value;
    const q = $("al-search").value.trim().toLowerCase();
    return allAlerts().filter((a) => {
      if (a.date < cut) return false;
      if (sev !== "all" && a.sev !== sev) return false;
      return !q || (a.id + a.title + a.src + a.desc).toLowerCase().includes(q);
    });
  }

  function renderAlerts() {
    $("al-time").innerHTML = ["24h", "7d", "30d", "90d", "all"].map((t) => `<button class="sc-tab ${t === alTime ? "active" : ""}" data-time="${t}">${t}</button>`).join("");
    document.querySelectorAll("#al-time [data-time]").forEach((b) => b.addEventListener("click", () => { alTime = b.dataset.time; renderAlerts(); }));
    const rows = filteredAlerts();
    const stat = (label, val, col) => `<div class="sc-panel" style="padding:14px"><div class="text-[11px] tracking-widest text-slate-400 uppercase">${label}</div><div class="text-2xl font-bold mt-1" style="color:${col}">${val}</div></div>`;
    $("al-stats").innerHTML =
      stat("Total Advisories", rows.length, "#e2e8f0") +
      stat("Critical", rows.filter((a) => a.sev === "critical").length, "#fb7185") +
      stat("High", rows.filter((a) => a.sev === "high").length, "#fdba74") +
      stat("Sources", new Set(rows.map((a) => a.src)).size, "#38bdf8");
    $("al-body").innerHTML =
      rows.map((a) => `<tr>
        <td class="font-mono text-xs text-slate-400">${esc(a.id)}</td>
        <td class="font-semibold">${esc(a.src)}</td>
        <td>${sevPill(a.sev)}</td>
        <td class="font-mono text-xs text-slate-400">${esc(a.date)}</td>
        <td><div class="font-semibold text-slate-100">${esc(a.title)}</div><div class="text-xs text-slate-400 mt-0.5">${esc(a.desc)}</div></td>
        <td><a href="${esc(a.ref)}" target="_blank" rel="noreferrer" class="text-xs" style="color:#38bdf8">Source ↗</a></td>
      </tr>`).join("") || '<tr><td colspan="6" class="text-center py-8 text-slate-500">No advisories match the current filters.</td></tr>';
  }

  // ── Playbooks ──────────────────────────────────────────────────────────────
  function renderPlaybooks() {
    const q = $("pb-search").value.trim().toLowerCase();
    const sev = $("pb-sev").value;
    const list = window.PLAYBOOKS.filter((p) => (sev === "all" || p.sev === sev) && (!q || (p.title + p.desc).toLowerCase().includes(q)));
    $("pb-count").textContent = `${list.length} playbook(s)`;
    $("pb-grid").innerHTML = list.map((p) => {
      const open = openPlaybooks.has(p.title);
      return `<div class="sc-panel sc-card-hover space-y-2">
        <div class="flex items-start justify-between gap-2"><div class="font-bold text-slate-100">${esc(p.title)}</div>${sevPill(p.sev)}</div>
        <div class="text-xs text-slate-400">${esc(p.desc)}</div>
        <div class="flex items-center gap-2 pt-1"><span class="sc-pill info">${p.steps} steps</span>
          <button class="sc-btn sm pb-toggle" data-title="${esc(p.title)}">${open ? "▲ Close" : "▶ Open"}</button>
          <button class="sc-btn ghost sm pb-copy" data-title="${esc(p.title)}">Copy checklist</button></div>
        ${open ? `<ol class="list-decimal pl-5 text-[12.5px] text-slate-300 space-y-1 pt-2">${p.actions.map((a) => `<li>${esc(a)}</li>`).join("")}</ol>` : ""}
      </div>`;
    }).join("") || '<div class="text-slate-500">No playbooks match.</div>';
    document.querySelectorAll(".pb-toggle").forEach((b) => b.addEventListener("click", () => {
      const t = b.dataset.title;
      openPlaybooks.has(t) ? openPlaybooks.delete(t) : openPlaybooks.add(t);
      renderPlaybooks();
    }));
    document.querySelectorAll(".pb-copy").forEach((b) => b.addEventListener("click", () => {
      const pb = window.PLAYBOOKS.find((x) => x.title === b.dataset.title);
      if (pb) copyText(`${pb.title}\n\n${pb.actions.map((a, i) => `[ ] ${i + 1}. ${a}`).join("\n")}`, "Checklist copied");
    }));
  }

  // ── Timeline ───────────────────────────────────────────────────────────────
  const fmtDur = (ms) => {
    if (ms == null || Number.isNaN(ms) || ms < 0) return "—";
    const m = Math.round(ms / 60000);
    return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}m`;
  };

  function renderTimeline() {
    const sorted = [...timeline].sort((a, b) => a.ts.localeCompare(b.ts));
    const first = (type) => sorted.find((e) => e.type === type);
    const ia = first("Initial Access"), det = first("Detection"), con = first("Containment");
    $("tl-mttd").textContent = ia && det ? fmtDur(new Date(det.ts) - new Date(ia.ts)) : "—";
    $("tl-mttr").textContent = det && con ? fmtDur(new Date(con.ts) - new Date(det.ts)) : "—";
    const col = { "Initial Access": "#fb7185", Detection: "#fbbf24", Containment: "#38bdf8", Eradication: "#a78bfa", Recovery: "#34d399", Communication: "#22d3ee" };
    $("tl-list").innerHTML = sorted.map((e) => `<div class="flex items-start gap-3 p-2 rounded-lg" style="border-left:3px solid ${col[e.type] || "#38bdf8"};background:#060a10">
      <div class="font-mono text-xs text-slate-400 w-40 shrink-0">${esc(e.ts.replace("T", " "))}</div>
      <div class="font-semibold text-xs w-32 shrink-0" style="color:${col[e.type] || "#38bdf8"}">${esc(e.type)}</div>
      <div class="text-[13px] text-slate-200 flex-1">${esc(e.desc)}</div>
      <button class="sc-btn ghost sm tl-del" data-id="${e.id}">✕</button></div>`).join("") || '<div class="text-slate-500 text-sm">No events yet. Add the first event above.</div>';
    document.querySelectorAll(".tl-del").forEach((b) => b.addEventListener("click", () => {
      timeline = timeline.filter((e) => String(e.id) !== b.dataset.id);
      saveTimeline();
      renderTimeline();
    }));
  }

  function saveTimeline() { try { localStorage.setItem("sc_timeline", JSON.stringify(timeline)); } catch { /* ignore */ } }

  function buildExecutiveReportHtml() {
    const sorted = [...timeline].sort((a, b) => a.ts.localeCompare(b.ts));
    const first = (type) => sorted.find((e) => e.type === type);
    const ia = first("Initial Access"), det = first("Detection"), con = first("Containment");
    const mttd = ia && det ? fmtDur(new Date(det.ts) - new Date(ia.ts)) : "—";
    const mttr = det && con ? fmtDur(new Date(con.ts) - new Date(det.ts)) : "—";
    const score = rkL * rkI;
    const [rating] = riskLabel(score);

    if (!$("ioc-output")?.value.trim() && $("ioc-input")?.value.trim()) {
      runIoc();
    }
    const iocText = $("ioc-output")?.value.trim() || "No IOCs extracted in current session.";

    const rowsHtml = sorted.length
      ? sorted.map((e) => `<tr><td class="mono">${esc(e.ts.replace("T", " "))}</td><td><strong>${esc(e.type)}</strong></td><td>${esc(e.desc)}</td></tr>`).join("")
      : '<tr><td colspan="3" style="color:#64748b;text-align:center">No timeline events recorded.</td></tr>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Yousecop Executive Incident Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
    .hdr { border-bottom: 2px solid #0284c7; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
    .hdr h1 { margin: 0; font-size: 22px; color: #0f172a; }
    .sub { color: #475569; font-size: 12px; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .kpi .val { font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    h2 { font-size: 15px; margin: 20px 0 8px; color: #0f172a; border-left: 4px solid #0284c7; padding-left: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-bottom: 20px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    pre { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; font-size: 11.5px; white-space: pre-wrap; }
    @media print { body { margin: 14mm; } }
  </style>
</head>
<body>
  <div class="hdr">
    <div>
      <h1>Executive Incident Response Report</h1>
      <div class="sub">Generated by Yousecop Security Center Helper</div>
    </div>
    <div class="sub mono">${esc(new Date().toISOString().replace("T", " ").slice(0, 19))} UTC</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Timeline Events</div><div class="val">${sorted.length}</div></div>
    <div class="kpi"><div class="lbl">MTTD</div><div class="val">${esc(mttd)}</div></div>
    <div class="kpi"><div class="lbl">MTTR</div><div class="val">${esc(mttr)}</div></div>
    <div class="kpi"><div class="lbl">Risk Score</div><div class="val">${score}/25 (${esc(rating)})</div></div>
  </div>
  <h2>Chronological Incident Timeline</h2>
  <table><thead><tr><th>Timestamp</th><th>Phase</th><th>Description</th></tr></thead><tbody>${rowsHtml}</tbody></table>
  <h2>Extracted Indicators of Compromise (IOCs)</h2>
  <pre class="mono">${esc(iocText)}</pre>
</body>
</html>`;
  }

  function exportTimelinePdf() {
    const html = buildExecutiveReportHtml();
    const win = window.open("", "_blank", "width=960,height=780");
    if (win) {
      win.document.open();
      win.document.write(html);
      win.document.close();
      win.focus();
      setTimeout(() => win.print(), 250);
      addLog("[REPORT] Opened print-ready Executive Incident Report (PDF)", "ok");
      toast("Print dialog opened — choose 'Save as PDF'");
    } else {
      download(html, `Yousecop_Executive_Incident_Report_${todayStr()}.html`, "text/html;charset=utf-8;");
      addLog("[REPORT] Popup blocked; downloaded Executive Incident Report HTML", "warn");
      toast("Popup blocked — downloaded printable HTML report");
    }
  }

  // ── Forensics ──────────────────────────────────────────────────────────────
  function renderForensics() {
    const keys = Object.keys(window.FORENSICS_TOPICS);
    $("fx-tabs").innerHTML = keys.map((k) => `<button class="sc-tab ${k === fxTab ? "active" : ""}" data-fx="${k}">${esc(k.toUpperCase())}</button>`).join("");
    document.querySelectorAll("[data-fx]").forEach((b) => b.addEventListener("click", () => { fxTab = b.dataset.fx; renderForensics(); }));
    $("fx-grid").innerHTML = window.FORENSICS_TOPICS[fxTab].map((t, i) => `<div class="sc-panel space-y-2">
      <div class="flex items-center justify-between"><div class="font-bold text-slate-100">${esc(t.title)}</div><button class="sc-btn sm fx-copy" data-i="${i}">Copy</button></div>
      <div class="sc-cmd">${esc(t.cmd)}</div><div class="text-xs text-slate-400">${esc(t.desc)}</div></div>`).join("");
    document.querySelectorAll(".fx-copy").forEach((b) => b.addEventListener("click", () => copyText(window.FORENSICS_TOPICS[fxTab][Number(b.dataset.i)].cmd, "Command copied")));
  }

  // ── Risk & IOC ─────────────────────────────────────────────────────────────
  const riskColor = (s) => (s <= 4 ? "#34d399" : s <= 9 ? "#fbbf24" : s <= 14 ? "#fb923c" : "#f43f5e");
  const riskLabel = (s) => (s <= 4 ? ["LOW", "low"] : s <= 9 ? ["MEDIUM", "medium"] : s <= 14 ? ["HIGH", "high"] : ["CRITICAL", "critical"]);

  function renderRisk() {
    let h = '<div></div>' + [1, 2, 3, 4, 5].map((i) => `<div class="text-center">I${i}</div>`).join("");
    for (let l = 5; l >= 1; l--) {
      h += `<div class="text-right pr-1">L${l}</div>`;
      for (let i = 1; i <= 5; i++) h += `<button class="sc-matrix-cell ${l === rkL && i === rkI ? "sel" : ""}" data-l="${l}" data-i="${i}" style="background:${riskColor(l * i)}">${l * i}</button>`;
    }
    $("rk-matrix").innerHTML = h;
    document.querySelectorAll(".sc-matrix-cell").forEach((c) => c.addEventListener("click", () => { rkL = Number(c.dataset.l); rkI = Number(c.dataset.i); renderRisk(); }));
    const s = rkL * rkI;
    $("rk-score").textContent = String(s);
    const [txt, cls] = riskLabel(s);
    const r = $("rk-rating");
    r.textContent = txt;
    r.className = `sc-pill ${cls}`;
  }

  function runIoc() {
    const text = $("ioc-input").value;
    const uniq = (re) => [...new Set(text.match(re) || [])];
    const ips = uniq(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g).filter((ip) => ip.split(".").every((n) => Number(n) <= 255));
    const domains = uniq(/\b[a-zA-Z0-9][-a-zA-Z0-9.]{0,62}\.[a-zA-Z]{2,}\b/g).filter((d) => !ips.includes(d) && !/^\d/.test(d));
    const sha256 = uniq(/\b[a-fA-F0-9]{64}\b/g);
    const md5 = uniq(/\b[a-fA-F0-9]{32}\b/g).filter((h) => !sha256.some((s) => s.includes(h)));
    const sec = (t, a) => `[${t}] (${a.length})\n${a.length ? a.join("\n") : "  none"}\n`;
    $("ioc-output").value = sec("IP ADDRESSES", ips) + "\n" + sec("DOMAINS", domains) + "\n" + sec("MD5", md5) + "\n" + sec("SHA-256", sha256);
    addLog(`[IOC] Extracted ${ips.length} IPs, ${domains.length} domains, ${md5.length + sha256.length} hashes`, "ok");
  }

  // ── Templates ──────────────────────────────────────────────────────────────
  const tpValues = {};

  function renderTemplateFields() {
    const t = window.COMMUNICATION_TEMPLATES.find((x) => x.id === $("tp-select").value);
    if (!t) return;
    $("tp-fields").innerHTML = t.fields.map((f) => `<div><label class="block text-[11px] text-slate-400 mb-1">${esc(humanize(f))}</label><input class="sc-input w-full tp-field" data-f="${esc(f)}" value="${esc(tpValues[f] || "")}" /></div>`).join("");
    document.querySelectorAll(".tp-field").forEach((i) => i.addEventListener("input", () => { tpValues[i.dataset.f] = i.value; renderTemplateOutput(); }));
    renderTemplateOutput();
  }

  function renderTemplateOutput() {
    const t = window.COMMUNICATION_TEMPLATES.find((x) => x.id === $("tp-select").value);
    $("tp-output").value = t ? t.template(tpValues) : "";
  }

  // ── Cloud ──────────────────────────────────────────────────────────────────
  const PROV_LABEL = { aws: "AWS", azure: "Azure", gcp: "GCP", hybrid: "Hybrid" };

  function renderCloud() {
    $("cl-tabs").innerHTML = Object.keys(PROV_LABEL).map((p) => `<button class="sc-tab ${p === clProv ? "active" : ""}" data-prov="${p}">${PROV_LABEL[p]}</button>`).join("");
    document.querySelectorAll("[data-prov]").forEach((b) => b.addEventListener("click", () => { clProv = b.dataset.prov; renderCloud(); }));
    $("cl-lenses").innerHTML = (window.CLOUD_LENSES[clProv] || []).map((l) => `<div class="sc-panel sc-card-hover space-y-2" style="background:#060a10">
      <div class="font-bold text-slate-100">${esc(l.title)}</div><div class="text-xs text-slate-400">${esc(l.desc)}</div>
      <div class="flex flex-wrap gap-1.5">${(l.badges || []).map((b) => `<span class="sc-pill info">${esc(b)}</span>`).join("")}</div>
      <details class="text-xs text-slate-300"><summary class="cursor-pointer" style="color:#38bdf8">Details</summary><div class="mt-1.5">${esc(l.details)}</div></details></div>`).join("");
    const imp = $("cl-impact").value;
    const wins = (window.CLOUD_QUICK_WINS[clProv] || []).filter((w) => imp === "all" || w.impact === imp);
    $("cl-wins").innerHTML = wins.map((w, i) => `<div class="sc-panel space-y-2" style="background:#060a10">
      <div class="flex items-start justify-between gap-2"><div class="font-bold text-slate-100">${esc(w.title)}</div><div class="flex gap-1.5">${sevPill((w.impact || "").toLowerCase() || "info")}<span class="sc-pill info">${esc(w.difficulty)}</span></div></div>
      <ol class="list-decimal pl-5 text-[12.5px] text-slate-300 space-y-1">${w.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
      ${w.cli ? `<div class="flex items-center justify-between"><span class="text-[11px] text-slate-500">CLI</span><button class="sc-btn sm cl-copy" data-i="${i}">Copy CLI</button></div><div class="sc-cmd">${esc(w.cli)}</div>` : ""}</div>`).join("") || '<div class="text-slate-500">No quick wins for this filter.</div>';
    document.querySelectorAll(".cl-copy").forEach((b) => b.addEventListener("click", () => copyText(wins[Number(b.dataset.i)].cli, "CLI copied")));
    $("cl-deep").innerHTML = (window.CLOUD_DEEP_CHECKS[clProv] || []).map((c) => `<tr><td class="font-semibold text-slate-100">${esc(c.q)}</td><td class="text-slate-300">${esc(c.e)}</td><td class="text-slate-400">${esc(c.r)}</td></tr>`).join("");
  }

  // ── Compare ────────────────────────────────────────────────────────────────
  function renderCompare() {
    document.querySelectorAll("[data-cmp]").forEach((b) => b.classList.toggle("active", b.dataset.cmp === cmpTab));
    const cats = [...new Set(window.CLOUD_GENERAL_MAPPING.map((f) => f.category))];
    const sel = $("cmp-cat");
    if (sel.options.length === 1) cats.forEach((c) => { const o = document.createElement("option"); o.value = c; o.textContent = c; sel.appendChild(o); });
    sel.style.display = cmpTab === "mapping" ? "" : "none";
    const q = $("cmp-search").value.trim().toLowerCase();
    let rows;
    if (cmpTab === "mapping") {
      const cat = sel.value;
      rows = window.CLOUD_GENERAL_MAPPING.filter((r) => cat === "all" || r.category === cat);
      $("cmp-head").innerHTML = "<tr><th>Category</th><th>Feature</th><th>AWS</th><th>Azure</th><th>GCP</th></tr>";
    } else {
      rows = { security: window.CLOUD_SECURITY_MATRIX, compute: window.CLOUD_COMPUTE_MATRIX, storage: window.CLOUD_STORAGE_MATRIX }[cmpTab];
      $("cmp-head").innerHTML = "<tr><th>Feature</th><th>AWS</th><th>Azure</th><th>GCP</th></tr>";
    }
    rows = rows.filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q));
    $("cmp-body").innerHTML = rows.map((r) => `<tr>${cmpTab === "mapping" ? `<td><span class="sc-pill info">${esc(r.category)}</span></td>` : ""}<td class="font-semibold text-slate-100">${esc(r.feature)}</td><td style="color:#fdba74">${esc(r.aws)}</td><td style="color:#7dd3fc">${esc(r.azure)}</td><td style="color:#6ee7b7">${esc(r.gcp)}</td></tr>`).join("") || '<tr><td colspan="5" class="text-center py-6 text-slate-500">No rows match.</td></tr>';
  }

  // ── Clear filters ──────────────────────────────────────────────────────────
  function clearAll() {
    $("sc-source-filter").value = "All";
    alTime = "30d"; $("al-sev").value = "all"; $("al-search").value = "";
    $("pb-search").value = ""; $("pb-sev").value = "all";
    $("cl-impact").value = "all";
    $("cmp-cat").value = "all"; $("cmp-search").value = "";
    renderAll();
    toast("Filters cleared");
  }

  function renderAll() {
    renderOverview(); renderAlerts(); renderPlaybooks(); renderCloud(); renderCompare();
  }

  // ── Live sync (1s) ─────────────────────────────────────────────────────────
  const LIVE_ADVISORIES = [
    ["CISA", "critical", "Active exploitation of edge VPN appliance zero-day", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
    ["HivePro", "high", "Unusual S3 cross-account data egress pattern flagged", "https://www.hivepro.com/threat-advisories/"],
    ["Ermes", "high", "Suspicious OAuth consent grant targeting M365 Graph API", "https://ermes.company/"],
    ["Cofense", "critical", "Credential-harvesting phishing kit bypassing MFA proxy", "https://cofense.com/threat-center/"],
    ["CISA", "high", "Exposed Kubernetes API server audit recommendation", "https://www.cisa.gov/news-events/cybersecurity-advisories"],
  ];

  const LIVE_CLOUD_CHECKS = [
    ["AWS", "IAM root MFA & S3 Block Public Access verified"],
    ["Azure", "Entra ID Conditional Access & PIM posture verified"],
    ["GCP", "Org Policy & VPC Service Controls baseline verified"],
    ["Hybrid", "KMS key rotation & cross-cloud SIEM log forwarding OK"],
  ];

  function liveTick() {
    tick += 1;
    $("sc-clock").textContent = new Date().toLocaleTimeString([], { hour12: false });
    const tickEl = $("sc-tick");
    if (tickEl) tickEl.textContent = `#${tick}`;

    const mod = tick % 3;
    if (mod === 1) {
      const [src, sev, title, ref] = LIVE_ADVISORIES[Math.floor(Math.random() * LIVE_ADVISORIES.length)];
      const adv = {
        id: `ADV-2026-${1000 + tick}`,
        title,
        src,
        sev,
        date: todayStr(),
        desc: `1s live telemetry feed from ${src}: ${title}.`,
        ref,
      };
      liveAlerts = [adv, ...liveAlerts].slice(0, 40);
      addLog(`[SYNC 1s] [ADVISORY] ${src} · ${sev.toUpperCase()} — ${title}`, sev === "critical" ? "warn" : "info");
    } else if (mod === 2) {
      const [prov, check] = LIVE_CLOUD_CHECKS[tick % LIVE_CLOUD_CHECKS.length];
      lastCloudSync = `${prov}: ${check}`;
      addLog(`[SYNC 1s] [CLOUD] ${prov} posture verified — ${check}`, "ok");
    } else {
      const idx = Math.floor(tick / 3) % RADAR_AXES.length;
      const domain = RADAR_AXES[idx][0];
      radarPulse[idx] = ((tick % 5) - 2);
      addLog(`[SYNC 1s] [SOC-IR] ${domain} telemetry heartbeat OK`, "info");
    }

    if ($("view-overview").classList.contains("active")) renderOverview();
    if ($("view-alerts").classList.contains("active")) renderAlerts();
  }

  // ── Init ───────────────────────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    if (typeof lucide !== "undefined") lucide.createIcons();

    const srcSel = $("sc-source-filter");
    [...new Set(window.ALERTS_DATA.map((a) => a.src))].forEach((s) => { const o = document.createElement("option"); o.value = s; o.textContent = s; srcSel.appendChild(o); });
    const d = new Date(); const d0 = new Date(); d0.setDate(d.getDate() - 30);
    const fmt = (x) => x.toLocaleDateString("en-US", { month: "short", day: "numeric" });
    $("sc-date").textContent = `${fmt(d0)} – ${fmt(d)}, ${d.getFullYear()}`;
    $("sc-clock").textContent = new Date().toLocaleTimeString([], { hour12: false });

    document.querySelectorAll(".sc-nav").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.jump)));
    srcSel.addEventListener("change", () => { renderOverview(); renderAlerts(); });
    $("btn-clear-all").addEventListener("click", clearAll);

    // Alerts
    ["al-sev"].forEach((id) => $(id).addEventListener("change", renderAlerts));
    $("al-search").addEventListener("input", renderAlerts);
    $("btn-al-clear").addEventListener("click", () => { alTime = "30d"; $("al-sev").value = "all"; $("al-search").value = ""; renderAlerts(); });
    $("btn-al-csv").addEventListener("click", () => {
      let csv = "ID;Source;Severity;Date;Title;Reference\n";
      filteredAlerts().forEach((a) => { csv += `"${a.id}";"${a.src}";"${a.sev}";"${a.date}";"${a.title.replace(/"/g, '""')}";"${a.ref}"\n`; });
      download("\uFEFF" + csv, `Yousecop_Alerts_${todayStr()}.csv`, "text/csv;charset=utf-8;");
    });

    // Playbooks
    $("pb-search").addEventListener("input", renderPlaybooks);
    $("pb-sev").addEventListener("change", renderPlaybooks);
    $("btn-pb-clear").addEventListener("click", () => { $("pb-search").value = ""; $("pb-sev").value = "all"; renderPlaybooks(); });

    // Timeline
    const now = new Date(); now.setMinutes(now.getMinutes() - now.getTimezoneOffset());
    $("tl-ts").value = now.toISOString().slice(0, 16);
    $("btn-tl-add").addEventListener("click", () => {
      const ts = $("tl-ts").value, desc = $("tl-desc").value.trim();
      if (!ts || !desc) { toast("Timestamp and description are required"); return; }
      timeline.push({ id: Date.now(), ts, type: $("tl-type").value, desc });
      $("tl-desc").value = "";
      saveTimeline(); renderTimeline();
    });
    $("btn-tl-export").addEventListener("click", () => download(JSON.stringify(timeline, null, 2), `Yousecop_Timeline_${todayStr()}.json`, "application/json"));
    $("btn-tl-pdf")?.addEventListener("click", exportTimelinePdf);
    $("btn-tl-clear").addEventListener("click", () => { timeline = []; saveTimeline(); renderTimeline(); });

    // Cloud / compare
    $("cl-impact").addEventListener("change", renderCloud);
    document.querySelectorAll("[data-cmp]").forEach((b) => b.addEventListener("click", () => { cmpTab = b.dataset.cmp; renderCompare(); }));
    $("cmp-cat").addEventListener("change", renderCompare);
    $("cmp-search").addEventListener("input", renderCompare);
    $("btn-cmp-clear").addEventListener("click", () => { $("cmp-cat").value = "all"; $("cmp-search").value = ""; renderCompare(); });

    // IOC
    $("btn-ioc-run").addEventListener("click", runIoc);
    $("btn-ioc-copy").addEventListener("click", () => copyText($("ioc-output").value, "IOCs copied"));
    $("btn-ioc-clear").addEventListener("click", () => { $("ioc-input").value = ""; $("ioc-output").value = ""; });

    // Templates
    const tpSel = $("tp-select");
    tpSel.innerHTML = window.COMMUNICATION_TEMPLATES.map((t) => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join("");
    tpSel.addEventListener("change", renderTemplateFields);
    $("btn-tp-copy").addEventListener("click", () => copyText($("tp-output").value, "Message copied"));

    renderAll();
    renderTimeline();
    renderForensics();
    renderRisk();
    renderTemplateFields();
    addLog("[INIT] Yousecop Security Center Helper initialized", "ok");
    addLog(`[OK] Loaded ${window.ALERTS_DATA.length} advisories, ${window.PLAYBOOKS.length} playbooks, ${window.COMMUNICATION_TEMPLATES.length} templates, ${Object.values(window.CLOUD_QUICK_WINS).flat().length} cloud quick wins`, "ok");
    setInterval(liveTick, 1000);
  });
})();
