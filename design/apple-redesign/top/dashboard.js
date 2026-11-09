/* Dashboard: the verdict screen. Verdict, order of work, the criticals, one chart whose days lead to Story. */
(function () {
  const I = FS.icon, { sev, F } = D, V = window.VARIANT || "";
  const lenses = [["Compromise", 20, true, ["Connection to a flagged address +10", "Known-bad or flagged file hash +8", "Persistence from a user folder +6", "High-risk linked activity +6", "Remote run or account abuse +5", "Suspicious command +3"]], ["Concealment and anti-forensics", 20, true, ["Event log cleared +6", "Wiper configured +5", "Download deleted after use +4", "Tor or anonymity tool +4", "Encrypted container tool +4", "VPN app +2"]], ["Content of interest", 20, false, ["Hash-set match +10", "Flagged file arrived or opened +6", "Keyword hit in user files +4"]], ["Money and crypto", 18, false, ["Crypto address on watchlist +10", "Wallet apps and files +5", "Valid financial identifiers +3"]], ["Data movement", 7, false, ["Peer-to-peer client +4", "Cloud-sync folder +3"]]];
  const iocProc = F.find((f) => f.rule === "IOCPROC"), c2 = F.find((f) => f.rule === "C2ORIGIN");
  const crits = [
    ["fde", "Full-disk encryption is active on C:", "BitLocker, XTS-AES 128, unlocked right now. After a power-off the disk is unreadable without the recovery key.", "Open details", "fde"],
    ["ioc", "A known-bad program is running", "syshelper.exe from AppData\\Local\\Temp, started 21 Oct 12:31 UTC under the account Priyanshu.", "See running processes", iocProc.i],
    ["ioc", "A live connection to a flagged address", "svchost-update.exe is connected to 203.0.113.50:443 right now.", "See live connections", c2.i]
  ];
  const critRow = (c) => `<button class="crit" data-crit="${c[4]}"><span>${sev("critical", c[0])}</span><span><span class="t-body w6" style="display:block">${c[1]}</span><span class="t-subhead c-2" style="display:block;margin-top:2px;max-width:60ch">${c[2]}</span></span><span class="link t-subhead">${c[3]} ${I("chevron").replace("<svg", '<svg style="display:inline;width:12px;height:12px;vertical-align:-1px"')}</span></button>`;
  const order = [["Capture memory", "Before shutdown. It may hold the BitLocker key."], ["Cut the network link", "Stops the live connection without powering off."], ["Image C: while unlocked", "Or collect the recovery key from the account."], ["Seize D: and the container", "The VeraCrypt volume needs its key or passphrase."]];

  /* days: one source, derived from findings */
  const d0 = Date.parse("2026-08-31T00:00:00Z"), N = 52, DAY = 864e5;
  const days = Array.from({ length: N }, (_, i) => ({ i, key: new Date(d0 + i * DAY).toISOString().slice(0, 10), medium: 0, high: 0, critical: 0 }));
  F.forEach((f) => { days[Math.floor((f.ms - d0) / DAY)][f.sev]++; });
  const tot = (d) => d.medium + d.high + d.critical;
  let W = 1100; const L = 32, B = 28, T = 10;
  let a = 0, b = N - 1, expanded = false;
  const dayTip = (d) => `<div class="tt">${D.dm(Date.parse(d.key + "T00:00:00Z"))} 2026</div>${tot(d) ? ["critical", "high", "medium"].filter((k) => d[k]).map((k) => `<div class="tl"><span><i class="sevdot ${k}"></i> ${D.sevName[k]}${k === "critical" ? ", live" : ""}</span><b>${d[k]}</b></div>`).join("") + `<div class="t-footnote c-3" style="margin-top:6px">${tot(d)} finding${tot(d) > 1 ? "s" : ""}. Click to open this day in Story.</div>` : `<div class="t-footnote c-3">No findings</div>`}`;
  function draw() {
    W = svg.clientWidth || W;
    const H = expanded ? 420 : 250, vis = days.slice(a, b + 1), mx = Math.max(4, ...vis.map(tot)), nice = mx <= 6 ? 2 : mx <= 12 ? 4 : 5, top = Math.ceil(mx / nice) * nice;
    const bw = (W - L) / vis.length, Y = (v) => T + (H - B - T) * (1 - v / top);
    let g = "", bars = "";
    for (let v = 0; v <= top; v += nice) g += `<line class="grid-line" x1="${L}" x2="${W}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${L - 8}" y="${Y(v) + 4}" text-anchor="end">${v}</text>`;
    const step = vis.length > 30 ? 7 : vis.length > 14 ? 3 : 1;
    vis.forEach((d, k) => {
      const w = Math.max(2, Math.min(34, bw - Math.min(4, bw * .2))), x = L + k * bw; let y = H - B;
      [["medium", "var(--sev-medium)"], ["high", "var(--sev-high)"], ["critical", "var(--sev-critical)"]].forEach(([s, c]) => { if (!d[s]) return; const h = (H - B - T) * d[s] / top; y -= h; bars += `<rect class="bar" x="${x + (bw - w) / 2}" y="${y}" width="${w}" height="${h}" rx="${Math.min(3, w / 3)}" fill="${s === "critical" ? "url(#hatch)" : c}" ${s === "critical" ? 'stroke="var(--sev-critical)" stroke-width="1"' : ""}/>`; });
      bars += `<rect class="hit daybar" data-day="${d.i}" x="${x}" y="${T}" width="${bw}" height="${H - B - T}" fill="transparent" tabindex="0" role="img" aria-label="${D.dm(Date.parse(d.key + "T00:00:00Z"))}: ${tot(d)} findings"/>`;
      if ((k % step === 0) || vis.length <= 8) g += `<text x="${x + bw / 2}" y="${H - 8}" text-anchor="middle">${D.dm(Date.parse(d.key + "T00:00:00Z"))}</text>`;
    });
    const si = N - 1 - a; const scanX = si >= 0 && N - 1 <= b ? L + (N - 1 - a + 1) * bw : null;
    const scan = scanX ? `<line x1="${scanX - .5}" x2="${scanX - .5}" y1="${T}" y2="${H - B}" stroke="var(--tint)" stroke-dasharray="3 4" stroke-width="1.2"/><text x="${scanX - 8}" y="${T + 12}" text-anchor="end" style="fill:var(--tint-strong)">Scan taken</text>` : "";
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.innerHTML = `<defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="rgba(255,77,94,.4)"/><rect width="3" height="6" fill="var(--sev-critical)"/></pattern></defs>${g}${bars}${scan}<rect class="sel-rect" id="sel" height="${H - B - T}" y="${T}" width="0" rx="4"/>`;
    sub.textContent = `${D.dm(Date.parse(days[a].key + "T00:00:00Z"))} to ${D.dm(Date.parse(days[b].key + "T00:00:00Z"))} 2026 (UTC). ${vis.reduce((s, d) => s + tot(d), 0)} findings in view.`;
    tools.zin.disabled = b - a < 4; tools.zout.disabled = tools.reset.disabled = a === 0 && b === N - 1;
  }
  const zoom = (f) => { const c = (a + b) / 2, half = Math.max(2, Math.round((b - a + 1) * f / 2)); a = Math.max(0, Math.round(c - half)); b = Math.min(N - 1, Math.round(c + half) - 1 + (f > 1 ? 1 : 0)); if (f > 1 && (b - a) >= N - 2) { a = 0; b = N - 1; } draw(); };
  let svg, sub, tools, card, scrimEl;
  const setExpanded = (on) => { expanded = on; card.classList.toggle("viz-expanded", on); if (on) { scrimEl = document.body.appendChild(Object.assign(document.createElement("div"), { className: "scrim in" })); scrimEl.style.zIndex = 49; scrimEl.onclick = () => setExpanded(false); } else if (scrimEl) scrimEl.remove(); tools.exp.setAttribute("aria-label", on ? "Close expanded view" : "Expand"); draw(); };

  const whyHTML = `<div class="sheet-head"><div style="flex:1"><h2 class="t-title3 sheet-title">How Seize was decided</h2><div class="t-subhead c-3 sheet-sub">Five lenses, each capped at 20 points. 70 or more means seize.</div></div><button class="btn round" data-close aria-label="Close details">${I("x")}</button></div><div class="sheet-body">${lenses.map((l) => `<h3 class="sheet-h" style="display:flex;justify-content:space-between"><span>${l[0]}</span><span class="num c-3">${l[1]} of 20${l[2] ? ", capped" : ""}</span></h3><div class="inset t-subhead">${l[3].map((x) => `<div class="inset-row" style="display:flex;justify-content:space-between"><span class="c-2">${x.replace(/ \+\d+$/, "")}</span><b class="num w6">${x.match(/\+\d+$/)[0]}</b></div>`).join("")}</div>`).join("")}<h3 class="sheet-h">Confidence</h3><p class="t-subhead c-2 sheet-p">High. All 11 modules ran with elevation. Memory was not captured, so process findings come from the live process list only.</p></div><div class="sheet-foot"><a class="btn primary grow" href="correlation.html">Review ${D.total} findings</a></div>`;
  const openWhy = (inst) => FS.sheet.open({ label: "How Seize was decided", html: whyHTML, instant: inst });
  const orderHTML = `<div class="sheet-head"><div style="flex:1"><h2 class="t-title3 sheet-title">Capture memory first</h2><div class="t-subhead c-3 sheet-sub">Why this comes before everything else</div></div><button class="btn round" data-close aria-label="Close details">${I("x")}</button></div><div class="sheet-body"><p class="t-body c-2 sheet-p">C: is encrypted with BitLocker and is unlocked now. Memory can hold the volume key, the running copy of syshelper.exe, and the open connection. All of it is lost at power-off.</p><h3 class="sheet-h">Then</h3><ol class="steps">${order.slice(1).map((o) => `<li><span class="node"></span><div><b class="t-body w6">${o[0]}</b><div class="t-subhead c-2">${o[1]}</div></div></li>`).join("")}</ol></div><div class="sheet-foot"><button class="btn primary grow" data-close>Got it</button></div>`;

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Dashboard</h1><p>The verdict and what to do about it. Linked acts are in Correlation, time order in Story, device facts in Machine summary.</p></div><div class="flex gap2"><span class="chip">${I("shield")}All 11 modules ran</span><span class="chip">${I("key")}Elevated scan</span></div></div>
  <section class="card hero"><div class="hero-grid"><div>
    <div class="hero-eyebrow"><span class="sevdot critical" aria-hidden="true"></span><span class="t-subhead c-2 w5">Triage verdict for DESKTOP-69AG4NE</span></div>
    <h2>Seize</h2><p class="t-callout c-2">Score 85 of 100. Active disk encryption and two live indicators mean evidence can vanish at power-off.</p>
    <div class="hero-actions"><button class="btn primary" id="advice">Capture memory first${I("chevron")}</button><a class="btn" href="correlation.html">Review ${D.total} findings</a><button class="btn ghost" id="why">How this was decided</button></div>
    <p class="t-subhead c-3 hero-note">Not examined: memory (RAM) and deleted-file recovery. <a class="link" href="machine-summary.html#coverage">See coverage</a></p></div>
    <div class="stack gap5" id="lenses">${lenses.map((l, i) => `<div class="lens" data-l="${i}" tabindex="0"><span class="t-subhead w5">${l[0]}</span><span class="t-subhead num"><b class="w6">${l[1]}</b><span class="c-3"> of 20${l[2] ? ", capped" : ""}</span></span><div class="meter"><i style="width:${l[1] * 5}%"></i></div></div>`).join("")}</div></div></section>

  <div class="section-h"><h2>Order of work</h2><span class="aside">Because the disk is unlocked and a connection is live</span></div>
  <ol class="order" style="margin:0;padding:0">${order.map((o, i) => `<li><span class="n">${i + 1}</span><b>${o[0]}</b><span class="d">${o[1]}</span></li>`).join("")}</ol>

  <div class="section-h"><h2>The three critical items</h2><span class="aside">${D.count(F, "critical") + 1} live or active, open one for evidence</span></div>
  <div class="card" style="padding:12px" id="crits">${crits.map(critRow).join("")}</div>

  <div class="section-h"><h2>Findings by day</h2><span class="aside">${D.total} findings: ${D.count(F, "critical")} Critical, ${D.count(F, "high")} High, ${D.count(F, "medium")} Medium</span></div>
  <div class="card" id="chartcard"><div class="card-head"><div><h3>When the findings happened</h3><p class="sub" id="sub"></p></div>
    <div class="viz-tools" role="toolbar" aria-label="Chart view"><button id="zin" aria-label="Zoom in">${I("zoomIn")}</button><button id="zout" aria-label="Zoom out">${I("zoomOut")}</button><button id="reset" aria-label="Reset view">${I("reset")}</button><button id="exp" aria-label="Expand">${I("expand")}</button></div></div>
    <div class="chart-wrap"><svg class="chart" id="chart" role="group" aria-label="Findings per day, stacked by severity. Each bar is a day."></svg></div>
    <div class="legend" style="margin-top:14px"><span><i class="fill-critical" style="background:var(--hatch-ioc)"></i>Critical, live indicator</span><span><i class="fill-high"></i>High</span><span><i class="fill-medium"></i>Medium</span><span class="c-3">Drag across days to zoom. Click a day to see it in Story.</span></div></div>

  <div class="footline"><span><b>48,312</b> facts collected</span><span><b>1.28 M</b> items examined</span><span><b>6 min 42 s</b> scan time</span><span><b>11</b> modules, elevated</span><a class="link" href="#">Open Scan integrity</a></div>`;
  FS.mount({ page: "dashboard" });
  svg = document.getElementById("chart"); sub = document.getElementById("sub"); card = document.getElementById("chartcard");
  tools = { zin: document.getElementById("zin"), zout: document.getElementById("zout"), reset: document.getElementById("reset"), exp: document.getElementById("exp") };
  tools.zin.onclick = () => zoom(.5); tools.zout.onclick = () => zoom(2); tools.reset.onclick = () => { a = 0; b = N - 1; draw(); }; tools.exp.onclick = () => setExpanded(!expanded);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && expanded) setExpanded(false); });
  draw();
  FS.tip.bind(svg, ".daybar", (t) => dayTip(days[+t.dataset.day]));
  FS.tip.bind(document.getElementById("lenses"), ".lens", (t) => `<div class="tt">${lenses[+t.dataset.l][0]}</div>${lenses[+t.dataset.l][3].map((x) => `<div class="tl"><span>${x.replace(/ \+\d+$/, "")}</span><b>${x.match(/\+\d+$/)[0]}</b></div>`).join("")}`);
  /* drag to zoom, click a day to go to Story */
  let sx = null;
  const idx = (e) => { const r = svg.getBoundingClientRect(), x = (e.clientX - r.left) / r.width * W, bw = (W - L) / (b - a + 1); return Math.max(a, Math.min(b, a + Math.floor((x - L) / bw))); };
  svg.addEventListener("pointerdown", (e) => { sx = idx(e); svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", (e) => { if (sx == null) return; const i = idx(e), bw = (W - L) / (b - a + 1), s = document.getElementById("sel"); s.setAttribute("x", L + (Math.min(sx, i) - a) * bw); s.setAttribute("width", (Math.abs(i - sx) + 1) * bw); FS.tip.hide(); });
  svg.addEventListener("pointerup", (e) => { if (sx == null) return; const i = idx(e), lo = Math.min(sx, i), hi = Math.max(sx, i); sx = null; if (hi - lo >= 1) { a = lo; b = hi; draw(); } else if (tot(days[i])) location.href = `story.html#day=${days[i].key}`; });
  svg.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.dataset.day && tot(days[+e.target.dataset.day])) location.href = `story.html#day=${days[+e.target.dataset.day].key}`; });
  document.getElementById("crits").addEventListener("click", (e) => { const c = e.target.closest("[data-crit]"); if (!c) return; if (c.dataset.crit === "fde") Find.fde(); else Find.open(F[+c.dataset.crit]); });
  document.getElementById("advice").onclick = () => FS.sheet.open({ label: "Capture memory first", html: orderHTML });
  document.getElementById("why").onclick = () => openWhy();
  if (V === "why") openWhy(true);
  if (V === "hover") window.__demo = () => { const r = svg.querySelector('[data-day="49"]'); FS.tip.showFor(r, dayTip(days[49]), "side"); };
  window.__ready = true;
})();
