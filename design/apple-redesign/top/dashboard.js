/* Dashboard: verdict first, then what to do, then evidence in context. */
(function () {
  const I = FS.icon, { sev } = D;
  const lenses = [["Compromise", 20, true], ["Concealment and anti-forensics", 20, true], ["Content of interest", 20, false], ["Money and crypto", 18, false], ["Data movement", 7, false]];
  const lensRow = (l) => `<div style="display:grid;grid-template-columns:1fr auto;gap:6px 12px;align-items:end">
      <span class="t-subhead w5">${l[0]}</span><span class="t-subhead num"><b class="w6">${l[1]}</b><span class="c-3"> of 20${l[2] ? ", capped" : ""}</span></span>
      <div class="meter" style="grid-column:1/3"><i style="width:${l[1] * 5}%"></i></div></div>`;

  const act = [
    ["fde", "Full-disk encryption is active on C:", "BitLocker, XTS-AES 128, currently unlocked. If the machine powers off the disk becomes unreadable without the recovery key.", "Acquire memory first"],
    ["ioc", "A known-bad program is running", "syshelper.exe from AppData\\Local\\Temp, started 21 Oct 12:31 UTC under the account Priyanshu.", "See the process"],
    ["ioc", "A live connection to a flagged address", "svchost-update.exe is connected to 203.0.113.50:443 right now.", "See the connection"]
  ].map((a) => `<div class="row" style="align-items:flex-start;padding:16px"><div style="padding-top:1px">${sev("critical", a[0])}</div>
      <div class="grow" style="white-space:normal"><div class="t-body w6">${a[1]}</div><div class="t-subhead c-2" style="margin-top:2px;max-width:58ch">${a[2]}</div></div>
      <button class="btn ghost">${a[3]}${I("chevron")}</button></div>`).join("");

  const mods = [["Windows artifacts", 19420], ["Event logs", 11206], ["Registry", 7318], ["Browser data", 4972], ["File system timeline", 3844], ["Network state", 1207], ["Scanners", 197], ["Encryption", 148]];
  const maxM = mods[0][1];
  const modRows = mods.map((m) => `<div class="bar-row" style="height:38px"><span class="c-2">${m[0]}</span><div class="track"><i style="width:${Math.max(1.5, m[1] / maxM * 100)}%"></i></div><span class="val">${FS.fmt(m[1])}</span></div>`).join("");

  const sevRows = [["critical", "fde", "Critical, encryption", 1], ["critical", "ioc", "Critical, live indicator", 2], ["high", "", "High", 14], ["medium", "", "Medium", 61], ["low", "", "Low", 183]].map((r) =>
    `<div class="bar-row" style="grid-template-columns:150px 1fr 40px;height:42px"><span class="c-2">${r[2]}</span><div class="track"><i class="${r[1] === "ioc" ? "fill-ioc" : "fill-" + r[0]}" style="width:${Math.max(5, r[3] / 183 * 100)}%;background-image:none;${r[1] === "ioc" ? "" : ""}"></i></div><span class="val">${r[3]}</span></div>`).join("").replace(/style="width:([\d.]+)%;background-image:none;"/g, 'style="width:$1%"');

  const grp = [["Programs and persistence", 9, 2, 7], ["Internet and downloads", 4, 2, 2], ["Accounts and sign-ins", 3, 1, 2], ["Hiding and cleanup", 4, 0, 4], ["Flagged-file matches", 3, 2, 1]].map((g) =>
    `<a class="row" href="correlation.html"><div class="grow"><div class="title">${g[0]}</div>
      <div style="display:flex;height:6px;border-radius:3px;overflow:hidden;gap:2px;margin-top:8px;width:${g[1] * 11}%;min-width:60px"><i class="fill-high" style="flex:${g[2]}"></i><i class="fill-medium" style="flex:${g[3]}"></i></div></div>
      <span class="t-body num w6">${g[1]}</span>${I("chevron", "chev")}</a>`).join("");

  /* flagged activity per day, 31 Aug to 21 Oct */
  const N = 52, W = 730, H = 250, L = 30, B = 26, T = 8, bw = (W - L) / N;
  const low = Array.from({ length: N }, (_, i) => (i * 7 + 3) % 5 === 0 ? 1 + (i % 3) : (i % 11 === 0 ? 1 : 0));
  const hi = Array(N).fill(0), me = Array(N).fill(0);
  hi[0] = 3; me[0] = 2; hi[8] = 1; me[8] = 1; hi[49] = 4; me[49] = 12; me[50] = 2; hi[51] = 1; me[51] = 2; low[49] = 6; low[0] = 2;
  const Y = (v) => T + (H - B - T) * (1 - v / 25);
  let bars = "", hit = -1;
  for (let i = 0; i < N; i++) {
    const x = L + i * bw + 1.2, w = bw - 2.4; let y = H - B;
    [[low[i], "var(--sev-low)"], [me[i], "var(--sev-medium)"], [hi[i], "var(--sev-high)"]].forEach(([v, c]) => { if (!v) return; const h = (H - B - T) * v / 25; y -= h; bars += `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="2" fill="${c}" ${i === 49 ? "" : 'opacity=".9"'}/>`; });
  }
  let grid = "";[0, 10, 20].forEach((v) => grid += `<line class="grid-line" x1="${L}" x2="${W}" y1="${Y(v)}" y2="${Y(v)}"/><text x="${L - 8}" y="${Y(v) + 4}" text-anchor="end">${v}</text>`);
  const M = ["Aug", "Sep", "Oct"];
  [[0, "31 Aug"], [7, "7 Sep"], [14, "14 Sep"], [21, "21 Sep"], [28, "28 Sep"], [35, "5 Oct"], [42, "12 Oct"], [49, "19 Oct"]].forEach(([i, t]) => grid += `<text x="${L + i * bw + bw / 2}" y="${H - 6}" text-anchor="middle">${t}</text>`);
  const x49 = L + 49 * bw + bw / 2, x51 = L + 51 * bw + bw / 2;
  const scanLine = `<line x1="${x51 + bw / 2}" x2="${x51 + bw / 2}" y1="${T}" y2="${H - B}" stroke="var(--tint)" stroke-dasharray="3 4" stroke-width="1.2"/><text x="${x51 + bw / 2 - 6}" y="${T + 10}" text-anchor="end" style="fill:var(--tint-strong)">Scan taken</text>`;
  const hover = `<line x1="${x49}" x2="${x49}" y1="${T}" y2="${H - B}" stroke="rgba(255,255,255,.35)" stroke-width="1"/><rect x="${L + 49 * bw - 1}" y="${T}" width="${bw + 2}" height="${H - B - T}" rx="4" fill="rgba(255,255,255,.06)"/>`;

  const why = window.VARIANT === "why";
  const sheet = why ? `<aside class="sheet" aria-label="How the verdict was calculated"><div class="sheet-head"><div class="grow" style="flex:1"><div class="t-title3">How Seize was decided</div><div class="t-subhead c-2" style="margin-top:4px">Five lenses, each capped at 20 points. 70 or more means seize.</div></div><button class="btn round">${I("x")}</button></div>
    <div class="sheet-body">${[["Compromise", 20, "capped", [["Connection to a flagged address", 10], ["Known-bad or flagged file hash", 8], ["Persistence from a user folder", 6], ["High-risk linked activity", 6], ["Remote run or account abuse", 5], ["Suspicious command", 3]]], ["Concealment and anti-forensics", 20, "capped", [["Event log cleared", 6], ["Wiper configured", 5], ["Download deleted after use", 4], ["Tor or anonymity tool", 4], ["Encrypted container tool", 4], ["VPN app", 2]]], ["Content of interest", 20, "", [["Hash-set match", 10], ["Flagged file arrived or opened", 6], ["Keyword hit in user files", 4]]], ["Money and crypto", 18, "", [["Crypto address on watchlist", 10], ["Wallet apps and files", 5], ["Valid financial identifiers", 3]]], ["Data movement", 7, "", [["Peer-to-peer client", 4], ["Cloud-sync folder", 3]]]].map((l) => `<h4 style="display:flex;justify-content:space-between"><span>${l[0]}</span><span class="num c-3">${l[1]} of 20${l[2] ? ", capped" : ""}</span></h4><div class="inset" style="padding:4px 14px">${l[3].map((x) => `<div class="t-subhead" style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--hairline)"><span class="c-2">${x[0]}</span><b class="num w6">+${x[1]}</b></div>`).join("").replace(/border-bottom:1px solid var\(--hairline\)">(?![\s\S]*border-bottom)/, '">')}</div>`).join("")}
    <h4>Confidence</h4><div class="t-subhead c-2">High. All 11 modules ran with elevation. Memory was not captured, so running-process findings come from the live process list only.</div></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Open the correlation findings</button></div></aside>` : "";

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Dashboard</h1><p>What this machine is, what needs action now, and the evidence behind it.</p></div>
    <div style="display:flex;gap:8px"><span class="chip">${I("shield")}All 11 modules ran</span><span class="chip">${I("key")}Elevated scan</span></div></div>

  <section class="card" style="padding:40px;background:radial-gradient(700px 360px at 0% 0%, rgba(255,77,94,.16), transparent 70%), linear-gradient(180deg, rgba(255,255,255,.055), rgba(255,255,255,.03));">
    <div style="display:grid;grid-template-columns:1.15fr 1fr;gap:64px;align-items:center">
      <div>
        <div style="display:flex;align-items:center;gap:10px"><span class="sevdot critical" style="width:10px;height:10px"></span><span class="t-subhead c-2 w5">Triage verdict for DESKTOP-69AG4NE</span></div>
        <div class="t-display" style="margin:10px 0 14px">Seize</div>
        <p class="t-callout c-2" style="margin:0;max-width:46ch">Score 85 of 100. Active disk encryption and two live indicators mean evidence can vanish at power-off. Capture memory before anything else.</p>
        <div style="display:flex;gap:10px;margin-top:28px"><a class="btn primary" href="correlation.html">Review 23 findings${I("chevron")}</a><a class="btn" href="dashboard-why.html">How this was decided</a></div>
      </div>
      <div style="display:flex;flex-direction:column;gap:20px">${lenses.map(lensRow).join("")}</div>
    </div>
  </section>

  <div class="section-h"><h2>Before anything else</h2><span class="aside">Three critical items, in the order to act</span></div>
  <div class="grid"><div class="card span-7" style="padding:12px">${act}</div>
    <div class="card span-5"><div class="card-head"><div><h3>This scan</h3><p class="sub">Measured, not estimated</p></div></div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:28px 24px">
        <div class="stat"><div class="v">48,312</div><div class="l">Facts collected</div></div><div class="stat"><div class="v">261</div><div class="l">Flagged</div></div>
        <div class="stat"><div class="v">1.28 M</div><div class="l">Items examined</div></div><div class="stat"><div class="v">6 min 42 s</div><div class="l">Scan time</div></div></div>
      <div class="t-subhead c-3" style="margin-top:24px">Windows 11 Pro, 4 local accounts, 2 volumes. One elevation was used and is logged in Scan integrity.</div></div></div>

  <div class="section-h"><h2>Evidence in context</h2><span class="aside">Each chart is a view into the artifact pages</span></div>
  <div class="grid">
    <div class="card span-8" style="position:relative"><div class="card-head"><div><h3>Flagged activity by day</h3><p class="sub">Events flagged Low, Medium or High, 31 Aug to 21 Oct 2026 (UTC)</p></div>
      <div class="viz-tools" role="toolbar" aria-label="Chart view">${["zoomIn:Zoom in", "zoomOut:Zoom out", "reset:Reset view", "expand:Expand"].map((t) => `<button aria-label="${t.split(":")[1]}" ${t.startsWith("reset") ? "disabled" : ""}>${I(t.split(":")[0])}</button>`).join("")}</div></div>
      <svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Bar chart of flagged events per day; most fall on 19 October">${grid}${hover}${bars}${scanLine}</svg>
      <div class="legend" style="margin-top:14px"><span><i class="fill-high"></i>High</span><span><i class="fill-medium"></i>Medium</span><span><i class="fill-low"></i>Low</span><span class="c-3">Drag across days to zoom</span></div>
      <div class="tip" style="left:476px;top:128px;width:236px"><div class="tt">Sunday 19 Oct 2026</div><div class="tl"><span><i class="sevdot high"></i> High</span><b>4</b></div><div class="tl"><span><i class="sevdot medium"></i> Medium</span><b>12</b></div><div class="tl"><span><i class="sevdot low"></i> Low</span><b>6</b></div><div class="t-footnote c-3" style="margin-top:6px">Most in 21:08 to 21:14 UTC. Click to open in Story.</div></div></div>
    <div class="card span-4"><div class="card-head"><div><h3>Flags by severity</h3><p class="sub">261 flagged facts</p></div></div><div>${sevRows}</div>
      <div class="t-footnote c-3" style="margin-top:16px;display:flex;gap:8px;align-items:center"><i class="fill-ioc" style="width:22px;height:8px;border-radius:2px;display:inline-block"></i>Hatched means a live indicator. Solid red is encryption.</div></div>
    <div class="card span-7"><div class="card-head"><div><h3>Facts collected by source</h3><p class="sub">48,312 facts in total, shown on one linear scale</p></div><div class="viz-tools">${["zoomIn", "zoomOut", "reset", "expand"].map((n) => `<button ${n === "reset" ? "disabled" : ""} aria-label="${n}">${I(n)}</button>`).join("")}</div></div>${modRows}</div>
    <div class="card span-5"><div class="card-head"><div><h3>Findings by intent</h3><p class="sub">23 linked findings, High and Medium</p></div></div><div class="rows" style="margin:0 -12px">${grp}</div>
      <div class="legend" style="margin-top:12px;padding-left:4px"><span><i class="fill-high"></i>High</span><span><i class="fill-medium"></i>Medium</span></div></div>
  </div>`;
  if (why) { document.body.classList.add("has-sheet"); document.body.insertAdjacentHTML("beforeend", sheet); }
  FS.mount({ page: "dashboard" });
  window.__ready = true;
})();
