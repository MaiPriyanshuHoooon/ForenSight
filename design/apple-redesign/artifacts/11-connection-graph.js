/* Archetype 11: Neighbourhood graph. Machine at centre, rings: plugged in, local network, remote. Draggable nodes. */
(function () {
  const { I, esc } = B, SVGNS = "http://www.w3.org/2000/svg", CX = 550, CY = 385;
  const ell = (rx, ry, deg) => [CX + rx * Math.cos((deg * Math.PI) / 180), CY + ry * Math.sin((deg * Math.PI) / 180)];
  const PROCS = { brave: ["Brave Browser Helper", "pid 28760, ppid 28749"], tor: ["tor", "pid 11248"], ssh: ["ssh", "pid 4412"], slack: ["Slack Helper", "pid 5120"], dropbox: ["Dropbox", "pid 902"], zoom: ["zoom.us", "pid 7741"], rapportd: ["rapportd", "pid 993"] };
  // [id, ring, label, sub, proc, state, flagged, detail]
  const N = [
    ["usb1", "phys", "SanDisk Ultra USB 3.0", "6 connections", null, "", 0, { kind: "usb", serial: "4C530001…9921", first: "12 Mar 2026", last: "19 Oct 2026, 21:07", vol: "SANDISK", times: [3, 9, 15, 52, 61, 188] }],
    ["usb2", "phys", "Kingston DataTraveler", "2 connections", null, "", 0, { kind: "usb", serial: "0019E06B…44A1", first: "2 Jun 2026", last: "3 Jun 2026, 10:12", vol: "KINGSTON", times: [140, 139] }],
    ["usb3", "phys", "Seagate Backup+ 2TB", "31 connections", null, "", 0, { kind: "usb", serial: "NA7E3J2K", first: "9 Jan 2025", last: "30 Oct 2026, 08:30", vol: "Backup Plus", times: [2, 4, 6, 9, 11, 14, 19, 22, 25, 33, 41, 55, 70, 88, 120] }],
    ["bt1", "phys", "AirPods Pro", "Headphones", null, "", 0, { kind: "bt", last: "4 Nov 2026" }],
    ["bt2", "phys", "Magic Keyboard", "Keyboard", null, "", 0, { kind: "bt", last: "5 Nov 2026" }],
    ["tc1", "phys", "Priyanshu's iPhone", "Trusted computer", null, "", 0, { kind: "bt", last: "1 Nov 2026" }],
    ["l1", "lan", "172.20.10.1", "Router, Apple Inc.", null, "", 0, { mac: "8a:7f:3c:…", iface: "en0" }],
    ["l2", "lan", "192.168.1.23", "same MAC as .87", null, "", 1, { mac: "b8:27:eb:4c:19:02", iface: "en0" }],
    ["l3", "lan", "192.168.1.87", "same MAC as .23", null, "", 1, { mac: "b8:27:eb:4c:19:02", iface: "en0" }],
    ["l4", "lan", "Apple TV", "192.168.1.40, Apple Inc.", null, "", 0, { mac: "f0:d1:a9:…", iface: "en0" }],
    ["l5", "lan", "fe80::a4f6:…:564 :51263", "Apple device-to-device", "rapportd", "ESTABLISHED", 0, { }],
    ["l6", "lan", "\\\\nas.local\\Evidence", "Mapped share", null, "", 0, { share: "SMB, mounted 2 Oct 2026" }],
    ["l7", "lan", "SSH known host", "hashed entry, github.com?", null, "", 0, { share: "~/.ssh/known_hosts line 14" }],
    ["r1", "remote", "140.82.113.26 :443", "", "brave", "ESTABLISHED", 0, { n: 1 }],
    ["r2", "remote", "2606:4700::/48 :443 ×3", "", "brave", "ESTABLISHED", 0, { n: 3 }],
    ["r3", "remote", "2607:6bc0::10 :443 ×2", "", "brave", "ESTABLISHED", 0, { n: 2 }],
    ["r4", "remote", "151.101.1.69 :443 ×2", "", "brave", "ESTABLISHED", 0, { n: 2 }],
    ["r5", "remote", "185.220.101.4 :9001", "Known Tor relay", "tor", "ESTABLISHED", 1, { n: 1, finding: "COR-ANON-01" }],
    ["r6", "remote", "94.130.27.8 :443", "", "tor", "ESTABLISHED", 0, { n: 1 }],
    ["r7", "remote", "198.51.100.7 :22", "", "ssh", "ESTABLISHED", 0, { n: 1 }],
    ["r8", "remote", "3.211.64.0/24 :443 ×2", "", "slack", "ESTABLISHED", 0, { n: 2 }],
    ["r9", "remote", "162.125.19.131 :443", "", "dropbox", "ESTABLISHED", 0, { n: 1 }],
    ["r10", "remote", "170.114.52.2 :8801", "closing", "zoom", "TIME_WAIT", 0, { n: 1 }]
  ];
  const node = {}, state = { rings: { phys: 1, lan: 1, remote: 1 }, st: { ESTABLISHED: 1, LISTEN: 1, other: 1 }, flagged: false, proc: null };
  const remotes = N.filter((n) => n[1] === "remote");
  remotes.forEach((n, i) => { const [x, y] = ell(490, 318, -80 + i * (360 / remotes.length)); node[n[0]] = { d: n, x, y, r: 9 }; });
  [-20, 35, 95, 150, 205, 265].forEach((a, i) => { const [x, y] = ell(235, 165, a + 8); node[N[i][0]] = { d: N[i], x, y, r: 15 }; });
  [-70, -20, 25, 70, 120, 170, 225].forEach((a, i) => { const n = N[6 + i], [x, y] = ell(365, 240, a); node[n[0]] = { d: n, x, y, r: 12 }; });
  // process chips at the centre rim, at the mean angle of their endpoints
  const chips = {};
  Object.keys(PROCS).forEach((k) => { const ns = N.filter((n) => n[4] === k).map((n) => node[n[0]]); const ang = Math.atan2(ns.reduce((a, n) => a + (n.y - CY) / 318, 0) / ns.length, ns.reduce((a, n) => a + (n.x - CX) / 490, 0) / ns.length); chips[k] = { k, x: CX + 88 * Math.cos(ang), y: CY + 88 * Math.sin(ang), ang }; });
  chips.rapportd.x = CX + 88 * Math.cos(Math.atan2((node.l5.y - CY), (node.l5.x - CX))); chips.rapportd.y = CY + 88 * Math.sin(Math.atan2((node.l5.y - CY), (node.l5.x - CX)));
  const el = (t, a, p) => { const e = document.createElementNS(SVGNS, t); for (const k in a) e.setAttribute(k, a[k]); p && p.appendChild(e); return e; };
  let vb = [0, 0, 1100, 780], VB0 = [0, 0, 1100, 780];
  const stateOf = (n) => (n[5] === "ESTABLISHED" ? "ESTABLISHED" : n[5] === "LISTEN" ? "LISTEN" : "other");
  const shown = (n) => state.rings[n[1]] && state.st[stateOf(n)] && (!state.flagged || n[6]) && (!state.proc || n[4] === state.proc);
  let svg, gE, gN, edges = [];
  function build() {
    document.querySelector("#gsvg").innerHTML = ""; svg = document.querySelector("#gsvg"); edges = [];
    svg.setAttribute("viewBox", vb.join(" "));
    const rings = el("g", {}, svg);
    [[190, 128, "Plugged in"], [335, 215, "Local network"], [490, 318, "Remote endpoints"]].forEach(([rx, ry, t]) => { el("ellipse", { cx: CX, cy: CY, rx, ry, fill: "none", stroke: "rgba(255,255,255,.14)", "stroke-dasharray": "2 6", "stroke-width": 1.2 }, rings); });
    gE = el("g", {}, svg); gN = el("g", {}, svg);
    // spokes from physical and LAN nodes to the centre
    Object.values(node).forEach((n) => { if (n.d[1] === "remote" || n.d[4]) return; const e = el("line", { stroke: "rgba(255,255,255,.12)", "stroke-width": 1.2 }, gE); edges.push({ e, a: n, b: null, spoke: true }); });
    // process-to-endpoint edges
    N.forEach((d) => { if (!d[4]) return; const n = node[d[0]], c = chips[d[4]]; const bad = d[6], dash = d[5] !== "ESTABLISHED";
      const e = el("line", { stroke: bad ? "var(--sev-high)" : "rgba(110,168,255,.4)", "stroke-width": bad ? 2 : 1.3, "stroke-dasharray": dash ? "5 5" : "", "stroke-linecap": "round" }, gE); edges.push({ e, a: n, c, bad }); });
    // twin link for duplicate MAC
    const tw = el("path", { fill: "none", stroke: "var(--sev-medium)", "stroke-width": 1.8, "stroke-dasharray": "2 4", "stroke-linecap": "round" }, gE); edges.push({ tw, a: node.l2, b: node.l3 });
    const twl = el("text", { "text-anchor": "middle", fill: "var(--sev-medium)", "font-size": 11, "font-weight": 600 }, gE); twl.textContent = "twin MAC"; edges.twl = twl;
    // listen stub
    const stub = el("g", {}, gE); const sa = chips.tor.ang, sx = CX + 52 * Math.cos(sa + .42), sy = CY + 52 * Math.sin(sa + .42);
    el("line", { x1: CX + 44 * Math.cos(sa + .42), y1: CY + 44 * Math.sin(sa + .42), x2: CX + 66 * Math.cos(sa + .42), y2: CY + 66 * Math.sin(sa + .42), stroke: "var(--sev-high)", "stroke-width": 2.2, "stroke-linecap": "round" }, stub);
    el("circle", { cx: CX + 66 * Math.cos(sa + .42), cy: CY + 66 * Math.sin(sa + .42), r: 4, fill: "var(--sev-high)" }, stub);
    stub.dataset.listen = 1; stub.style.cursor = "pointer";
    const sl = el("text", { x: CX + 108 * Math.cos(sa + .52), y: CY + 108 * Math.sin(sa + .52) + 4, "text-anchor": "middle", fill: "rgba(226,232,244,.7)", "font-size": 11 }, gE); sl.textContent = ":9050 listening"; stub._lbl = sl;
    stub.addEventListener("click", () => openD(["stub", "listen", "127.0.0.1 :9050", "Listening port", "tor", "LISTEN", 1, { finding: "COR-ANON-01", n: 0 }], stub));
    B.tipOn(stub, () => B.tipHTML("127.0.0.1 :9050", [["State", "LISTEN"], ["Owner", "tor (pid 11248)"], ["Finding", "COR-ANON-01"]]));
    // centre
    const cg = el("g", {}, svg); el("circle", { cx: CX, cy: CY, r: 46, fill: "#1a2030", stroke: "rgba(110,168,255,.55)", "stroke-width": 1.5 }, cg);
    el("text", { x: CX, y: CY - 2, "text-anchor": "middle", fill: "#f6f8fc", "font-size": 13, "font-weight": 650 }, cg).textContent = "DESKTOP-";
    el("text", { x: CX, y: CY + 13, "text-anchor": "middle", fill: "#f6f8fc", "font-size": 13, "font-weight": 650 }, cg).textContent = "69AG4NE";
    const ext = el("g", {}, svg); el("text", { x: CX, y: 758, "text-anchor": "middle", fill: "rgba(214,222,238,.55)", "font-size": 12 }, ext).textContent = "External IP 203.0.113.58, as seen from outside";
    // process chips
    Object.keys(chips).forEach((k) => { const c = chips[k]; const g = el("g", { style: "cursor:pointer" }, svg); const w = PROCS[k][0].length * 6.1 + 18; c.g = g;
      el("rect", { x: c.x - w / 2, y: c.y - 10, width: w, height: 20, rx: 10, fill: state.proc === k ? "#2a3f66" : "#1b2130", stroke: state.proc === k ? "var(--tint)" : "rgba(255,255,255,.18)" }, g); el("text", { x: c.x, y: c.y + 4, "text-anchor": "middle", fill: "#e6ebf6", "font-size": 11, "font-weight": 560 }, g).textContent = PROCS[k][0];
      g.addEventListener("click", () => { state.proc = state.proc === k ? null : k; build(); paintSide(); });
      B.tipOn(g, () => B.tipHTML(PROCS[k][0], [["Process", PROCS[k][1]], ["Endpoints", N.filter((n) => n[4] === k).length]])); });
    // nodes
    Object.values(node).forEach((n) => { const d = n.d, g = el("g", { style: "cursor:grab", "data-id": d[0] }, gN); n.g = g;
      const bad = d[6], ringCol = bad ? "var(--sev-high)" : "rgba(255,255,255,.28)", fill = d[1] === "phys" ? "#202a42" : d[1] === "lan" ? "#1c2a38" : "#1b2130";
      if (d[1] === "phys") el("rect", { x: -n.r, y: -n.r, width: n.r * 2, height: n.r * 2, rx: 6, fill, stroke: ringCol, "stroke-width": bad ? 2.2 : 1.4 }, g); else el("circle", { r: n.r, fill, stroke: ringCol, "stroke-width": bad ? 2.4 : 1.4, "stroke-dasharray": d[5] && d[5] !== "ESTABLISHED" ? "3 3" : "" }, g);
      if (d[1] === "phys") el("path", { d: d[7].kind === "usb" ? "M0 -8v13M0 -3l-4 3M0 1l4-3" : d[7].kind === "bt" ? "M-3.5 -4l7 8-3.5 3v-14l3.5 3-7 8" : "", fill: "none", stroke: "#cdd7ee", "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" }, g);
      const lbl = el("text", { y: n.r + 15, "text-anchor": "middle", fill: "rgba(240,244,252,.92)", "font-size": 12, "font-weight": 520 }, g); lbl.textContent = d[2];
      if (d[3]) el("text", { y: n.r + 29, "text-anchor": "middle", fill: "rgba(214,222,238,.5)", "font-size": 11 }, g).textContent = d[3];
      drag(g, n);
      B.tipOn(g, () => B.tipHTML(d[2], [["Ring", { phys: "Plugged in", lan: "Local network", remote: "Remote endpoint" }[d[1]]], d[4] ? ["Process", PROCS[d[4]][0]] : ["Detail", d[3] || "-"], ["State", d[5] || "history"], ...(d[6] ? [["Finding", d[7].finding || "Duplicate MAC address"]] : [])]));
    });
    place(); vis();
  }
  function place() {
    Object.values(node).forEach((n) => n.g.setAttribute("transform", `translate(${n.x} ${n.y})`));
    edges.forEach((ed) => {
      if (ed.spoke) { const a = ed.a, dx = a.x - CX, dy = a.y - CY, L = Math.hypot(dx, dy); ed.e.setAttribute("x1", CX + (dx / L) * 46); ed.e.setAttribute("y1", CY + (dy / L) * 46); ed.e.setAttribute("x2", a.x - (dx / L) * a.r); ed.e.setAttribute("y2", a.y - (dy / L) * a.r); }
      else if (ed.c) { const dx = ed.a.x - ed.c.x, dy = ed.a.y - ed.c.y, L = Math.hypot(dx, dy); ed.e.setAttribute("x1", ed.c.x); ed.e.setAttribute("y1", ed.c.y); ed.e.setAttribute("x2", ed.a.x - (dx / L) * ed.a.r); ed.e.setAttribute("y2", ed.a.y - (dy / L) * ed.a.r); }
      else if (ed.tw) { const mx = (ed.a.x + ed.b.x) / 2 - 26, my = (ed.a.y + ed.b.y) / 2 + 18; ed.tw.setAttribute("d", `M${ed.a.x} ${ed.a.y} Q${mx} ${my} ${ed.b.x} ${ed.b.y}`); edges.twl.setAttribute("x", mx - 22); edges.twl.setAttribute("y", my + 4); }
    });
    Object.keys(chips).forEach((k) => { const c = chips[k]; c.g.setAttribute("transform", ""); });
  }
  function vis() {
    Object.values(node).forEach((n) => n.g.style.display = shown(n.d) ? "" : "none");
    edges.forEach((ed) => { const ok = ed.spoke ? shown(ed.a.d) : ed.c ? shown(ed.a.d) : shown(ed.a.d) && shown(ed.b.d); (ed.e || ed.tw).style.display = ok ? "" : "none"; });
    if (edges.twl) edges.twl.style.display = shown(node.l2.d) && shown(node.l3.d) ? "" : "none";
  }
  function drag(g, n) {
    g.addEventListener("pointerdown", (ev) => { ev.stopPropagation(); g.setPointerCapture(ev.pointerId); g.style.cursor = "grabbing"; const p = pt(ev), off = [n.x - p[0], n.y - p[1]], s = [ev.clientX, ev.clientY]; let moved = false; B.hideTip();
      g.onpointermove = (e) => { if (Math.hypot(e.clientX - s[0], e.clientY - s[1]) > 4) moved = true; const q = pt(e); n.x = q[0] + off[0]; n.y = q[1] + off[1]; place(); };
      g.onpointerup = () => { g.onpointermove = g.onpointerup = null; g.style.cursor = "grab"; if (!moved) openD(n.d, g); }; });
  }
  const pt = (e) => { const r = svg.getBoundingClientRect(); return [vb[0] + ((e.clientX - r.left) / r.width) * vb[2], vb[1] + ((e.clientY - r.top) / r.height) * vb[3]]; };
  const zoom = (f) => { const cx = vb[0] + vb[2] / 2, cy = vb[1] + vb[3] / 2; vb = [cx - vb[2] / f / 2, cy - vb[3] / f / 2, vb[2] / f, vb[3] / f]; svg.setAttribute("viewBox", vb.join(" ")); };
  const FL = (n) => n.d[6];
  function openD(d, trig) {
    const rec = d[7] || {}, ring = { phys: "Plugged in", lan: "Local network", remote: "Remote endpoint", stub: "Listening port" }[d[1]] || "";
    let body = "";
    if (rec.kind === "usb") body = `<h4>Connections over the last 190 days</h4><svg class="chart" viewBox="0 0 440 54"><line class="axis-line" x1="0" x2="440" y1="40" y2="40"/>${rec.times.map((t) => `<rect x="${440 - t * 2.2 - 3}" y="14" width="6" height="26" rx="3" fill="var(--tint)" opacity=".85"/>`).join("")}<text x="0" y="53">190 days ago</text><text x="440" y="53" text-anchor="end">Today</text></svg><dl class="kv" style="margin-top:14px"><dt>Serial number</dt><dd class="mono">${rec.serial}</dd><dt>First connected</dt><dd>${rec.first}</dd><dt>Last connected</dt><dd>${rec.last}</dd><dt>Volume name</dt><dd>${rec.vol}</dd></dl>`;
    else if (d[1] === "remote" || d[1] === "stub") body = `<h4>Sockets to this endpoint</h4><div class="inset t-subhead">${Array.from({ length: Math.max(rec.n, 1) }, (_, i) => `<div style="padding:8px 0;${i ? "border-top:1px solid var(--hairline);" : ""}display:flex;justify-content:space-between"><span class="mono">local :${51200 + i * 7 + 33}</span><span class="c-2">${PROCS[d[4]][0]}, ${PROCS[d[4]][1]}</span></div>`).join("")}</div>`;
    else body = `<dl class="kv">${Object.entries(rec).map(([k, v]) => `<dt>${{ mac: "MAC address", iface: "Interface", share: "Detail", kind: "Kind", last: "Last connected" }[k] || k}</dt><dd class="mono">${esc(v)}</dd>`).join("")}</dl>`;
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px"><span class="flag">${ring}</span>${d[6] ? `<span class="sev ${rec.finding ? "critical ioc" : "medium"}" style="${rec.finding ? "" : ""}">${rec.finding ? FS.icon("target") + "Critical, live indicator" : "Medium"}</span>` : ""}</div><div class="t-title3" style="word-break:break-all">${esc(d[2])}</div><div class="t-subhead c-3" style="margin-top:6px">${esc(d[3] || (d[5] || ""))}</div></div>${B.closeBtn}</div><div class="sheet-body">${rec.finding ? `<h4>Why this matters</h4><div class="t-body c-2">An established connection to an address on a known Tor relay list, opened by the Tor client running on this machine. Finding ${rec.finding}.</div>` : ""}${body}<h4>Record</h4><dl class="kv"><dt>Process</dt><dd>${d[4] ? PROCS[d[4]][0] + ", " + PROCS[d[4]][1] : "none, historical record"}</dd><dt>State</dt><dd>${d[5] || "not a live socket"}</dd></dl></div>`, trig);
  }
  const paintSide = () => { document.querySelector("#side").innerHTML = `<div class="sechead"><h3>By process</h3><span>click to focus</span></div><div class="rows">${Object.keys(PROCS).map((k) => { const c = N.filter((n) => n[4] === k).length + (k === "tor" ? 1 : 0); return `<a class="row ${state.proc === k ? "selected" : ""}" data-p="${k}" style="padding:8px 12px"><div class="grow"><div class="title" style="font-size:13.5px">${PROCS[k][0]}</div><div class="meta" style="font-size:12px">${PROCS[k][1]}</div></div><span class="t-subhead c-2 num">${c}</span></a>`; }).join("")}</div>
    <div class="sechead" style="margin-top:26px"><h3>Reading the graph</h3></div><div class="t-subhead c-2" style="margin-bottom:12px;line-height:19px">Rings, inside out: <b>plugged in</b>, <b>local network</b>, <b>remote endpoints</b>.</div><div style="display:grid;gap:10px;font-size:12.5px;color:var(--label-2)">
    <div style="display:flex;align-items:center"><svg width="60" height="14" style="flex:none;margin-right:10px"><line x1="0" x2="60" y1="7" y2="7" stroke="rgba(110,168,255,.7)" stroke-width="1.8"/></svg>Established connection</div>
    <div style="display:flex;align-items:center"><svg width="60" height="14" style="flex:none;margin-right:10px"><line x1="0" x2="60" y1="7" y2="7" stroke="rgba(110,168,255,.7)" stroke-width="1.8" stroke-dasharray="5 5"/></svg>Closing or other state</div>
    <div style="display:flex;align-items:center"><svg width="60" height="14" style="flex:none;margin-right:10px"><line x1="14" x2="40" y1="7" y2="7" stroke="var(--sev-high)" stroke-width="2.2" stroke-linecap="round"/><circle cx="40" cy="7" r="4" fill="var(--sev-high)"/></svg>Listening port, no edge</div>
    <div style="display:flex;align-items:center"><svg width="60" height="14" style="flex:none;margin-right:10px"><circle cx="30" cy="7" r="6" fill="#1b2130" stroke="var(--sev-high)" stroke-width="2.2"/></svg>Ring colour is the analyzer severity</div>
    <div style="display:flex;align-items:center"><svg width="60" height="14" style="flex:none;margin-right:10px"><rect x="22" y="1" width="12" height="12" rx="4" fill="#202a42" stroke="rgba(255,255,255,.3)"/></svg>Square: a device plugged in</div>
    <div style="color:var(--label-3)">Drag any node to rearrange. Remote addresses are grouped by network and port. No names are looked up, the report is offline.</div></div>`;
    document.querySelectorAll("[data-p]").forEach((a) => a.onclick = () => { state.proc = state.proc === a.dataset.p ? null : a.dataset.p; build(); paintSide(); }); };
  const ctl = () => `<div class="fbar" style="margin-bottom:18px"><div class="seg">${[["phys", "Plugged in", 6], ["lan", "Local network", 7], ["remote", "Remote", 10]].map((r) => `<button data-ring="${r[0]}" aria-pressed="${!!state.rings[r[0]]}">${r[1]} <span class="n">${r[2]}</span></button>`).join("")}</div>
    <div class="seg"><button data-st="ESTABLISHED" aria-pressed="${!!state.st.ESTABLISHED}">Established</button><button data-st="LISTEN" aria-pressed="${!!state.st.LISTEN}">Listening</button><button data-st="other" aria-pressed="${!!state.st.other}">Other</button></div><span class="sp"></span><button class="chip" data-fl aria-pressed="${state.flagged}"><i class="sevdot high"></i>Flagged only <span class="c-3">3</span></button></div>`;
  const wireCtl = () => { document.querySelectorAll("[data-ring]").forEach((b) => b.onclick = () => { state.rings[b.dataset.ring] = state.rings[b.dataset.ring] ? 0 : 1; paintCtl(); vis(); });
    document.querySelectorAll("[data-st]").forEach((b) => b.onclick = () => { state.st[b.dataset.st] = state.st[b.dataset.st] ? 0 : 1; paintCtl(); vis(); });
    document.querySelector("[data-fl]").onclick = () => { state.flagged = !state.flagged; paintCtl(); vis(); }; };
  const paintCtl = () => { document.querySelector("#ctl").innerHTML = ctl(); wireCtl(); };
  const tbl = () => B.table(["Ring", "Endpoint", "Process", "State", "Flag"], N.map((n) => [{ phys: "Plugged in", lan: "Local network", remote: "Remote" }[n[1]], esc(n[2]), n[4] ? PROCS[n[4]][0] : "", n[5] || "history", n[6] ? "Flagged" : ""]));
  document.querySelector(".page").innerHTML = B.head({ title: "Live connections", count: "23 endpoints", summary: "What this machine is talking to, what is on its local network, and what has been plugged into it. Each line starts at the program that opened it.", view: "Graph" }) +
    `<div data-pane-body="view"><div id="ctl"></div><div style="display:grid;grid-template-columns:1fr 292px;gap:20px;align-items:start"><section class="card" id="gcard" style="padding:20px 22px 12px"><div class="card-head" style="margin-bottom:6px"><div><h3>Neighbourhood of DESKTOP-69AG4NE</h3><div class="sub">Three rings out from the machine. Scan time, 21 Oct 2026</div></div>${B.tools()}</div><svg id="gsvg" viewBox="0 0 1100 780" style="width:100%;display:block;touch-action:none"></svg></section><section class="card" id="side" style="padding:22px"></section></div></div><div data-pane-body="table" hidden>${tbl()}</div>`;
  B.mount({ group: "net", item: "Live connections" }); B.wireToggle();
  svg = document.querySelector("#gsvg"); build(); paintCtl(); paintSide();
  let pan = null; svg.addEventListener("pointerdown", (e) => { if (e.target !== svg) return; svg.setPointerCapture(e.pointerId); pan = [e.clientX, e.clientY, vb[0], vb[1]]; });
  svg.addEventListener("pointermove", (e) => { if (!pan) return; const r = svg.getBoundingClientRect(); vb[0] = pan[2] - ((e.clientX - pan[0]) / r.width) * vb[2]; vb[1] = pan[3] - ((e.clientY - pan[1]) / r.height) * vb[3]; svg.setAttribute("viewBox", vb.join(" ")); });
  svg.addEventListener("pointerup", () => (pan = null));
  B.wireTools(document.getElementById("gcard"), { in: () => zoom(1.25), out: () => zoom(1 / 1.25), reset: () => { vb = VB0.slice(); svg.setAttribute("viewBox", vb.join(" ")); } });
  if (window.VARIANT === "drawer") openD(node.usb1.d, node.usb1.g);
  window.__ready = true;
})();
