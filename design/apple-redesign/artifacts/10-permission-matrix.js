/* Archetype 10: Permission matrix. Rows are apps, columns are capabilities, cells are grant state. */
(function () {
  const { I, esc } = B, WIN = window.VARIANT === "drawer";
  const CAPS = [["full", "Full Disk"], ["screen", "Screen recording"], ["ax", "Accessibility"], ["cam", "Camera"], ["mic", "Microphone"], ["loc", "Location"], ["con", "Contacts"], ["pho", "Photos"], ["net", "Network"]];
  const SVC = { full: "kTCCServiceSystemPolicyAllFiles", screen: "kTCCServiceScreenCapture", ax: "kTCCServiceAccessibility", cam: "kTCCServiceCamera", mic: "kTCCServiceMicrophone", loc: "kTCCServiceLocation", con: "kTCCServiceAddressBook", pho: "kTCCServicePhotos", net: "Application firewall rule" };
  // cell: [state a|d|l, last_modified, risk?, assessment?]
  const A = (d, r, t) => ["a", d, r, t], Dn = (d) => ["d", d], L = (d) => ["l", d];
  const APPS = [
    { n: "ForenSight (GUI)", id: "dev.forensight.gui", scope: "system", c: { full: Dn("2026-10-31T13:07:41Z"), net: A("2026-10-25T00:40:02Z") } },
    { n: "ForenSight.Gui", id: ".../ForenSight.Gui/bin/Release/net8.0/ForenSight.Gui", scope: "system", c: { full: A("2026-10-25T00:38:36Z", "high", "A program run from a build folder holds Full Disk Access. It can read every file on the machine.") } },
    { n: "Terminal", id: "com.apple.Terminal", scope: "system", c: { full: A("2026-09-12T10:02:00Z", "medium", "Terminal with Full Disk Access lets any command typed in it read protected files.") } },
    { n: "TeamViewer", id: "com.teamviewer.TeamViewer", scope: "system", c: { full: A("2026-07-14T09:20:11Z"), screen: A("2026-07-14T09:21:40Z", "high", "Remote-control tool with screen recording and accessibility: someone can see and drive this Mac remotely."), ax: A("2026-07-14T09:21:52Z", "high", "Accessibility lets the app press keys and clicks for the user."), net: A("2026-07-14T09:19:30Z") } },
    { n: "Zoom", id: "us.zoom.xos", scope: "system", c: { screen: A("2026-08-02T14:12:30Z"), mic: A("2026-08-02T14:11:09Z"), cam: A("2026-08-02T14:10:48Z"), net: A("2026-08-02T14:09:00Z") } },
    { n: "Visual Studio Code", id: "com.microsoft.VSCode", scope: "system", c: { full: A("2026-06-03T11:40:09Z"), ax: A("2026-06-03T11:41:30Z"), net: A("2026-06-03T11:35:00Z") } },
    { n: "Dropbox", id: "com.getdropbox.dropbox", scope: "system", c: { full: A("2026-05-21T17:02:44Z"), ax: A("2026-05-21T17:03:12Z"), pho: A("2026-05-21T17:04:01Z"), net: A("2026-05-21T17:00:00Z") } },
    { n: "Slack", id: "com.tinyspeck.slackmacgap", scope: "system", c: { mic: A("2026-04-09T08:55:20Z"), cam: A("2026-04-09T08:55:31Z"), screen: Dn("2026-04-09T08:56:02Z"), net: A("2026-04-09T08:50:00Z") } },
    { n: "WhatsApp", id: "net.whatsapp.WhatsApp", scope: "user", c: { con: A("2026-02-11T19:20:44Z"), mic: A("2026-02-11T19:21:10Z"), cam: A("2026-02-11T19:21:16Z"), pho: L("2026-02-11T19:22:00Z"), net: A("2026-02-11T19:18:00Z") } },
    { n: "Telegram", id: "ru.keepcoder.Telegram", scope: "user", c: { con: A("2026-01-19T10:12:03Z"), loc: Dn("2026-01-19T10:12:40Z"), net: A("2026-01-19T10:10:00Z") } },
    { n: "Brave Browser", id: "com.brave.Browser", scope: "user", c: { cam: Dn("2026-03-19T09:40:01Z"), mic: Dn("2026-03-19T09:40:05Z"), pho: L("2026-03-02T15:00:00Z"), loc: Dn("2026-03-19T09:41:11Z"), net: A("2026-03-01T08:00:00Z") } },
    { n: "SplitCam", id: "com.splitcam.app", scope: "user", c: { cam: A("2022-05-26T17:52:44Z"), mic: A("2022-05-26T17:52:50Z") } },
    { n: "Maps Helper", id: "com.apple.Maps", scope: "user", c: { loc: A("2025-12-08T07:30:00Z"), con: Dn("2025-12-08T07:30:30Z") } }
  ];
  const state = { caps: new Set(), allowed: false, user: false, recent: false, zoom: 1 };
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dt = (t) => `${+t.slice(8, 10)} ${MON[+t.slice(5, 7) - 1]} ${t.slice(0, 4)}, ${t.slice(11, 16)} UTC`;
  const stName = { a: "Allowed", d: "Denied", l: "Limited" };
  const glyph = (c) => { if (!c) return `<span class="m-none"></span>`;
    const ring = c[2] ? `<i class="m-ring" style="box-shadow:0 0 0 2px var(--sev-${c[2]})"></i>` : "";
    return `<span class="m-cell ${c[0]}">${ring}${c[0] === "l" ? `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M10 2.5a7.5 7.5 0 0 0 0 15z" fill="currentColor"/></svg>` : `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="7.5" ${c[0] === "a" ? 'fill="currentColor"' : 'fill="none" stroke="currentColor" stroke-width="1.8"'}/></svg>`}</span>`; };
  const SINCE = "2026-09-01";
  const vis = () => APPS.filter((a) => {
    const cells = CAPS.map(([k]) => a.c[k]).filter(Boolean);
    if (state.user && a.scope !== "user") return false;
    if (state.allowed && !cells.some((c) => c[0] !== "d")) return false;
    if (state.recent && !cells.some((c) => c[1] >= SINCE)) return false;
    if (state.caps.size && ![...state.caps].some((k) => a.c[k] && (!state.allowed || a.c[k][0] !== "d"))) return false;
    return true;
  });
  const rowH = () => Math.round(46 * state.zoom);
  function grid() {
    const list = vis(), sec = (s, t, sub) => { const rs = list.filter((a) => a.scope === s); return rs.length ? `<div class="m-sec"><b>${t}</b><span>${sub}</span><em>${rs.length} app${rs.length > 1 ? "s" : ""}</em></div>` + rs.map((a) => `<div class="m-row" data-app="${a.id}" style="height:${rowH()}px"><div class="m-name">${B.mono(a.n, 32)}<div><div class="w6">${esc(a.n)}</div><div class="t-caption c-3 mono" style="max-width:190px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(a.id)}</div></div></div>${CAPS.map(([k]) => `<div class="m-c ${state.caps.has(k) ? "sel" : ""}" data-k="${k}">${glyph(a.c[k])}</div>`).join("")}</div>`).join("") : ""; };
    return `<div class="m-head"><div></div>${CAPS.map(([k, n]) => `<div class="m-col ${state.caps.has(k) ? "sel" : ""}" data-k="${k}">${n}</div>`).join("")}</div>` + (sec("system", "System-wide grants", "Granted for every account") + sec("user", "Per-user grants", "Granted by priyanshu")) || `<div style="padding:60px;text-align:center" class="c-2">No app matches these filters.</div>`;
  }
  const flat = () => APPS.flatMap((a) => CAPS.filter(([k]) => a.c[k]).map(([k, n]) => [esc(a.n), n, stName[a.c[k][0]], a.scope, dt(a.c[k][1])]));
  const drawer = (a, el) => { const g = CAPS.filter(([k]) => a.c[k]).map(([k, n]) => [k, n, a.c[k]]).sort((x, y) => y[2][1].localeCompare(x[2][1]));
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px"><span class="flag">${a.scope === "system" ? "System-wide" : "Per-user"}</span><span class="t-footnote c-3">${g.length} grant${g.length > 1 ? "s" : ""}</span></div><div class="t-title3">${esc(a.n)}</div><div class="t-subhead c-3 mono" style="margin-top:6px;word-break:break-all">${esc(a.id)}</div></div>${B.closeBtn}</div>
    <div class="sheet-body"><h4>Grants, newest first</h4><ol class="steps">${g.map((x) => `<li style="color:${x[2][0] === "d" ? "var(--label-3)" : "var(--tint-strong)"}"><span class="node"></span><div style="color:var(--label-1)"><div style="display:flex;justify-content:space-between;gap:12px"><b class="t-body w6">${x[1]}: ${stName[x[2][0]]}</b><span class="t-subhead c-3 num">${dt(x[2][1]).slice(0, -4)}</span></div><div class="t-footnote c-3 mono" style="margin-top:2px">${SVC[x[0]]}</div>${x[2][2] ? `<div class="t-subhead c-2" style="margin-top:8px;display:flex;gap:8px;align-items:flex-start"><span class="sev ${x[2][2]}" style="flex:none">${x[2][2] === "high" ? "High" : "Medium"}</span><span>${x[2][3]}</span></div>` : ""}</div></li>`).join("")}</ol>
    <h4>Source</h4><dl class="kv"><dt>Database</dt><dd class="mono">${a.scope === "system" ? "/Library/Application Support/com.apple.TCC/TCC.db" : "~/Library/Application Support/com.apple.TCC/TCC.db"}</dd><dt>Raw auth value</dt><dd class="mono">${g.map((x) => ({ a: 2, d: 0, l: 3 })[x[2][0]]).join(", ")}</dd></dl></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Show this app in Programs run${I("chevron")}</button></div>`, el); };
  const chips = () => `<div class="fbar"><span class="t-subhead c-3" style="margin-right:2px">Show apps with</span>${CAPS.filter(([k]) => k !== "net" && k !== "pho" && k !== "con").map(([k, n]) => `<button class="chip" data-cap="${k}" aria-pressed="${state.caps.has(k)}">${n}</button>`).join("")}<span class="sp"></span>
    <div class="seg"><button data-f="allowed" aria-pressed="${state.allowed}">Allowed only</button><button data-f="user" aria-pressed="${state.user}">User apps only</button><button data-f="recent" aria-pressed="${state.recent}">Changed since 1 Sep</button></div></div>`;
  function paint() {
    document.querySelector("#chips").innerHTML = chips(); document.querySelector("#grid").innerHTML = grid();
    document.querySelector("#cnt").textContent = `${vis().length} of ${APPS.length} apps`; wire();
  }
  function wire() {
    document.querySelectorAll("[data-cap]").forEach((b) => b.onclick = () => { const k = b.dataset.cap; state.caps.has(k) ? state.caps.delete(k) : state.caps.add(k); paint(); });
    document.querySelectorAll("[data-f]").forEach((b) => b.onclick = () => { state[b.dataset.f] = !state[b.dataset.f]; paint(); });
    document.querySelectorAll(".m-row").forEach((r) => {
      const a = APPS.find((x) => x.id === r.dataset.app);
      r.onclick = () => drawer(a, r);
      r.querySelectorAll(".m-c").forEach((c) => {
        const cell = a.c[c.dataset.k], cap = CAPS.find((x) => x[0] === c.dataset.k)[1];
        c.onmouseenter = () => { r.classList.add("hov"); document.querySelectorAll(`.m-col[data-k="${c.dataset.k}"]`).forEach((h) => h.classList.add("hov")); };
        c.onmouseleave = () => { r.classList.remove("hov"); document.querySelectorAll(".m-col.hov").forEach((h) => h.classList.remove("hov")); };
        B.tipOn(c, () => cell ? B.tipHTML(`${esc(a.n)}: ${cap}`, [["State", stName[cell[0]]], ["Last changed", dt(cell[1])], ["Scope", a.scope]]) + (cell[3] ? `<div class="t-footnote c-2" style="margin-top:6px;max-width:260px;line-height:16px">${cell[3]}</div>` : "") : B.tipHTML(`${esc(a.n)}: ${cap}`, [["State", "Never asked"]]));
      });
    });
  }
  const stage = `<div data-pane-body="view">
    <div class="card" style="padding:18px 22px;margin-bottom:20px;display:flex;align-items:center;gap:28px"><div><div class="t-subhead c-3">Firewall</div><div class="t-headline" style="margin-top:2px">On</div></div>
      ${[["Stealth mode", "Off"], ["Block all incoming", "Off"], ["App rules", "9 allowed, 0 blocked"]].map((x) => `<div style="padding-left:28px;border-left:1px solid var(--hairline)"><div class="t-subhead c-3">${x[0]}</div><div class="t-headline" style="margin-top:2px;font-weight:560">${x[1]}</div></div>`).join("")}<div style="flex:1"></div><span class="t-subhead c-3">Global state, read from the application firewall preferences</span></div>
    <div id="chips"></div>
    <section class="card" id="mcard" style="padding:22px 24px 26px"><div class="card-head"><div><h3>Who was allowed to reach what</h3><div class="sub" id="cnt"></div></div>${B.tools()}</div>
      <div id="grid" class="mgrid"></div>
      <div class="legend" style="margin-top:22px;padding-top:18px;gap:8px 26px"><span><i class="m-ico a"></i>Allowed</span><span><i class="m-ico d"></i>Denied</span><span><i class="m-ico l"></i>Limited, chosen items only</span><span><i class="m-ico n"></i>Never asked</span><span><i class="m-ico ring"></i>Ring colour: analyzer assessment (High, Medium)</span><span class="c-3">Hover a cell for the date. Click an app for its grants in order.</span></div></section></div>
    <div data-pane-body="table" hidden>${B.table(["App", "Capability", "State", "Scope", "Last changed"], flat())}</div>`;
  document.querySelector(".page").innerHTML = B.head({ title: "Privacy grants", count: "54 grants, 13 apps", summary: "Which apps were allowed to reach the camera, microphone, files, screen or network, and when that was decided.", view: "Matrix" }) + stage;
  const zs = [.72, .86, 1, 1.18]; let zi = 2;
  B.mount({ group: "sys", item: "Privacy grants", icon: "shield", count: 54 }); B.wireToggle();
  paint();
  B.wireTools(document.getElementById("mcard"), { in: () => { zi = Math.min(3, zi + 1); state.zoom = zs[zi]; paint(); }, out: () => { zi = Math.max(0, zi - 1); state.zoom = zs[zi]; paint(); }, reset: () => { zi = 2; state.zoom = 1; state.caps.clear(); state.allowed = state.user = state.recent = false; paint(); } });
  if (WIN) { const r = document.querySelector('[data-app="us.zoom.xos"]'); drawer(APPS.find((a) => a.id === "us.zoom.xos"), r); }
  window.__ready = true;
})();
