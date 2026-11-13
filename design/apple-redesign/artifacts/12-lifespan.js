/* Archetype 12: Lifespans. Gantt of app sessions on a shared time axis, day/week/month zoom, quiet-hours band. */
(function () {
  const { I, esc, rng, two } = B;
  const DAYS = 30, OS = new Set(["Finder", "Mail", "Preview", "Notes", "Terminal"]);
  const APPS = ["Brave Browser", "Visual Studio Code", "Slack", "Mail", "Terminal", "WhatsApp", "Preview", "Zoom", "Finder", "Notes", "VeraCrypt", "Spotify"];
  const BID = { "Brave Browser": "com.brave.Browser", "Visual Studio Code": "com.microsoft.VSCode", Slack: "com.tinyspeck.slackmacgap", Mail: "com.apple.mail", Terminal: "com.apple.Terminal", WhatsApp: "net.whatsapp.WhatsApp", Preview: "com.apple.Preview", Zoom: "us.zoom.xos", Finder: "com.apple.finder", Notes: "com.apple.Notes", VeraCrypt: "org.idrix.VeraCrypt", Spotify: "com.spotify.client" };
  // minutes since 7 Oct 00:00 IST; day 29 is 5 Nov
  const S = [], R = rng(7), hm = (d, h, m) => d * 1440 + h * 60 + m;
  for (let d = 0; d < DAYS - 1; d++) {
    const wd = new Date(Date.UTC(2026, 9, 7 + d)).getUTCDay(), work = wd > 0 && wd < 6;
    let t = hm(d, 9, 0) + Math.floor(R() * 90);
    for (let i = 0; i < (work ? 9 : 6); i++) {
      const app = APPS[Math.floor(R() * R() * 9)], len = Math.max(1, Math.floor((R() < .3 ? 3 : 25) + R() * (R() < .4 ? 8 : 70)));
      if (OS.has(app) && R() < .5) continue;
      S.push({ app, s: t, e: t + len, seg: 1 + Math.floor(R() * 5), k: len > 8 ? "sustained" : "brief" }); t += len + Math.floor(R() * 70);
      if (t > hm(d, 23, 30)) break;
    }
    if (d % 6 === 2) S.push({ app: "VeraCrypt", s: hm(d, 1 + (d % 3), 20), e: hm(d, 1 + (d % 3), 28 + (d % 5) * 4), seg: 1, k: "sustained" });
  }
  [["Brave Browser", 9, 42, 11, 11, 7, "sustained"], ["Visual Studio Code", 11, 12, 13, 40, 4, "sustained"], ["WhatsApp", 13, 41, 13, 44, 2, "brief"], ["Finder", 16, 5, 16, 6, 1, "brief"], ["Brave Browser", 16, 5, 16, 7, 3, "sustained"], ["Terminal", 16, 7, 16, 8, 1, "sustained"], ["VeraCrypt", 2, 18, 2, 25, 1, "sustained"]]
    .forEach((x) => S.push({ app: x[0], s: hm(29, x[1], x[2]), e: hm(29, x[3], x[4]), seg: x[5], k: x[6], pin: 1 }));
  const state = { range: "day", q: "", os: false, min: 0, day: 29 };
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dlab = (d) => { const dt = new Date(Date.UTC(2026, 9, 7 + d)); return `${dt.getUTCDate()} ${MON[dt.getUTCMonth()]}`; };
  const clock = (m) => `${two(Math.floor((m % 1440) / 60))}:${two(Math.floor(m % 60))}`;
  const dur = (m) => { m = Math.round(m); return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} m` : `${m} m`; };
  const win = () => state.range === "day" ? [state.day * 1440, state.day * 1440 + 1440] : state.range === "week" ? [(state.day - 6) * 1440, (state.day + 1) * 1440] : [0, DAYS * 1440];
  function deco(w) {
    const nd = (w[1] - w[0]) / 1440; let h = "";
    for (let d = 0; d < nd; d++) { h += `<i class="lt-night" style="left:${(d / nd) * 100}%;width:${(360 / 1440 / nd) * 100}%"></i>`; if (state.range !== "day") h += `<i class="lt-gl" style="left:${(d / nd) * 100}%"></i>`; }
    if (state.range === "day") for (let t = 3; t < 24; t += 3) h += `<i class="lt-gl" style="left:${(t / 24) * 100}%"></i>`;
    return h;
  }
  function axis(w) {
    const nd = (w[1] - w[0]) / 1440; let h = "";
    if (state.range === "day") for (let t = 0; t <= 24; t += 3) h += `<span style="left:${(t / 24) * 100}%">${two(t % 24)}:00</span>`;
    else for (let d = 0; d < nd; d += state.range === "week" ? 1 : 3) h += `<span style="left:${((d + .5) / nd) * 100}%">${dlab(Math.round(w[0] / 1440) + d)}</span>`;
    return h;
  }
  function rows(w) {
    const by = {};
    S.filter((s) => s.e > w[0] && s.s < w[1] && s.e - s.s >= state.min && (!state.os || !OS.has(s.app)) && (!state.q || s.app.toLowerCase().includes(state.q.toLowerCase()))).forEach((s) => (by[s.app] = by[s.app] || []).push(s));
    return Object.entries(by).map(([a, l]) => ({ a, l, tot: l.reduce((x, s) => x + (Math.min(s.e, w[1]) - Math.max(s.s, w[0])), 0) })).sort((x, y) => y.tot - x.tot);
  }
  function paint() {
    const w = win(), rs = rows(w), span = w[1] - w[0], D = deco(w);
    document.querySelector("#lt").innerHTML = `<div class="lt-row lt-axis"><div class="lt-lab"></div><div class="lt-track" style="height:26px">${axis(w)}</div></div>` +
      (rs.length ? rs.map((r) => `<div class="lt-row"><div class="lt-lab"><div class="w6" style="white-space:nowrap">${esc(r.a)}</div><div class="t-footnote c-3 num">${dur(r.tot)} over ${r.l.length} session${r.l.length > 1 ? "s" : ""}</div></div><div class="lt-track">${D}${r.l.map((s) => { const l = Math.max(0, (s.s - w[0]) / span) * 100, wd = Math.max(.35, (Math.min(s.e, w[1]) - Math.max(s.s, w[0])) / span * 100); return `<b class="lt-bar ${s.k}" data-i="${S.indexOf(s)}" style="left:${l}%;width:${wd}%"></b>`; }).join("")}</div></div>`).join("") : `<div style="padding:60px;text-align:center" class="c-2">No sessions match these filters in this window.</div>`);
    document.querySelector("#cnt").textContent = `${rs.length} apps, ${rs.reduce((a, r) => a + r.l.length, 0)} sessions`;
    document.querySelectorAll("#lt .lt-bar").forEach((b) => { const s = S[b.dataset.i]; B.tipOn(b, () => B.tipHTML(esc(s.app), [["From", `${dlab(Math.floor(s.s / 1440))}, ${clock(s.s)} IST`], ["To", clock(s.e)], ["Length", dur(s.e - s.s)], ["Sub-sessions", s.seg], ["Use", s.k === "sustained" ? "Sustained, in front" : "Brief"]])); b.onclick = () => open(s, b); });
    document.querySelectorAll("[data-r]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.r === state.range));
    document.querySelectorAll("[data-min]").forEach((b) => b.setAttribute("aria-pressed", +b.dataset.min === state.min));
    document.querySelector("[data-os]").setAttribute("aria-pressed", state.os);
  }
  function open(s, trig) {
    const same = S.filter((x) => x.app === s.app && Math.floor(x.s / 1440) === Math.floor(s.s / 1440)).sort((a, b) => a.s - b.s), night = (s.s % 1440) < 360;
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px">${B.mono(s.app, 28)}<span class="flag">${s.k === "sustained" ? "Sustained use" : "Brief"}</span>${night ? `<span class="flag">${I("clock")}Quiet hours</span>` : ""}</div><div class="t-title3">${esc(s.app)}</div><div class="t-subhead c-3" style="margin-top:6px">${dlab(Math.floor(s.s / 1440))}, ${clock(s.s)} to ${clock(s.e)} IST, ${dur(s.e - s.s)}</div></div>${B.closeBtn}</div>
    <div class="sheet-body"><h4>Why this matters</h4><div class="t-body c-2">${night ? "This app was in front between midnight and 06:00 local, hours this machine is otherwise quiet. A disk-encryption tool opened at that hour is worth asking about." : "Time in front is when a person was using the app, not just when it was open."}</div>
    <h4>Every session that day, ${same.length}</h4><div class="inset t-subhead">${same.map((x) => `<div style="padding:8px 0;${x !== same[0] ? "border-top:1px solid var(--hairline);" : ""}display:flex;justify-content:space-between;${x === s ? "color:var(--tint-strong);font-weight:600" : ""}"><span class="num">${clock(x.s)} to ${clock(x.e)}</span><span class="c-2">${dur(x.e - x.s)}, ${x.seg} part${x.seg > 1 ? "s" : ""}</span></div>`).join("")}</div>
    <h4>Record</h4><dl class="kv"><dt>Bundle identifier</dt><dd class="mono">${BID[s.app]}</dd><dt>Sub-sessions</dt><dd>${s.seg}</dd><dt>Source</dt><dd class="mono">knowledgeC.db, /app/usage</dd></dl></div>`, trig);
  }
  const wifi = [["Home-5G", 0, 182, 1, 0], ["Priyanshu's iPhone", 120, 181, 0, 0], ["Airtel_4G_8812", 40, 120, 1, 120], ["Cafe Brew Guest", 150, 154, 1, 0], ["IITB-Guest", 88, 100, 0, 0], ["FreeAirportWiFi", 20, 21, 0, 21]];
  const wcard = `<section class="card" id="wcard" style="margin-top:24px;padding:22px 24px"><div class="card-head"><div><h3>Saved Wi-Fi networks, same view</h3><div class="sub">Each bar runs from first seen to last connected. 182 days ending 5 Nov 2026</div></div>${B.tools()}</div><div style="overflow-x:auto"><div id="wfi" style="width:100%">${wifi.map((w) => `<div class="lt-row" style="height:44px"><div class="lt-lab"><div class="w6">${w[0]}</div><div class="t-footnote c-3">${w[4] ? "Forgotten" : "Saved"}, ${w[2] - w[1]} day${w[2] - w[1] > 1 ? "s" : ""}</div></div><div class="lt-track" data-w="${w[0]}"><i class="lt-gl" style="left:25%"></i><i class="lt-gl" style="left:50%"></i><i class="lt-gl" style="left:75%"></i><b class="lt-bar sustained" style="left:${(w[1] / 182) * 100}%;width:${Math.max(.8, ((w[2] - w[1]) / 182) * 100)}%"></b><u class="wm" style="left:${(w[1] / 182) * 100}%">${w[3] ? "◆" : "◇"}</u>${w[4] ? `<u class="wm cap" style="left:${(w[4] / 182) * 100}%">|</u>` : ""}</div></div>`).join("")}</div></div>
    <div class="legend" style="margin-top:14px"><span><b class="c-2">◆</b>Person picked it</span><span><b class="c-2">◇</b>Joined automatically</span><span><b class="c-2">|</b>Forgotten</span><span class="c-3">The bar is the period the machine knew the network.</span></div></section>`;
  const tbl = B.table(["App", "Started", "Ended", "Length", "Parts", "Use"], S.filter((s) => s.pin).sort((a, b) => a.s - b.s).map((s) => [esc(s.app), `${dlab(Math.floor(s.s / 1440))}, ${clock(s.s)}`, clock(s.e), dur(s.e - s.s), s.seg, s.k]));
  document.querySelector(".page").innerHTML = B.head({ title: "App usage", count: "812 sessions, 12 apps", summary: "When each app was in front of the person, and for how long. Quiet hours are shaded so late-night use stands out.", view: "Lifespans" }) +
    `<div data-pane-body="view"><div class="fbar"><div class="seg"><button data-r="day">Day</button><button data-r="week">Week</button><button data-r="month">Month</button></div>
    <div class="seg"><button data-min="0">Any length</button><button data-min="5">5 min and over</button><button data-min="30">30 min and over</button></div><button class="chip" data-os aria-pressed="false">Hide Apple apps</button><span class="sp"></span><div class="search" style="width:220px;height:30px">${I("search")}<input id="q" placeholder="Find an app" style="background:none;border:0;outline:0;color:inherit;font:inherit;width:100%"></div></div>
    <section class="card" id="lcard" style="padding:22px 24px 18px"><div class="card-head"><div><h3 id="ltt">Thursday 5 November 2026</h3><div class="sub"><span id="cnt"></span>. Times are local, IST</div></div>${B.tools()}</div><div id="lt"></div>
    <div class="legend" style="margin-top:18px"><span><i style="width:26px;height:10px;border-radius:5px;background:var(--tint)"></i>Sustained use</span><span><i style="width:26px;height:5px;border-radius:3px;background:var(--tint);opacity:.6"></i>Brief, under 8 minutes</span><span><i style="width:18px;height:12px;border-radius:3px;background:rgba(255,255,255,.1)"></i>Quiet hours, 00:00 to 06:00</span><span class="c-3">Most time first. Hover a bar, click it for that day's sessions.</span></div></section>${wcard}</div><div data-pane-body="table" hidden>${tbl}</div>`;
  B.mount({ group: "exec", item: "App usage", icon: "play", count: 812 }); B.wireToggle();
  const ORDER = ["day", "week", "month"], TT = { day: "Thursday 5 November 2026", week: "30 October to 5 November 2026", month: "7 October to 5 November 2026" };
  const setR = (r) => { state.range = r; document.querySelector("#ltt").textContent = TT[r]; paint(); };
  document.querySelectorAll("[data-r]").forEach((b) => (b.onclick = () => setR(b.dataset.r)));
  document.querySelectorAll("[data-min]").forEach((b) => (b.onclick = () => { state.min = +b.dataset.min; paint(); }));
  document.querySelector("[data-os]").onclick = () => { state.os = !state.os; paint(); };
  document.querySelector("#q").oninput = (e) => { state.q = e.target.value; paint(); };
  B.wireTools(document.getElementById("lcard"), { in: () => setR(ORDER[Math.max(0, ORDER.indexOf(state.range) - 1)]), out: () => setR(ORDER[Math.min(2, ORDER.indexOf(state.range) + 1)]), reset: () => { state.q = ""; state.os = false; state.min = 0; document.querySelector("#q").value = ""; setR("day"); } });
  let wz = 1; const wzApply = () => (document.getElementById("wfi").style.width = wz * 100 + "%");
  B.wireTools(document.getElementById("wcard"), { in: () => { wz = Math.min(3, wz + .5); wzApply(); }, out: () => { wz = Math.max(1, wz - .5); wzApply(); }, reset: () => { wz = 1; wzApply(); } });
  document.querySelectorAll("#wcard .lt-bar").forEach((b) => { const w = wifi.find((x) => x[0] === b.parentNode.dataset.w); B.tipOn(b, () => B.tipHTML(w[0], [["Known for", `${w[2] - w[1]} days`], ["Joined", w[3] ? "Picked by the person" : "Automatically"], ["Status", w[4] ? "Forgotten" : "Saved"]])); });
  paint();
  if (window.VARIANT === "drawer") { const b = [...document.querySelectorAll("#lt .lt-bar")].find((x) => S[x.dataset.i].app === "VeraCrypt"); open(S[b.dataset.i], b); }
  window.__ready = true;
})();
