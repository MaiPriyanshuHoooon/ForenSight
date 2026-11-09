/* Archetype 17: Calendar. Year heatmap per account, 96-cell day strip with quiet hours, agenda month for calendar events. */
(function () {
  const { I, esc, rng, two } = B;
  const START = Date.UTC(2025, 10, 3), WEEKS = 53; // Monday 3 Nov 2025
  const key = (t) => new Date(t).toISOString().slice(0, 10);
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dfmt = (k) => { const d = new Date(k + "T00:00:00Z"); return `${["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
  const data = { priyanshu: {}, admin: {} }, R = rng(11);
  for (let w = 0; w < WEEKS; w++) for (let d = 0; d < 7; d++) {
    const t = START + (w * 7 + d) * 864e5; if (t > Date.UTC(2026, 10, 5)) continue; const k = key(t);
    const busy = R() < (d < 5 ? .82 : .5), base = busy ? Math.floor(20 + R() * R() * 180) : R() < .3 ? Math.floor(R() * 6) : 0;
    if (base) data.priyanshu[k] = base; if (R() < .12) data.admin[k] = 1 + Math.floor(R() * 14);
  }
  Object.assign(data.priyanshu, { "2026-11-05": 214, "2026-11-04": 167, "2026-11-03": 98, "2026-10-19": 3 });
  const UNU = new Set(["2026-11-04", "2026-10-19", "2026-09-20"]);
  const lvl = (n, min) => (n < min ? -1 : n === 0 ? 0 : n < 10 ? 1 : n < 40 ? 2 : n < 100 ? 3 : n < 160 ? 4 : 5);
  // 96 quarter-hour cells in UTC, shaped by day
  function quarters(k) {
    const n = data[state.acct][k] || 0, q = new Array(96).fill(0), r = rng(+k.replace(/-/g, "") % 9973);
    const bursts = { "2026-11-05": [[16, 34, 0.8], [42, 43, 0.12]], "2026-11-04": [[20, 36, 0.7], [83, 84, 0.2]], "2026-11-03": [[69, 70, 0.95]], "2026-10-19": [[84, 84, 1]] }[k] || [[16, 48, 1]];
    let left = n; bursts.forEach(([a, b, share]) => { let m = Math.round(n * share); for (let i = 0; i < m; i++) { q[a + Math.floor(r() * (b - a + 1))]++; left--; } });
    return q;
  }
  const state = { acct: "priyanshu", min: 0, sel: "2026-11-05", aday: "2026-11-05" };
  function heat() {
    const cells = []; for (let w = 0; w < WEEKS; w++) for (let d = 0; d < 7; d++) { const t = START + (w * 7 + d) * 864e5, k = key(t); cells.push([k, t > Date.UTC(2026, 10, 5)]); }
    return `<div class="hm">${cells.map(([k, fut]) => { if (fut) return `<i class="nodata"></i>`; const n = data[state.acct][k] || 0, l = lvl(n, state.min); return `<i data-k="${k}" class="${l < 0 ? "l" + (n ? 1 : 0) + " dim" : "l" + l} ${k === state.sel ? "sel" : ""} ${UNU.has(k) && state.acct === "priyanshu" ? "unu" : ""}"></i>`; }).join("")}</div>`;
  }
  function months() { let h = ""; for (let w = 0; w < WEEKS; w += 1) { const d = new Date(START + w * 7 * 864e5); if (d.getUTCDate() <= 7) h += `<span style="position:absolute;left:${w * 18}px">${MON[d.getUTCMonth()]}</span>`; } return h; }
  function strip(k) {
    const q = quarters(k), mx = Math.max(1, ...q);
    const quiet = (i) => i >= 74 || i < 2; // 18:30 to 00:30 UTC is 00:00 to 06:00 IST
    return `<div style="position:relative"><div style="position:absolute;left:0;width:${(2 / 96) * 100}%;top:-6px;bottom:22px;background:rgba(255,255,255,.07);border-radius:6px"></div><div style="position:absolute;left:${(74 / 96) * 100}%;right:0;top:-6px;bottom:22px;background:rgba(255,255,255,.07);border-radius:6px"></div>
      <div class="qh" style="position:relative">${q.map((c, i) => `<i class="${c ? "" : "z"}" data-q="${i}" style="height:${c ? Math.max(6, (c / mx) * 70) : 2}px"></i>`).join("")}</div>
      <div style="position:relative;height:20px;margin-top:6px">${[0, 3, 6, 9, 12, 15, 18, 21, 24].map((h) => `<span class="t-caption c-3 num" style="position:absolute;left:${(h / 24) * 100}%;transform:translateX(${h === 24 ? "-100%" : h === 0 ? "0" : "-50%"})">${two(h % 24)}:00</span>`).join("")}</div></div>`;
  }
  const EVT = { "2026-11-02": [["Team standup", "09:30"]], "2026-11-03": [["Team standup", "09:30"], ["Dentist", "10:30", "Smile Care, Andheri"]], "2026-11-04": [["Team standup", "09:30"], ["Meet Karan", "19:00", "Hotel Taj, Colaba"]], "2026-11-05": [["Team standup", "09:30"], ["Flight BOM to DEL", "06:15"]], "2026-11-06": [["Ravi's birthday", "All day"], ["Team standup", "09:30"]], "2026-11-09": [["Team standup", "09:30"]], "2026-11-10": [["Visa appointment", "11:00", "VFS Global, BKC"]] };
  function agenda() {
    const first = Date.UTC(2026, 10, 1), lead = (new Date(first).getUTCDay() + 6) % 7; let cells = "";
    for (let i = 0; i < 35; i++) { const t = first + (i - lead) * 864e5, k = key(t), d = new Date(t), cur = d.getUTCMonth() === 10; const ev = EVT[k] || [];
      cells += `<div class="d ${cur ? "" : "mute"} ${k === state.aday ? "sel" : ""} ${k === "2026-11-05" ? "today" : ""}" data-a="${k}"><div class="n">${d.getUTCDate()}</div>${ev.slice(0, 2).map((e) => `<span class="ev1 ${e[1] === "All day" ? "all" : ""}">${e[1] !== "All day" ? e[1] + " " : ""}${esc(e[0])}</span>`).join("")}${ev.length > 2 ? `<span class="t-caption c-3">+${ev.length - 2} more</span>` : ""}</div>`; }
    return `<div class="cal">${["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((x) => `<div class="dh">${x}</div>`).join("")}${cells}</div>`;
  }
  const alist = () => { const ev = EVT[state.aday] || []; return `<div class="sechead"><h3>${dfmt(state.aday).split(" ").slice(0, 3).join(" ")}</h3><span>${ev.length} event${ev.length === 1 ? "" : "s"}</span></div>${ev.length ? ev.map((e) => `<div style="padding:12px 0;border-top:1px solid var(--hairline)"><div style="display:flex;justify-content:space-between"><b class="w6">${esc(e[0])}</b><span class="c-3 t-subhead num">${e[1]}</span></div><div class="t-subhead c-3" style="margin-top:2px">${e[2] ? esc(e[2]) : "No location"}, organiser priyanshu@gmail.com</div></div>`).join("") : `<div class="t-subhead c-3">Nothing scheduled this day.</div>`}`; };
  function paint() {
    const tot = Object.values(data[state.acct]).reduce((a, b) => a + b, 0);
    document.querySelector("#hm").innerHTML = `<div style="display:flex;gap:10px"><div style="display:grid;grid-template-rows:repeat(7,15px);gap:3px;margin-top:20px" class="t-caption c-3"><span>Mon</span><span></span><span>Wed</span><span></span><span>Fri</span><span></span><span>Sun</span></div><div style="flex:1;overflow-x:auto;padding-bottom:6px"><div style="position:relative;height:20px;font-size:11px;color:var(--label-3)">${months()}</div>${heat()}</div></div>`;
    document.querySelector("#hcnt").textContent = `${tot.toLocaleString("en-US")} dated acts for ${state.acct}`;
    document.querySelector("#day").innerHTML = `<div class="card-head" style="margin-bottom:12px"><div><h3>${dfmt(state.sel)}</h3><div class="sub">${data[state.acct][state.sel] || 0} acts in 15-minute steps, UTC. Shaded: quiet hours, 00:00 to 06:00 local</div></div><button class="btn" id="dd">${I("chevron")}Day details</button></div>${strip(state.sel)}`;
    document.querySelectorAll(".hm i[data-k]").forEach((c) => { const k = c.dataset.k; c.onclick = () => { state.sel = k; paint(); drawer(k, c); }; B.tipOn(c, () => B.tipHTML(dfmt(k).replace(/ \d{4}$/, ""), [["Acts", data[state.acct][k] || 0], ...(UNU.has(k) && state.acct === "priyanshu" ? [["Flag", "Unusual hours"]] : [])])); });
    document.querySelectorAll(".qh i").forEach((c) => { const i = +c.dataset.q, q = quarters(state.sel); B.tipOn(c, () => B.tipHTML(`${two(Math.floor(i / 4))}:${two((i % 4) * 15)} to ${two(Math.floor((i + 1) / 4) % 24)}:${two(((i + 1) % 4) * 15)} UTC`, [["Acts", q[i]], ["Local", `${two(Math.floor(((i * 15 + 330) % 1440) / 60))}:${two((i * 15 + 330) % 60)} IST`]])); });
    document.querySelector("#dd").onclick = (e) => drawer(state.sel, e.currentTarget);
    document.querySelectorAll("[data-ac]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.ac === state.acct));
    document.querySelectorAll("[data-mn]").forEach((b) => b.setAttribute("aria-pressed", +b.dataset.mn === state.min));
    document.querySelector("#ag").innerHTML = agenda(); document.querySelector("#al").innerHTML = alist();
    document.querySelectorAll("[data-a]").forEach((c) => (c.onclick = () => { state.aday = c.dataset.a; paint(); }));
  }
  function drawer(k, trig) {
    const n = data[state.acct][k] || 0, src = [["Programs run", .34], ["Recent files", .22], ["Browser history", .21], ["Command history", .12], ["Sign-ins", .07], ["Other", .04]].map((s) => [s[0], Math.round(n * s[1])]);
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px"><span class="flag">${state.acct}</span>${UNU.has(k) ? `<span class="flag">${I("clock")}Unusual hours</span>` : ""}</div><div class="t-title3">${dfmt(k)}</div><div class="t-subhead c-3" style="margin-top:6px">${n} dated acts</div></div>${B.closeBtn}</div>
    <div class="sheet-body">${UNU.has(k) ? `<h4>How unusual this is</h4><div class="t-body c-2">Most activity on this machine falls between 04:00 and 12:00 UTC. ${k === "2026-11-04" ? "On this day there was also a burst near 20:45 UTC, which is 02:15 local, when a disk-encryption app was opened." : "This day has activity only outside those hours."}</div>` : ""}<h4>Busiest quarter-hours</h4>${strip(k)}<h4>Counts by source</h4><div>${src.map((s) => `<div class="bar-row" style="grid-template-columns:130px 1fr 40px"><span>${s[0]}</span><div class="track"><i style="width:${(s[1] / Math.max(1, src[0][1])) * 100}%"></i></div><span class="val">${s[1]}</span></div>`).join("")}</div></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Show this day in Unified logs${I("chevron")}</button></div>`, trig);
  }
  const tbl = B.table(["Day", "Acts", "Account", "Unusual hours"], Object.keys(data.priyanshu).sort().reverse().slice(0, 14).map((k) => [k, data.priyanshu[k], "priyanshu", UNU.has(k) ? "Yes" : ""]));
  document.querySelector(".page").innerHTML = B.head({ title: "Activity by day", count: "28,614 dated acts", summary: "On which days and at what hours this person was active. Brighter squares are busier days. A white dot marks a day with unusual-hours activity.", view: "Calendar" }) +
    `<div data-pane-body="view"><div class="fbar"><div class="seg"><button data-ac="priyanshu">priyanshu</button><button data-ac="admin">admin</button></div><div class="seg"><button data-mn="0">Any activity</button><button data-mn="10">10 or more</button><button data-mn="100">100 or more</button></div><span class="chip">${I("clock")}Nov 2025 to Nov 2026</span></div>
    <section class="card" id="hcard" style="padding:22px 24px 20px"><div class="card-head"><div><h3>Every day in the last year</h3><div class="sub" id="hcnt"></div></div>${B.tools()}</div><div id="hm"></div>
    <div class="legend" style="margin-top:14px;align-items:center"><span class="c-3">Fewer acts</span>${[0, 1, 2, 3, 4, 5].map((l) => `<span style="gap:0"><i class="l${l}" style="width:17px;height:17px;border-radius:5px"></i></span>`).join("")}<span class="c-3">More. Steps: 1, 10, 40, 100, 160 and over</span><span style="margin-left:auto"><i style="width:8px;height:8px;border-radius:50%;background:#fff"></i>Unusual hours</span></div></section>
    <section class="card" id="day" style="margin-top:20px;padding:22px 24px 16px"></section>
    <div class="sec-h" style="margin-top:34px"><h3>Calendar events on the phone</h3><span>November 2026, Android calendar</span></div>
    <div style="display:grid;grid-template-columns:1fr 300px;gap:20px;align-items:start"><section class="card" style="padding:16px"><div id="ag"></div></section><section class="card" id="al" style="padding:22px"></section></div></div><div data-pane-body="table" hidden>${tbl}</div>`;
  B.mount({ group: "exec", item: "Activity by day", icon: "clock", count: "28.6k" }); B.wireToggle();
  document.querySelectorAll("[data-ac]").forEach((b) => (b.onclick = () => { state.acct = b.dataset.ac; paint(); }));
  document.querySelectorAll("[data-mn]").forEach((b) => (b.onclick = () => { state.min = +b.dataset.mn; paint(); }));
  B.wireTools(document.getElementById("hcard"), { in: () => document.querySelector("#hm .hm").style.setProperty("zoom", 1.25), out: () => document.querySelector("#hm .hm").style.setProperty("zoom", 0.85), reset: () => { state.min = 0; state.sel = "2026-11-05"; paint(); } });
  if (window.VARIANT === "drawer") state.sel = "2026-11-04";
  paint();
  if (window.VARIANT === "drawer") { try { drawer("2026-11-04", document.querySelector('[data-k="2026-11-04"]')); } catch (e) { document.body.insertAdjacentHTML("beforeend", "<pre style='position:fixed;top:0;left:0;z-index:99;color:red'>" + e.stack + "</pre>"); } }
  window.__ready = true;
})();
