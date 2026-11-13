/* Archetype 13: Event timeline. Day sections, category glyph rail, plain-language headline, repeat collapsing. */
(function () {
  const { I, esc } = B;
  const CAT = { unlock: ["Unlocks and logins", "#6ea8ff", "user"], dl: ["Downloads and malware checks", "#4fc3d9", "download"], pw: ["Passwords", "#a58bff", "key"], dev: ["Devices", "#d98bd0", "usb"], crash: ["Crashes", "#9aa5b8", "alert"] };
  // [utc, cat, event, summary, outcome, count, lastUtc, message]
  const E = [
    ["2026-11-05T10:31:07", "unlock", "Sudo authentication failure", "priyanshu tried sudo /usr/bin/true as root and was refused: a password is required.", "Failure", 1, "", "sudo: priyanshu : a password is required ; TTY=ttys003 ; PWD=/Users/priyanshu ; USER=root ; COMMAND=/usr/bin/true"],
    ["2026-11-05T09:58:20", "unlock", "Screen unlocked", "Unlocked with the account password.", "", 1, "", "loginwindow: unlock via password for priyanshu"],
    ["2026-11-05T04:49:13", "unlock", "Screen unlocked", "Unlocked with Touch ID.", "", 1, "", "loginwindow: unlock via biometric for priyanshu"],
    ["2026-11-04T20:56:40", "dev", "External disk ejected", "SANDISK was ejected after 8 minutes.", "Success", 1, "", "diskarbitrationd: unmount disk4s1 SANDISK, eject ok"],
    ["2026-11-04T20:48:10", "dev", "External disk mounted", "SanDisk Ultra USB 3.0 appeared as SANDISK.", "Success", 1, "", "diskarbitrationd: mounted disk4s1 at /Volumes/SANDISK (exfat)"],
    ["2026-11-04T07:37:56", "dl", "Security scan found something", "XProtect XProtectRemediatorBadGacha reported status_message: FailedToRemediate.", "Detected", 1, "", "XProtectRemediatorBadGacha: scan complete, status_message=FailedToRemediate, 0 items removed"],
    ["2026-11-04T05:02:09", "unlock", "Screen unlocked", "Unlocked with Touch ID.", "", 1, "", "loginwindow: unlock via biometric for priyanshu"],
    ["2026-11-03T17:24:44", "pw", "Password rejected", "Wrong password for priyanshu.", "", 41, "2026-11-03T17:29:02", "authd: Failed to authenticate user priyanshu (41 attempts, 17:24:44 to 17:29:02 UTC)"],
    ["2026-11-02T11:20:31", "crash", "App quit unexpectedly", "Brave Browser Helper (GPU) closed on a memory fault.", "Failure", 1, "", "ReportCrash: Brave Browser Helper (GPU) [28759] crashed, EXC_BAD_ACCESS"],
    ["2026-11-01T06:40:12", "dl", "Downloaded file opened", "Opened downloaded file invoice-oct.zip (security check ran).", "Success", 1, "", "syspolicyd: assessment ok for /Users/priyanshu/Downloads/invoice-oct.zip, quarantine flag read"],
    ["2026-10-31T14:12:50", "unlock", "Screen unlocked", "Unlocked with Touch ID.", "", 1, "", "loginwindow: unlock via biometric for priyanshu"],
    ["2026-10-30T22:40:30", "dl", "Gatekeeper blocked a file", "Gatekeeper blocked a file.", "Failure", 1, "", "syspolicyd: Gatekeeper denied /Users/priyanshu/Downloads/ManyCam.dmg, unidentified developer"],
    ["2026-10-30T22:38:05", "dl", "Downloaded file opened", "Opened downloaded file ManyCam.dmg (security check ran).", "Success", 1, "", "syspolicyd: assessment started for ManyCam.dmg"],
    ["2026-10-29T19:59:47", "dl", "Downloaded file opened", "Opened downloaded file Mobile.pdf (security check ran).", "Success", 1, "", "syspolicyd: assessment ok for /Users/priyanshu/Downloads/Mobile.pdf"],
    ["2026-10-29T04:49:13", "unlock", "Screen unlocked", "Unlocked with Touch ID.", "", 1, "", "loginwindow: unlock via biometric for priyanshu"]
  ];
  const state = { cats: new Set(Object.keys(CAT)), fail: false };
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WD = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const loc = (u) => new Date(Date.parse(u + "Z") + 330 * 60000);
  const two = B.two, hhmm = (d) => `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
  const dkey = (e) => loc(e[0]).toISOString().slice(0, 10);
  const dname = (k) => { const d = new Date(k + "T00:00:00Z"); return `${WD[d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]}`; };
  const OUTI = { Success: "check", Failure: "x", Detected: "target" };
  const vis = () => E.filter((e) => state.cats.has(e[1]) && (!state.fail || e[4] === "Failure" || e[4] === "Detected"));
  function list() {
    const v = vis(), days = [...new Set(v.map(dkey))];
    if (!v.length) return `<div class="card" style="padding:60px;text-align:center"><div class="t-headline">No events match</div><div class="c-2 t-subhead" style="margin-top:6px">The unified log held no events of these kinds in its retention window.</div></div>`;
    return days.map((k) => { const ev = v.filter((e) => dkey(e) === k);
      return `<div class="ev-day"><b>${dname(k)}</b><span>${ev.reduce((a, e) => a + e[5], 0)} event${ev.reduce((a, e) => a + e[5], 0) > 1 ? "s" : ""}${ev.length !== ev.reduce((a, e) => a + e[5], 0) ? `, shown as ${ev.length}` : ""}</span></div>` +
        ev.map((e) => `<div class="ev" data-i="${E.indexOf(e)}" style="--c:${CAT[e[1]][1]}"><div class="tm" data-t="${E.indexOf(e)}">${hhmm(loc(e[0]))}</div><div class="gl"><i>${I(CAT[e[1]][2])}</i></div><div><div class="hd">${esc(e[2])}${e[5] > 1 ? `<span class="stack">×${e[5]}</span>` : ""}</div><div class="sm">${esc(e[3])}</div>${e[5] > 1 ? `<div class="ct">${hhmm(loc(e[0]))} to ${hhmm(loc(e[6]))} local, repeated</div>` : ""}</div><div>${e[4] ? `<span class="out">${I(OUTI[e[4]])}${e[4]}</span>` : ""}</div></div>`).join("");
    }).join("");
  }
  const side = () => { const days = [...new Set(E.map(dkey))].sort(), mx = Math.max(...days.map((k) => E.filter((e) => dkey(e) === k).reduce((a, e) => a + e[5], 0)));
    return `<section class="card" style="padding:20px;position:sticky;top:84px"><div class="sechead"><h3>What kind</h3></div><div style="display:grid;gap:2px;margin:0 -8px">${Object.keys(CAT).map((k) => `<button class="catrow" style="--c:${CAT[k][1]}" data-cat="${k}" aria-pressed="${state.cats.has(k)}"><i></i>${CAT[k][0]}<span class="n">${E.filter((e) => e[1] === k).reduce((a, e) => a + e[5], 0)}</span></button>`).join("")}</div>
      <div style="height:20px"></div><div class="sechead"><h3>Outcome</h3></div><div class="seg" style="display:flex"><button style="flex:1;justify-content:center" data-fail="0" aria-pressed="${!state.fail}">Everything</button><button style="flex:1;justify-content:center" data-fail="1" aria-pressed="${state.fail}">Failures and detections</button></div>
      <div style="height:24px"></div><div class="sechead"><h3>By day</h3><span>events</span></div><div style="display:flex;align-items:flex-end;gap:8px;height:64px">${days.map((k) => { const n = E.filter((e) => dkey(e) === k).reduce((a, e) => a + e[5], 0); return `<div title="${dname(k)}: ${n}" style="flex:1;display:flex;flex-direction:column;align-items:center;gap:6px"><div style="width:100%;height:${Math.max(4, (Math.log(n + 1) / Math.log(mx + 1)) * 44)}px;border-radius:4px;background:var(--tint);opacity:.8"></div><span class="t-caption c-3">${+k.slice(8)}</span></div>`; }).join("")}</div>
      <div class="t-footnote c-3" style="margin-top:12px;line-height:16px">Bar height is on a log scale, so one noisy day does not flatten the rest. Times are local, IST. Hover a time for UTC.</div></section>`; };
  function paint() {
    document.querySelector("#evl").innerHTML = list(); document.querySelector("#evs").innerHTML = side();
    document.querySelector("#cnt").textContent = `${vis().length} entries shown from 15,213 records`;
    document.querySelectorAll(".ev").forEach((r) => { const e = E[r.dataset.i]; r.onclick = () => open(e, r);
      B.tipOn(r.querySelector(".tm"), () => B.tipHTML("UTC time", [["Start", e[0].replace("T", " ") + "Z"], ...(e[6] ? [["End", e[6].replace("T", " ") + "Z"]] : [])])); });
    document.querySelectorAll("[data-cat]").forEach((b) => (b.onclick = () => { const k = b.dataset.cat; if (state.cats.size === 5) state.cats = new Set([k]); else state.cats.has(k) ? state.cats.delete(k) : state.cats.add(k); if (!state.cats.size) state.cats = new Set(Object.keys(CAT)); paint(); }));
    document.querySelectorAll("[data-fail]").forEach((b) => (b.onclick = () => { state.fail = b.dataset.fail === "1"; paint(); }));
  }
  function open(e, trig) {
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px"><span class="flag" style="color:${CAT[e[1]][1]}">${CAT[e[1]][0]}</span>${e[4] ? `<span class="out">${I(OUTI[e[4]])}${e[4]}</span>` : ""}</div><div class="t-title3">${esc(e[3])}</div><div class="t-subhead c-3" style="margin-top:6px">${dname(dkey(e))}, ${hhmm(loc(e[0]))} local (${e[0].slice(11, 16)} UTC)${e[5] > 1 ? `, repeated ${e[5]} times` : ""}</div></div>${B.closeBtn}</div>
    <div class="sheet-body"><h4>What the system logged</h4><div class="rawbox">${esc(e[7])}</div>${e[5] > 1 ? `<h4>Repeats</h4><div class="inset t-subhead c-2">Identical attempts from ${hhmm(loc(e[0]))} to ${hhmm(loc(e[6]))} local were folded into one row. Every original line is kept in the record.</div>` : ""}
    <h4>Record</h4><dl class="kv"><dt>Event</dt><dd>${esc(e[2])}</dd><dt>Category</dt><dd>${CAT[e[1]][0]}</dd><dt>Source</dt><dd class="mono">unified log, 7 day window</dd><dt>Record count</dt><dd>${e[5]}</dd></dl></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Show in Story${I("chevron")}</button></div>`, trig);
  }
  const tbl = B.table(["Time (UTC)", "Event", "Summary", "Outcome", "Category"], E.map((e) => [e[0].replace("T", " "), esc(e[2]) + (e[5] > 1 ? ` (×${e[5]})` : ""), esc(e[3]), e[4], CAT[e[1]][0]]));
  document.querySelector(".page").innerHTML = B.head({ title: "Unified logs", count: "15,213 records, 15 notable", summary: "The notable things the machine recorded, in order, written as sentences. Repeated events are folded into one row.", view: "Timeline" }) +
    `<div data-pane-body="view"><div class="ev-wrap"><div><div class="t-subhead c-3" id="cnt" style="margin-bottom:4px"></div><div id="evl"></div></div><div id="evs"></div></div></div><div data-pane-body="table" hidden>${tbl}</div>`;
  B.mount({ group: "sys", item: "Unified logs", icon: "doc", count: "15,213" }); B.wireToggle();
  if (window.VARIANT === "filtered") { state.cats = new Set(["dl"]); state.fail = true; }
  paint();
  window.__ready = true;
})();
