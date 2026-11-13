/* Archetype 15: App shelf. App tiles in interest sections, category facts merged onto tiles, History mode as an install ledger. */
(function () {
  const { I, esc } = B;
  const SEC = ["Encryption and anti-forensics", "Dark web", "VPN", "Crypto wallets", "Peer-to-peer", "Messaging", "Virtual machines", "Cloud sync", "Gaming", "Everything else"];
  const PROV = { dev: "Identified developer", store: "App Store", user: "Installed from a user folder", apt: "Manually installed (apt)", apk: "Sideloaded package", pre: "Pre-installed, launchable" };
  // name, version, section, prov, installed, facets[], extra
  const A = [
    { n: "VeraCrypt", v: "1.26.7", s: 0, p: "dev", d: "2026-10-19", f: [["Finding", "Arrived, then opened"]], sev: "high", fid: "COR-CHAIN-01", path: "/Applications/VeraCrypt.app" },
    { n: "BleachBit", v: "4.6.0", s: 0, p: "user", d: "2026-09-02", f: [["Cleaners enabled", "14"], ["Free space overwrite", "On"]], path: "~/Applications/BleachBit" },
    { n: "Tor Browser", v: "14.0.1", s: 1, p: "user", d: "2026-10-19", f: [["Bridges", "2 obfs4 bridges"], ["Last used", "19 Oct, 20:58 UTC"]], path: "~/Desktop/Tor Browser.app" },
    { n: "ProtonVPN", v: "4.3.2", s: 2, p: "store", d: "2026-08-14", f: [["Profile", "IN-FREE#12"], ["Protocol", "WireGuard, 1 endpoint"]], path: "/Applications/ProtonVPN.app" },
    { n: "Exodus", v: "25.9.12", s: 3, p: "dev", d: "2026-06-30", f: [["Wallets", "2 on disk"], ["Encrypted", "Yes"]], path: "/Applications/Exodus.app" },
    { n: "qBittorrent", v: "4.6.5", s: 4, p: "user", d: "2026-03-11", f: [["Torrents", "3"]], torrents: [["Ubuntu-24.04.iso", "5.7 GB", "ratio 1.2"], ["blender-4.2-macos.dmg", "412 MB", "ratio 0.4"], ["Concert.2019.1080p.mkv", "3.1 GB", "ratio 2.8"]], path: "/Applications/qBittorrent.app" },
    { n: "WhatsApp", v: "2.25.30", s: 5, p: "store", d: "2026-02-11", f: [["Message store", "Present"], ["Encrypted at rest", "No"]], path: "/Applications/WhatsApp.app" },
    { n: "Signal", v: "7.31.0", s: 5, p: "dev", d: "2026-01-19", f: [["Message store", "Present"], ["Encrypted at rest", "Yes"]], path: "/Applications/Signal.app" },
    { n: "Wickr Me", v: "6.4.1", s: 5, p: "dev", d: "2025-11-02", f: [["Message store", "Absent"]], gone: "2026-10-12", path: "/Applications/Wickr Me.app" },
    { n: "VirtualBox", v: "7.0.20", s: 6, p: "dev", d: "2026-04-22", f: [["Machines", "3 registered"]], path: "/Applications/VirtualBox.app" },
    { n: "Dropbox", v: "212.4", s: 7, p: "dev", d: "2025-12-04", f: [["Online-only files", "1,204"], ["Account", "Linked"]], path: "/Applications/Dropbox.app" },
    { n: "Steam", v: "2026.10", s: 8, p: "dev", d: "2026-07-09", f: [["Profile name", "priyanshu_gm"], ["Steam ID", "76561198•••••4412"]], path: "/Applications/Steam.app" },
    { n: "TubeMate", v: "3.4.23", s: 9, p: "apk", d: "2026-10-21", f: [["Reads", "Location, phone state, photos"]], flag: "Sideloaded", sev: "medium", path: "/data/app/TubeMate.apk" },
    { n: "Git", v: "2.52.0", s: 9, p: "dev", d: "2025-12-10", f: [["Publisher", "The Git Development Community"]], path: "/usr/local/git" }
  ];
  const HIST = [
    ["2026-10-21", [["21:14", "Installed", "TubeMate", "Package installer, opened on the phone"], ["19:02", "Upgraded", "Brave Browser", "1.74.51 to 1.75.178"]]],
    ["2026-10-19", [["21:07", "Installed", "VeraCrypt", "From a disk image in Downloads"], ["20:55", "Installed", "Tor Browser", "Copied to Desktop"]]],
    ["2026-10-12", [["10:40", "Removed", "Wickr Me", "Dragged to Trash"]]],
    ["2026-09-02", [["16:21", "Installed", "BleachBit", "Package from a user folder"]]]
  ];
  const state = { sec: new Set(), prov: "all", removed: true, hist: false, other: false };
  const flagged = (a) => a.sev || a.flag;
  const vis = () => A.filter((a) => (!state.sec.size || state.sec.has(a.s)) && (state.prov === "all" || (state.prov === "user" && ["user", "apt", "dev", "store"].includes(a.p) && a.p !== "apk") || (state.prov === "side" && a.p === "apk")) && (state.removed || !a.gone));
  const tile = (a) => `<a class="tile ${a.gone ? "ghost" : ""}" data-app="${a.n}">
    <div style="display:flex;gap:14px;align-items:center">${B.mono(a.n, 46)}<div style="min-width:0;flex:1"><div class="nm">${esc(a.n)}</div><div class="vs">${a.v} ${a.gone ? "" : ""}</div></div>${a.sev ? `<span class="sev ${a.sev}">${a.sev === "high" ? "High" : "Medium"}</span>` : ""}</div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px"><span class="tag">${a.gone ? "Removed " + a.gone : PROV[a.p]}</span>${a.flag ? `<span class="tag">${a.flag}</span>` : ""}</div>
    <div class="fc">${a.f.map((x) => `<div style="display:flex;justify-content:space-between;gap:10px"><span>${x[0]}</span><b class="num">${esc(x[1])}</b></div>`).join("")}</div>
    ${a.torrents ? `<div class="tor-list">${a.torrents.map((t) => `<div><span style="color:var(--label-1)">${esc(t[0])}</span><span class="num">${t[1]}</span><span class="num c-3">${t[2]}</span></div>`).join("")}</div>` : ""}
    <div class="t-caption c-3" style="margin-top:10px">${a.gone ? "Was installed " : "Installed "}${a.d}</div></a>`;
  function shelf() {
    const v = vis(); let h = "";
    SEC.forEach((s, i) => { const l = v.filter((a) => a.s === i); if (!l.length) return;
      if (i === 9 && !state.other) { h += `<div class="shelf-sec"><div class="sec-h"><h3>${s}</h3><span>${l.length} shown, 142 more not flagged</span></div><div class="shelf">${l.map(tile).join("")}</div></div>`; return; }
      h += `<div class="shelf-sec"><div class="sec-h"><h3>${s}</h3><span>${l.length} app${l.length > 1 ? "s" : ""}</span></div><div class="shelf">${l.map(tile).join("")}</div></div>`; });
    return h ? `<div class="shelf-cols">${h}</div>` : `<div class="card" style="padding:50px;text-align:center"><div class="t-headline">Nothing matches</div><div class="c-2 t-subhead" style="margin-top:6px">Only the operating system's own packages were present. They are left out by design.</div></div>`;
  }
  const ledger = () => HIST.map(([d, ev]) => `<div class="ledger-day">${d.slice(8)} ${["", "", "", "", "", "", "", "", "", "Sep", "Oct"][+d.slice(5, 7)] || ""} 2026<span>${ev.length} event${ev.length > 1 ? "s" : ""}</span></div>${ev.map((e) => `<div class="lg" data-app="${e[2]}"><span class="num c-2">${e[0]}</span><span class="out" style="margin:0;justify-self:start;${e[1] === "Removed" ? "color:var(--label-3)" : ""}">${e[1]}</span><div style="display:flex;align-items:center;gap:12px">${B.mono(e[2], 30)}<b class="w6">${e[2]}</b></div><span class="t-subhead c-3">${e[3]}</span></div>`).join("")}`).join("");
  function paint() {
    document.querySelector("#sh").innerHTML = state.hist ? `<div class="card" style="padding:12px 18px 24px">${ledger()}</div>` : shelf();
    document.querySelectorAll("[data-s]").forEach((b) => b.setAttribute("aria-pressed", state.sec.has(+b.dataset.s)));
    document.querySelectorAll("[data-pv]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.pv === state.prov));
    document.querySelector("[data-rm]").setAttribute("aria-pressed", state.removed);
    document.querySelectorAll("[data-mode]").forEach((b) => b.setAttribute("aria-pressed", (b.dataset.mode === "hist") === state.hist));
    document.querySelector("#cnt").textContent = state.hist ? "4 days with install activity" : `${vis().length} apps on the shelf`;
    document.querySelector("#flt").style.display = state.hist ? "none" : "";
    document.querySelectorAll("[data-app]").forEach((t) => { const a = A.find((x) => x.n === t.dataset.app); t.onclick = () => open(a, t); });
  }
  function open(a, trig) {
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:12px;align-items:center;margin-bottom:14px">${B.mono(a.n, 52)}<div><div class="t-title3">${esc(a.n)}</div><div class="t-subhead c-3">${a.v}, ${SEC[a.s]}</div></div></div><div style="display:flex;gap:8px">${a.sev ? `<span class="sev ${a.sev}">${a.sev === "high" ? "High" : "Medium"}</span>` : ""}<span class="tag">${a.gone ? "Removed " + a.gone : PROV[a.p]}</span></div></div>${B.closeBtn}</div>
    <div class="sheet-body">${a.fid ? `<h4>Why this matters</h4><div class="t-body c-2">${esc(a.n)} arrived in Downloads and was opened two minutes later. Finding ${a.fid}. An encryption tool can be ordinary, but it is the kind of tool that hides data.</div>` : ""}<h4>What was found about this app</h4><dl class="kv">${a.f.map((x) => `<dt>${x[0]}</dt><dd>${esc(x[1])}</dd>`).join("")}</dl>${a.torrents ? `<h4>Torrents</h4><div class="inset t-subhead">${a.torrents.map((t, i) => `<div style="padding:7px 0;${i ? "border-top:1px solid var(--hairline);" : ""}display:flex;justify-content:space-between"><span>${t[0]}</span><span class="c-3">${t[1]}, ${t[2]}</span></div>`).join("")}</div>` : ""}
    <h4>Record</h4><dl class="kv"><dt>Location</dt><dd class="mono">${esc(a.path)}</dd><dt>Installed</dt><dd>${a.d}</dd><dt>Source</dt><dd>${PROV[a.p]}</dd></dl></div>`, trig);
  }
  const tbl = B.table(["App", "Version", "Section", "Where it came from", "Installed"], A.map((a) => [esc(a.n), a.v, SEC[a.s], PROV[a.p], a.d]));
  document.querySelector(".page").innerHTML = B.head({ title: "Installed applications", count: "156 apps, 14 in view", summary: "What software was put on this device, with the kinds that matter at the top: encryption, anonymity, wallets, file sharing.", view: "Shelf" }) +
    `<div data-pane-body="view"><div class="fbar"><div class="seg"><button data-mode="shelf" aria-pressed="true">Shelf</button><button data-mode="hist" aria-pressed="false">Install history</button></div><span class="t-subhead c-3" id="cnt"></span></div>
    <div id="flt" class="fbar" style="gap:8px">${SEC.slice(0, 9).map((s, i) => `<button class="chip" data-s="${i}">${s}</button>`).join("")}<span class="sp"></span><div class="seg"><button data-pv="all">All sources</button><button data-pv="user">User-installed</button><button data-pv="side">Sideloaded</button></div><button class="chip" data-rm aria-pressed="true">Show removed</button></div><div id="sh"></div></div><div data-pane-body="table" hidden>${tbl}</div>`;
  B.mount({ group: "sys", item: "Installed software" }); B.wireToggle();
  document.querySelectorAll("[data-s]").forEach((b) => (b.onclick = () => { const k = +b.dataset.s; state.sec.has(k) ? state.sec.delete(k) : state.sec.add(k); paint(); }));
  document.querySelectorAll("[data-pv]").forEach((b) => (b.onclick = () => { state.prov = b.dataset.pv; paint(); }));
  document.querySelector("[data-rm]").onclick = () => { state.removed = !state.removed; paint(); };
  document.querySelectorAll("[data-mode]").forEach((b) => (b.onclick = () => { state.hist = b.dataset.mode === "hist"; paint(); }));
  if (window.VARIANT === "history") state.hist = true;
  paint();
  window.__ready = true;
})();
