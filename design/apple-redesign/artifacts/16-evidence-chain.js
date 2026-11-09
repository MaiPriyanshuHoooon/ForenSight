/* Archetype 16: Evidence chain. One horizontal chain per file: origin, URL, app, file, what happened next. */
(function () {
  const { I, esc } = B;
  const AR = `<div class="arw"><svg viewBox="0 0 26 14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M2 7h20M17 2l5 5-5 5"/></svg></div>`;
  const ARB = `<div class="arw dash"><svg viewBox="0 0 26 14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="3 4"><path d="M2 7h20M17 2l5 5-5 5"/></svg></div>`;
  const C = [
    { id: "vc", t: "2026-10-19 21:02", type: "Disk image", origin: "veracrypt.fr", url: "launchpad.net", full: "https://launchpad.net/veracrypt/trunk/1.26.7/+download/VeraCrypt_1.26.7.dmg", app: "Safari", file: "VeraCrypt_1.26.7.dmg", next: "Opened 21:05, installed VeraCrypt.app", nextSrc: "Unified logs, Installed applications", risk: "medium", why: "Mounts a volume that can carry an application bundle. The app it installed was opened 2 minutes later." },
    { id: "crx", t: "2022-05-26 18:29", type: "Extension", origin: "chrome.google.com", url: "clients2.googleusercontent.com", full: "https://clients2.googleusercontent.com/crx/blobs/…/extension_3_0_0_0.crx", app: "Google Chrome", file: "extension_3_0_0_0.crx", next: "Extensions: matching id found", nextSrc: "Extensions", risk: "medium", why: "Adds code to the browser that runs on the pages you visit." },
    { id: "sc", t: "2022-05-26 17:46", type: "Disk image", origin: "splitcam.com", url: "splitcam.com", full: "https://splitcam.com/download/SplitCam.dmg", app: "Google Chrome", file: "SplitCam.dmg", next: "Installed applications: SplitCam.app", nextSrc: "Installed applications", risk: "medium", why: "Mounts a volume that can carry an application bundle." },
    { id: "mc", t: "2022-05-26 16:22", type: "Disk image", origin: "manycam.com", url: "download2.manycams.com", full: "https://download2.manycams.com/ManyCam.dmg", app: "Google Chrome", file: "ManyCam.dmg", next: null, risk: "medium", why: "Mounts a volume that can carry an application bundle. Arrival does not prove it was opened." }
  ];
  const G = [["AirDrop", "Files from another device", 412, "2023-01 to 2026-10", "Images, PDFs, archives"], ["Messages attachment", "Saved from a conversation", 88, "2024-03 to 2026-09", "Images, videos"], ["Mail attachment", "Saved from a message", 61, "2023-06 to 2026-08", "PDFs, spreadsheets"], ["Command-line download", "curl or wget, no origin kept", 24, "2025-11 to 2026-10", "Scripts, archives"]];
  const TYPES = ["Disk image", "Extension"];
  const state = { type: null, next: false };
  const vis = () => C.filter((c) => (!state.type || c.type === state.type) && (!state.next || c.next));
  const node = (cls, a, b, key, attrs = "") => `<div class="cn ${cls}" data-c="${key}" ${attrs}><div class="a" title="${esc(a)}">${esc(a)}</div><div class="b" title="${esc(b)}">${esc(b)}</div></div>`;
  const chain = (c) => `<div class="crow" data-row="${c.id}"><div class="chain">${node("", c.origin, "Page it was offered on", c.id)}${AR}${node("", c.url, c.full.replace("https://", "").slice(0, 38) + "…", c.id)}${AR}${node("", c.app, "Downloaded with", c.id)}${AR}<div class="cn file ${c.risk}" data-c="${c.id}"><div class="a" style="display:flex;gap:8px;align-items:center">${I("doc").replace("<svg", '<svg width="16" height="16"')}${esc(c.file)}</div><div class="b">${c.type}, ${c.t.slice(0, 10)}</div></div>${c.next ? AR : ARB}${c.next ? node("", c.next, c.nextSrc, c.id) : `<div class="cn none" data-c="${c.id}"><div class="a">No open or run recorded</div><div class="b">Arrived, nothing shows it was used</div></div>`}</div>
    <div class="cwhy"><span class="sev ${c.risk}">${c.risk === "medium" ? "Medium" : "High"}</span><span>${esc(c.why)}</span></div></div>`;
  const grp = () => G.map((g) => `<div class="grp"><div class="cn broken"><div class="a">Source not recorded</div><div class="b">No origin URL kept</div></div>${ARB}<div class="cn"><div class="a">${g[0]}</div><div class="b">${g[1]}</div></div>${ARB}<div style="padding:0 6px"><div style="display:flex;justify-content:space-between" class="t-subhead"><b class="w6 num">${g[2]} files</b><span class="c-3">${g[4]}</span></div><div class="meter" style="margin-top:6px"><i style="width:${(g[2] / 412) * 100}%"></i></div></div><div class="t-subhead c-3" style="text-align:right">${g[3]}</div></div>`).join("");
  const corr = `<div class="crow"><div class="chain" style="grid-template-columns:1fr 26px 1fr 26px 1.2fr">${node("", "Arrived", "Installed applications, no time recorded", "corr")}${ARB}${node("", "Was opened", "Recent items, 19 Oct 2026, 21:05", "corr")}${AR}<div class="cn file" style="box-shadow:0 0 0 1.5px var(--hairline-strong) inset"><div class="a">VeraCrypt.app</div><div class="b">Linked activity, 2 stages, 3 sources</div></div></div>
    <div class="cwhy" style="flex-direction:column;gap:4px"><span><b class="w6" style="color:var(--label-1)">Linked activity: VeraCrypt.app, arrived then was opened.</b> Hiding group, 2 of 3 steps found.</span><span class="c-3">An investigative lead, not a conclusion. Other explanations to rule out: a colleague installed it for work, or it was opened by a launcher.</span></div></div>`;
  function paint() {
    const v = vis();
    document.querySelector("#ch").innerHTML = v.length ? v.map(chain).join("") : `<div class="card" style="padding:50px;text-align:center"><div class="t-headline">No downloads match</div><div class="c-2 t-subhead" style="margin-top:6px">Files arriving by USB, or downloaded by command-line tools, carry no quarantine record.</div></div>`;
    document.querySelectorAll("[data-t]").forEach((b) => b.setAttribute("aria-pressed", (b.dataset.t || null) === state.type || (b.dataset.t === "" && !state.type)));
    document.querySelector("[data-nx]").setAttribute("aria-pressed", state.next);
    document.querySelector("#cnt").textContent = `${v.length} of ${C.length} downloads, newest first`;
    document.querySelectorAll("[data-c]").forEach((n) => { const c = C.find((x) => x.id === n.dataset.c); n.onclick = () => open(c, n); });
  }
  function open(c, trig) {
    if (!c) c = { id: "corr", t: "2026-10-19 21:05", file: "VeraCrypt.app", origin: "-", url: "-", full: "-", app: "-", type: "Application", next: "Opened", risk: "medium", why: "Linked activity across Installed applications and Recent items." };
    const steps = [[c.origin, "Page it was offered on", "Origin page"], [c.url, c.full, "Download address"], [c.app, "Application that saved it", "Responsible app"], [c.file, c.type + ", " + c.t, "File"], [c.next || "No open or run recorded", c.nextSrc || "Quarantine means arrived, not opened", "What happened next"]];
    B.sheet(`<div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px"><span class="sev ${c.risk}">Medium</span><span class="flag">${c.type}</span></div><div class="t-title3">${esc(c.file)}</div><div class="t-subhead c-3" style="margin-top:6px">Arrived ${c.t} UTC</div></div>${B.closeBtn}</div>
    <div class="sheet-body"><h4>Why this matters</h4><div class="t-body c-2">${esc(c.why)}</div><h4>The chain, step by step</h4><ol class="steps">${steps.map((s, i) => `<li style="color:${i === 4 && !c.next ? "var(--label-4)" : "var(--tint-strong)"}"><span class="node"></span><div style="color:var(--label-1)"><div class="t-footnote c-3">${s[2]}</div><b class="t-body w6" style="word-break:break-all">${esc(s[0])}</b><div class="t-footnote c-3 mono" style="margin-top:2px;word-break:break-all">${esc(s[1])}</div></div></li>`).join("")}</ol>
    <h4>Record</h4><dl class="kv"><dt>Source</dt><dd class="mono">com.apple.LaunchServices.QuarantineEventsV2</dd><dt>Scoring note</dt><dd>Arrived is not the same as opened.</dd></dl></div>`, trig);
  }
  const tbl = B.table(["File", "Type", "Origin page", "Downloaded with", "Arrived (UTC)", "Next step"], C.map((c) => [esc(c.file), c.type, c.origin, c.app, c.t, c.next || "No open recorded"]));
  document.querySelector(".page").innerHTML = B.head({ title: "Download provenance", count: "4 with a source, 585 without", summary: "Where each downloaded file came from, who fetched it, and what happened to it next. A grey box means nothing was recorded, which is itself an answer.", view: "Chains" }) +
    `<div data-pane-body="view"><div class="fbar"><div class="seg"><button data-t="" aria-pressed="true">All types</button>${TYPES.map((t) => `<button data-t="${t}">${t}</button>`).join("")}</div><button class="chip" data-nx aria-pressed="false">Has a next step</button><span class="sp"></span><span class="t-subhead c-3" id="cnt"></span></div>
    <div class="chain roles"><span>Origin page</span><i></i><span>Download address</span><i></i><span>App</span><i></i><span>File</span><i></i><span>What happened next</span></div><div id="ch"></div>
    <div class="sec-h" style="margin-top:34px"><h3>Downloads with no source address</h3><span>585 files in 4 groups, the first link is broken</span></div><div class="crow" style="padding-top:10px;padding-bottom:10px">${grp()}</div>
    <div class="sec-h" style="margin-top:34px"><h3>Linked finding</h3><span>The same story, told from the correlation engine</span></div>${corr}</div><div data-pane-body="table" hidden>${tbl}</div>`;
  B.mount({ group: "files", item: "Documents and downloads" }); B.wireToggle();
  document.querySelectorAll("[data-t]").forEach((b) => (b.onclick = () => { state.type = b.dataset.t || null; paint(); }));
  document.querySelector("[data-nx]").onclick = () => { state.next = !state.next; paint(); };
  paint();
  document.querySelectorAll(".crow:last-child [data-c]").forEach((n) => (n.onclick = () => open(null, n)));
  if (window.VARIANT === "drawer") open(C[3], document.querySelector('[data-row="mc"] .cn.file'));
  window.__ready = true;
})();
