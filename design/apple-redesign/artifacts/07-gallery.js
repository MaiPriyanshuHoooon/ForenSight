/* Gallery and reader: photo grid by day with badges and a zoomable tile size; Notes reader with entity hits. */
(function () {
  const { esc, ico, dd, hue } = B, I = FS.icon;
  // [file, kind, iso, saved, {gps,fav,del,hidden,dur,orig,make}]
  const P = [
    ["IMG_0244.JPG", "photo", "2026-10-28T17:54:15", "WhatsApp", { orig: "B5…EE.jpg" }], ["IMG_0243.PNG", "photo", "2026-10-28T15:19:10", "Google Pay", { orig: "GooglePay_QR.png" }], ["IMG_0242.PNG", "screenshot", "2026-10-28T12:42:29", "SpringBoard", {}], ["IMG_0241.JPG", "photo", "2026-10-28T09:03:51", "WhatsApp", { orig: "A1…7C.jpg" }],
    ["IMG_0240.JPG", "photo", "2026-10-27T21:10:02", "Camera", { gps: "28.61, 77.21" }], ["IMG_0239.JPG", "photo", "2026-10-27T21:09:40", "Camera", { gps: "28.61, 77.21" }], ["IMG_0238.PNG", "screenshot", "2026-10-27T18:02:11", "SpringBoard", {}], ["IMG_0237.MOV", "video", "2026-10-27T15:40:00", "Camera", { dur: "0:42", gps: "28.60, 77.20" }], ["IMG_0236.JPG", "photo", "2026-10-27T12:15:30", "WhatsApp", { orig: "9F…04.jpg" }],
    ["IMG_0198.HEIC", "photo", "2026-10-21T08:03:51", "Camera", { gps: "28.61, 77.21", fav: 1 }], ["IMG_0197.HEIC", "photo", "2026-10-21T08:03:12", "Camera", { gps: "28.61, 77.21" }], ["IMG_0196.PNG", "screenshot", "2026-10-21T07:50:00", "SpringBoard", {}], ["IMG_0195.JPG", "photo", "2026-10-20T19:22:41", "WhatsApp", { orig: "C8…19.jpg" }],
    ["IMG_0056.MOV", "video", "2026-10-06T14:40:13", "Camera", { dur: "0:13", gps: "28.55, 77.22", del: "7 Oct, 20:18" }], ["IMG_0055.HEIC", "photo", "2026-10-06T14:38:50", "Camera", { gps: "28.55, 77.22" }], ["IMG_0054.HEIC", "photo", "2026-10-06T14:37:02", "Camera", { gps: "28.55, 77.22", del: "7 Oct, 20:18" }],
    ["IMG_0031.JPG", "photo", "2026-09-30T22:15:40", "Camera", { hidden: 1 }], ["IMG_0030.JPG", "photo", "2026-09-30T22:14:11", "Camera", { hidden: 1 }], ["IMG_0029.PNG", "screenshot", "2026-09-30T21:50:03", "SpringBoard", {}], ["IMG_0028.JPG", "photo", "2026-09-30T20:01:18", "WhatsApp", { orig: "E2…98.jpg" }]
  ].map((p, i) => ({ i, f: p[0], k: p[1], t: p[2], by: p[3], x: p[4] }));
  const NOTES = [
    { i: 0, folder: "Notes", title: "Meeting 24 Oct", mod: "24 Oct, 16:40", body: ["Call with Kunal about the quarter close. Reach him on 95400 6xxxx or kunal@tns.example.", "Need the vendor list before Friday. Hostel wifi password is in the other note.", "Payment to supplier: UPI ID rohit.m@oksbi, amount 48,000."], hits: ["95400 6xxxx", "kunal@tns.example", "rohit.m@oksbi"] },
    { i: 1, folder: "Notes", title: "Project passwords", mod: "22 Oct, 09:12", locked: 1 },
    { i: 2, folder: "Notes", title: "Trip plan, Goa", mod: "18 Oct, 21:05", body: ["Train 12 Nov, 6:40 pm, coach B3.", "Hotel booking under the name Aman. Confirmation sent by mail.", "Cash needed: about 12,000."], hits: [] },
    { i: 3, folder: "Notes", title: "Reading list", mod: "2 Oct, 11:20", body: ["Designing Data-Intensive Applications.", "The Mythical Man-Month."], hits: [] },
    { i: 4, folder: "Work", title: "Scan of ID, from photo", mod: "30 Sep, 22:20", ocr: 91, body: ["Name: R. VERMA", "Address: Jhajjar, Haryana, 124505", "No: 4821 3390 7730"], hits: ["4821 3390 7730"] },
    { i: 5, folder: "Recently Deleted", title: "Cash handover", mod: "Deleted 19 Oct, 21:11", del: 1, body: ["Hand over the envelope on Sunday, usual place.", "Do not message about it. Call from the other SIM."], hits: [] }
  ];
  const st = { mode: window.VARIANT === "reader" ? "notes" : "grid", kind: "all", del: false, hid: false, gps: false, by: new Set(), q: "", cols: 6, sel: 0 };
  const GL = { photo: "image", video: "video", screenshot: "scan" };
  const pass = (p) => (st.kind === "all" || p.k === st.kind) && (!st.del || p.x.del) && (!st.hid || p.x.hidden) && (!st.gps || p.x.gps) && (!st.by.size || st.by.has(p.by)) && (!st.q || p.f.toLowerCase().includes(st.q.toLowerCase()));
  const tile = (p) => { const h = hue(p.f) + (p.i % 3) * 10; const b = (cls, pos, html) => `<span class="tb ${pos} ${cls || ""}">${html}</span>`;
    return `<div class="tile ${p.x.del ? "gone" : ""}" data-open="${p.i}" style="--bg:linear-gradient(${140 + p.i * 11}deg, hsl(${h} 38% 36%), hsl(${h + 30} 34% 18%))" data-tip="${p.f}||Taken:${p.t.replace("T", " ")} UTC|Saved by:${p.by}${p.x.gps ? "|Location:" + p.x.gps : ""}${p.x.del ? "|Deleted:" + p.x.del : ""}"><span class="ph">${ico(GL[p.k])}</span>
    ${p.k === "video" ? b("", "tl", ico("play") + p.x.dur) : p.k === "screenshot" ? b("", "tl", "Screenshot") : ""}${p.x.fav ? b("", "tr", ico("star").replace("<svg", '<svg style="fill:currentColor"')) : ""}${p.x.del ? b("gone", "tr", ico("trash") + "Deleted") : ""}${p.x.hidden ? b("", "tr", ico("eyeoff") + "Hidden") : ""}${p.x.gps ? b("", "br", ico("pin")) : ""}${p.by === "WhatsApp" ? b("", "bl", "WhatsApp") : ""}<span class="cap">${p.f}</span></div>`; };
  const hl = (t, hits) => hits.reduce((s, h) => s.replace(esc(h), `<mark class="hit click" data-hit="${esc(h)}" data-tip="Match from your lists||Click to open:Hits in context">${esc(h)}</mark>`), esc(t));
  function grid() {
    const list = P.filter(pass), days = [...new Set(list.map((p) => p.t.slice(0, 10)))];
    return `<div class="ggrid" style="grid-template-columns:repeat(${st.cols},1fr)">${days.map((d) => { const l = list.filter((p) => p.t.startsWith(d)); return `<div class="gal-day" style="grid-column:1/-1"><h3>${dd(d + "T")}</h3><span>${l.length} item${l.length > 1 ? "s" : ""}</span></div>${l.map(tile).join("")}`; }).join("")}</div>` || '<div class="empty">Nothing matches these filters.</div>';
  }
  function reader() {
    const folders = ["Notes", "Work", "Recently Deleted"], n = NOTES[st.sel];
    const lst = folders.map((f) => { const l = NOTES.filter((x) => x.folder === f && (!st.q || (x.title + (x.body || []).join()).toLowerCase().includes(st.q.toLowerCase()))); return l.length ? `<div class="lg-sec" style="padding:14px 10px 4px"><h3 style="font-size:13px;color:var(--label-3);font-weight:600">${f}</h3><span>${l.length}</span></div>${l.map((x) => `<div class="nrow click ${x.i === st.sel ? "on" : ""}" data-note="${x.i}"><b>${x.locked ? ico("lock").replace("<svg", '<svg style="width:13px;height:13px;display:inline;vertical-align:-2px;margin-right:6px;color:var(--label-3)"') : ""}${esc(x.title)}</b><small>${x.mod}${x.hits && x.hits.length ? ` · ${x.hits.length} hit${x.hits.length > 1 ? "s" : ""}` : ""}</small></div>`).join("")}` : ""; }).join("");
    return `<div class="stage rd"><div class="rd-l">${lst}</div><div class="rd-r">${n.ocr ? `<div class="banner">${ico("scan")}Text read from a photo by OCR. Confidence ${n.ocr}%. Check against the image before relying on it.</div>` : ""}${n.del ? `<div class="banner">${ico("trash")}In Recently Deleted. Deleted ${n.mod.replace("Deleted ", "")}.</div>` : ""}<h2>${esc(n.title)}</h2><div class="t-subhead c-3" style="margin-bottom:26px">Modified ${n.mod.replace("Deleted ", "")} · folder ${n.folder}</div>
      ${n.locked ? `<div class="card flat" style="text-align:center;padding:60px 30px">${ico("lock").replace("<svg", '<svg style="width:34px;height:34px;margin:0 auto 12px;color:var(--label-3)"')}<div class="t-headline">Content not readable</div><div class="t-subhead c-3" style="margin-top:6px">This note is locked with a password. Only its title and dates are in the backup.</div></div>` : n.body.map((l) => `<p>${hl(l, n.hits)}</p>`).join("")}</div></div>`;
  }
  B.page({
    group: "files", navItem: ["Photos and notes", "image", 612, "medium"], title: "Photos and notes", viewName: "Gallery", viewIcon: "grid", count: "468 photos and videos, 6 notes",
    sum: "The pictures and notes themselves, shown the way the person saw them. Hits from your lists are underlined in the text.",
    table: () => ({ cols: ["File", "Kind", "Taken (UTC)", "Saved by", "Location", "Flags"], rows: P.map((p) => [p.f, p.k, p.t.replace("T", " "), p.by, p.x.gps || "", [p.x.fav && "Favourite", p.x.del && "Deleted " + p.x.del, p.x.hidden && "Hidden"].filter(Boolean).join("; ")]) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="mode" data-v="grid">${ico("image")}Photos and videos</button><button data-f="mode" data-v="notes">${ico("note")}Notes</button></div><div id="gf" style="display:contents"></div><div class="grow"></div><div class="viz-tools" id="gt" style="margin-right:6px"><button data-a="out" data-tip="Smaller tiles">${I("zoomOut")}</button><button data-a="in" data-tip="Larger tiles">${I("zoomIn")}</button><button data-a="reset" data-tip="Reset size">${I("reset")}</button></div><label class="sinput">${I("search")}<input data-q placeholder="Search"></label></div>`;
      const filt = () => (document.getElementById("gf").innerHTML = st.mode === "grid" ? `<div class="seg"><button data-f="kind" data-v="all">All</button><button data-f="kind" data-v="photo">Photos</button><button data-f="kind" data-v="video">Videos</button><button data-f="kind" data-v="screenshot">Screenshots</button></div><button class="chip" data-f="del" data-bool>${ico("trash")}Deleted</button><button class="chip" data-f="hid" data-bool>${ico("eyeoff")}Hidden</button><button class="chip" data-f="gps" data-bool>${ico("pin")}Has location</button>${["Camera", "WhatsApp", "SpringBoard"].map((b) => `<button class="chip" data-f="by" data-set data-v="${b}">${b}</button>`).join("")}` : `<span class="t-subhead c-3" style="padding:0 8px">Folders: Notes, Work, Recently Deleted</span>`);
      const draw = () => { filt(); B.sync(bar, st); stage.innerHTML = st.mode === "grid" ? grid() : reader(); const gt = document.getElementById("gt"); gt.style.display = st.mode === "grid" ? "" : "none"; gt.querySelectorAll("button").forEach((b) => (b.onclick = () => { st.cols = b.dataset.a === "reset" ? 6 : Math.max(3, Math.min(9, st.cols + (b.dataset.a === "in" ? -1 : 1))); draw(); })); };
      stage.addEventListener("click", (e) => {
        const nt = e.target.closest("[data-note]"); if (nt) { st.sel = +nt.dataset.note; draw(); return; }
        const h = e.target.closest("[data-hit]"); if (h) return hitSheet(h.dataset.hit, h);
        const o = e.target.closest("[data-open]"); if (o) detail(P[+o.dataset.open], o);
      });
      B.filters(bar, st, draw); draw();
      if (window.VARIANT === "drawer") detail(P[13], stage.querySelector('[data-open="13"]'), true);
    }
  });
  function hitSheet(h, a, inst) { B.sheet(`${B.head("Match in a note", "Meeting 24 Oct", '<span class="sev high">High</span>')}<div class="sheet-body"><h4>Matched text</h4><div class="raw">${esc(h)}</div><h4>Where it was found</h4>${B.rec([["Artifact", "Notes"], ["Field", "Body text"], ["Seen also in", "Contacts, Messages and calls"]])}</div><div class="sheet-foot"><button class="btn primary" style="flex:1">Open in Hits in context${I("chevron")}</button></div>`, a, { instant: inst }); }
  function detail(p, a, inst) {
    const h = hue(p.f);
    B.sheet(`${B.head(p.f, `${dd(p.t)}, ${p.t.slice(11, 19)} UTC · saved by ${p.by}`, `${p.x.del ? `<span class="pill warn">Deleted ${p.x.del}</span>` : ""}${p.x.fav ? '<span class="pill">Favourite</span>' : ""}${p.x.hidden ? '<span class="pill">Hidden</span>' : ""}`)}<div class="sheet-body"><div class="hero" style="height:300px;background:linear-gradient(150deg,hsl(${h} 38% 38%),hsl(${h + 30} 34% 16%));display:grid;place-items:center;color:rgba(255,255,255,.4)">${ico(GL[p.k]).replace("<svg", '<svg style="width:52px;height:52px;stroke-width:1.2"')}</div><h4>About this file</h4>${B.rec([["Kind", p.k === "screenshot" ? "Screenshot" : p.k === "video" ? `Video, ${p.x.dur}` : "Photo"], ["Original name", p.x.orig], ["Camera", p.by === "Camera" ? "Apple iPhone 15 Pro" : ""], ["Location", p.x.gps], ["Saved by", p.by]])}<h4>Fingerprints</h4><div class="raw">MD5 8f14e45f…c9a2\nSHA-256 2c26b46b…a7d3e</div></div><div class="sheet-foot"><button class="btn primary" style="flex:1">Open original${I("chevron")}</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();
