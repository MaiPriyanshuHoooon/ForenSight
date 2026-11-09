/* Hits in context: one card per matched value, every place it turned up beneath it. */
(function () {
  const { esc, ico, dd } = B, I = FS.icon;
  // PII values are synthetic. occ: [snippet with **match**, sub-artifact, field, path, thumb?, note]
  const H = [
    { id: 1, kind: "pii", ent: "Aadhaar number", val: "4821 3390 7730", mask: "4821 •••• 7730", chk: 1, sev: "high", occ: [["…Jhajjar, Haryana, 124505 **4821 3390 7730** = DX 1947…", "Document Content", "Text from the image", "/Users/priyanshu/Downloads/scan_0412.jpg", "iPhone 15 Pro", "Read by OCR"]] },
    { id: 2, kind: "pii", ent: "Email address", val: "r.verma.work@gmail.example", chk: 0, sev: "medium", occ: [["**r.verma.work@gmail.example**", "Saved Logins", "Username", "Chrome, Profile 1 (5 saved logins)"], ["Inbox (2) - **r.verma.work@gmail.example** - Gmail", "Browser history", "Page title", "mail.google.com"]] },
    { id: 3, kind: "pii", ent: "Login token (JWT)", val: "eyJ0eXAiOiJKV1QiLCJhbGciOi…", chk: 0, sev: "high", occ: [["…/documents/fe45…/pdf?jwt=**eyJ0eXAiOiJKV1Qi…**", "Downloads", "Source address", "/Users/priyanshu/Downloads/statement.pdf"]] },
    { id: 4, kind: "pii", ent: "Card number", val: "4111 1111 1111 1111", mask: "4111 •••• 1111", chk: 1, sev: "high", occ: [["card number ending **1111**", "Autofill", "Field name", "Chrome, Profile 1"]] },
    { id: 5, kind: "hash", ent: "Known-bad program", val: "/private/tmp/.com.apple.helper", chk: 0, sev: "critical", ioc: 1, occ: [["Matches **a3f1c9…7e2b** in list “Case hashset 12”, and the program is running now", "Process Snapshot", "Image", "pid 61087, user priyanshu"]], list: ["Case hashset 12", "NSRL baddies, 2026-09"] },
    { id: 6, kind: "yara", ent: "YARA rule", val: "Mimikatz_Strings", chk: 0, sev: "high", occ: [["Rule matched 4 strings, including **sekurlsa::logonpasswords**", "Files", "Contents", "/Users/priyanshu/Downloads/p2-tools/m.exe"]], desc: "Strings from the Mimikatz credential tool" },
    { id: 7, kind: "kw", ent: "Keyword", val: "wire transfer", chk: 0, sev: "medium", occ: [["…approved the **wire transfer** before the audit starts, delete this…", "Messages", "Message text", "WhatsApp, Group 7"], ["Subject: **Wire transfer** confirmation 4411", "Document Content", "Text", "/Users/priyanshu/Documents/Accounts 2026/Q3-statement.pdf"]] }
  ];
  const KL = { pii: "Identity numbers", kw: "Keywords", yara: "YARA", hash: "Known-bad files" };
  const st = { kind: "all", chk: false, sev: "all", q: "", rev: new Set(window.VARIANT === "drawer" ? [1] : []) };
  const pass = (h) => (st.kind === "all" || h.kind === st.kind) && (!st.chk || h.chk) && (st.sev === "all" || h.sev === st.sev) && (!st.q || (h.val + h.ent + h.occ.map((o) => o[0] + o[3]).join()).toLowerCase().includes(st.q.toLowerCase()));
  const snip = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, '<mark class="hit">$1</mark>');
  const sevB = (h) => (h.ioc ? `<span class="sev critical ioc">${ico("target")}Known-bad, running</span>` : B.sev(h.sev));
  const card = (h) => { const rv = st.rev.has(h.id), val = h.mask && !rv ? h.mask : h.val;
    return `<section class="card hcard"><div class="hh"><span class="val" style="${h.kind === "yara" || h.kind === "kw" ? "font-family:var(--font);letter-spacing:-.02em;font-size:24px;font-weight:620" : ""}">${esc(val)}</span>${h.mask ? `<button class="eye" data-rev="${h.id}" data-tip="${rv ? "Hide the number" : "Show the full number"}">${ico(rv ? "eyeoff" : "eye")}</button>` : ""}<span class="pill">${esc(h.ent)}</span>${h.chk ? `<span class="seal" data-tip="Checksum verified||The digits pass the number's own check, so this is a real number, not just the right shape|Result:Medium raised to High">${ico("check")}Checksum verified</span>` : ""}<div style="margin-left:auto">${sevB(h)}</div></div>
      ${h.desc ? `<div class="t-subhead c-3" style="margin-top:6px">${h.desc}</div>` : ""}${h.list ? `<div class="hcompare"><div><small>Found in list</small>${h.list[0]}</div><div><small>Also found in list</small>${h.list[1]}</div></div>` : ""}
      <div style="margin-top:6px" class="t-footnote c-3">${h.occ.length === 1 ? "1 place" : h.occ.length + " places"} this turned up</div>${h.occ.map((o, k) => `<div class="occ click" data-open="${h.id}:${k}"><div><q>${snip(o[0])}</q><span class="pth">${esc(o[3])}</span></div><div class="src ${o[4] ? "img" : ""}">${o[4] ? `<span class="thumb">${ico("image")}</span>` : ""}<div><a class="link">${esc(o[1])}</a><small>${esc(o[2])}${o[4] ? " · " + esc(o[4]) : ""}</small></div></div></div>`).join("")}</section>`; };
  B.page({
    group: "files", navItem: ["Flagged-file matches", "target", 14, "high"], title: "Matches from your lists", viewName: "In context", viewIcon: "target", count: "14 matches in 7 values",
    sum: "Each value you asked to watch for, or a number that checks out, with the words around it wherever it appeared.",
    table: () => ({ cols: ["Value", "Kind", "Place", "Source", "Where", "Checksum", "Severity"], rows: H.flatMap((h) => h.occ.map((o) => [h.mask || h.val, h.ent, o[0].replace(/\*\*/g, ""), o[1] + ", " + o[2], o[3], h.chk ? "Verified" : "", h.sev])) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="kind" data-v="all">All <span class="n">${H.length}</span></button>${Object.entries(KL).map(([k, v]) => `<button data-f="kind" data-v="${k}">${v} <span class="n">${H.filter((h) => h.kind === k).length}</span></button>`).join("")}</div><button class="chip" data-f="chk" data-bool>${ico("check")}Checksum verified only</button><div class="seg"><button data-f="sev" data-v="all">Any severity</button><button data-f="sev" data-v="critical"><i class="sevdot" style="background:var(--sev-critical)"></i>Critical</button><button data-f="sev" data-v="high"><i class="sevdot high"></i>High</button><button data-f="sev" data-v="medium"><i class="sevdot medium"></i>Medium</button></div><div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search values and context"></label></div>`;
      const draw = () => { const l = H.filter(pass); stage.innerHTML = l.map(card).join("") || '<div class="empty">No matches with these filters. If no keyword list or hash set was supplied in sidecar/, this page stays empty by design.</div>'; };
      stage.addEventListener("click", (e) => {
        const r = e.target.closest("[data-rev]"); if (r) { const id = +r.dataset.rev; st.rev.has(id) ? st.rev.delete(id) : st.rev.add(id); draw(); return; }
        const o = e.target.closest("[data-open]"); if (o) { const [id, k] = o.dataset.open.split(":"); detail(H.find((x) => x.id === +id), +k, o); }
      });
      B.filters(bar, st, draw); draw();
      if (window.VARIANT === "drawer") detail(H[0], 0, stage.querySelector('[data-open="1:0"]'), true);
    }
  });
  function detail(h, k, a, inst) {
    const o = h.occ[k], rv = st.rev.has(h.id);
    B.sheet(`${B.head(esc(h.ent), esc(o[1] + " · " + o[2]), `${sevB(h)}${h.chk ? `<span class="seal">${ico("check")}Checksum verified</span>` : ""}`)}<div class="sheet-body"><h4>Matched value</h4><div class="raw" style="font-size:15px">${esc(h.mask && !rv ? h.mask : h.val)}</div><h4>In context</h4><div class="inset t-body" style="line-height:24px">${snip(o[0])}</div><h4>The record it came from</h4>${B.rec([["Artifact", o[1]], ["Field", o[2]], ["Path or source", o[3]], ["Camera", o[4] || ""], ["How it was read", o[5] || "Stored text"], ["Seen also in", h.occ.length > 1 ? h.occ.map((x) => x[1]).filter((x) => x !== o[1]).join(", ") : "Nowhere else"]])}<h4>Why this is ${h.sev}</h4><div class="t-subhead c-2">${h.chk ? "The digits pass the number's own checksum, so this is a valid number and not only the right shape. Valid numbers are raised from Medium to High." : h.ioc ? "The program's fingerprint is in a known-bad list and it was running at capture." : "The text matches a watched pattern. Shape alone is not proof, so it stays at its base level."}</div></div><div class="sheet-foot"><button class="btn primary" style="flex:1">Open the source record${I("chevron")}</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();
