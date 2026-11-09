/* Web journey: sessions timeline on the left, site dossier on the right. */
(function () {
  const { esc, ico, av, dd, hm } = B, I = FS.icon;
  // [iso, kind, browser, title/term, domain, extra]
  const E = [
    ["2022-05-26T16:18:02", "search", "Chrome", "virtual webcam for mac", "google.com", { engine: "Google" }],
    ["2022-05-26T16:19:40", "visit", "Chrome", "ManyCam — Free Virtual Webcam", "manycam.com", { n: 2, url: "https://manycam.com/" }],
    ["2022-05-26T16:21:05", "visit", "Chrome", "ManyCam pricing and plans", "manycam.com", { url: "https://manycam.com/pricing", more: 2 }],
    ["2022-05-26T16:22:28", "download", "Chrome", "ManyCam.dmg", "download2.manycams.com", { size: "98 MB", path: "/Users/priyanshu/Downloads/ManyCam.dmg" }],
    ["2022-05-26T16:31:50", "tab", "Chrome", "OBS Studio 28 release notes", "obsproject.com", {}],
    ["2022-05-26T17:40:12", "visit", "Chrome", "Download SplitCam for macOS Mojave and Catalina", "splitcam.com", { url: "https://splitcam.com/mac" }],
    ["2022-05-26T17:44:03", "search", "Chrome", "splitcam safe or not", "google.com", { engine: "Google" }],
    ["2022-05-26T17:46:20", "download", "Chrome", "SplitCam.dmg", "splitcam.com", { size: "61 MB", path: "/Users/priyanshu/Downloads/SplitCam.dmg" }],
    ["2022-05-26T18:29:10", "visit", "Chrome", "Chrome Web Store", "chrome.google.com", { url: "https://chrome.google.com/webstore" }],
    ["2022-05-26T18:33:41", "recovered", "Chrome", "cashkaro.com", "cashkaro.com", { from: "WAL file" }],
    ["2022-05-27T09:02:11", "search", "Safari", "tor browser download official", "duckduckgo.com", { engine: "DuckDuckGo" }],
    ["2022-05-27T09:03:30", "visit", "Safari", "Download Tor Browser | Tor Project", "torproject.org", { url: "https://www.torproject.org/download/" }],
    ["2022-05-27T09:05:48", "download", "Safari", "TorBrowser-11.0.13-macos_ALL.dmg", "torproject.org", { size: "108 MB", path: "/Users/priyanshu/Downloads/TorBrowser.dmg" }],
    ["2022-05-27T09:12:09", "visit", "Safari", "Inbox (2) - r.verma.work@gmail.example - Gmail", "mail.google.com", { url: "https://mail.google.com/mail/u/0/" }],
    ["2022-05-27T09:15:44", "tab", "Safari", "Secure drop — file transfer", "securedrop.example.org", {}]
  ].map((e, i) => ({ i, t: e[0], k: e[1], b: e[2], h: e[3], d: e[4], x: e[5] }));
  const S = {
    "manycam.com": { cat: "Software", v: 5, first: "26 May 2022", last: "26 May 2022", rank: 3, typed: 0, ck: 4, hint: "No account signed in", cache: ["12 documents", "31 images", "2 media", "4.6 MB"], login: null, bm: null },
    "splitcam.com": { cat: "Software", v: 2, first: "26 May 2022", last: "26 May 2022", rank: 5, typed: 0, ck: 2, hint: "", cache: ["4 documents", "9 images", "0 media", "1.1 MB"], login: null, bm: null },
    "mail.google.com": { cat: "Email", v: 214, first: "14 Feb 2021", last: "27 May 2022", rank: 1, typed: 41, ck: 22, hint: "Signed in as r.verma.work@gmail.example", cache: ["88 documents", "412 images", "0 media", "36 MB"], login: { u: "r.verma.work@gmail.example", pw: true }, bm: "Work / Mail" },
    "cashkaro.com": { cat: "Shopping", v: 0, first: "", last: "", rank: 0, typed: 0, ck: 6, hint: "", cache: ["No cache left"], login: null, bm: null, missing: true },
    "torproject.org": { cat: "Anonymity", v: 3, first: "27 May 2022", last: "27 May 2022", rank: 9, typed: 1, ck: 0, hint: "", cache: ["6 documents", "14 images", "0 media", "2.0 MB"], login: null, bm: null },
    "google.com": { cat: "Search", v: 1180, first: "02 Jan 2021", last: "27 May 2022", rank: 1, typed: 300, ck: 9, hint: "", cache: ["Search pages only"], login: null, bm: null }
  };
  const dos = (d) => S[d] || { cat: "Uncategorised", v: 1, first: "26 May 2022", last: "26 May 2022", rank: 0, typed: 0, ck: 0, hint: "", cache: ["Nothing cached"], login: null, bm: null };
  const BM = [["Work", ["Mail", "Jira board", "Team wiki"]], ["Software", ["OBS Studio", "ManyCam"]], ["Reading", ["Hacker News"]]];
  const GL = { search: "search", visit: "globe", download: "download", tab: "layers", recovered: "reset" };
  const KL = { visit: "Visits", search: "Searches", download: "Downloads", tab: "Tabs", recovered: "Recovered" };
  const st = { b: "all", k: new Set(Object.keys(KL)), dom: window.VARIANT === "recovered" ? "cashkaro.com" : "manycam.com", q: "", bm: false };
  const pass = (e) => (st.b === "all" || e.b === st.b) && st.k.has(e.k) && (!st.q || (e.h + e.d).toLowerCase().includes(st.q.toLowerCase()));
  const sessions = (list) => { const out = []; list.forEach((e) => { const l = out[out.length - 1]; if (l && l.b === e.b && Math.abs(new Date(e.t) - new Date(l.ev[l.ev.length - 1].t)) < 30 * 60e3) l.ev.push(e); else out.push({ b: e.b, ev: [e] }); }); return out; };
  const evHtml = (e) => {
    const x = e.x, q = e.k === "search";
    const head = q ? `<div class="hd q">“${esc(e.h)}”</div><div class="sub">${x.engine} search</div>` : e.k === "download" ? `<div class="hd">${esc(e.h)}</div><div class="sub">${x.size} from ${esc(e.d)}</div>` : e.k === "recovered" ? `<div class="hd">${esc(e.h)}</div><div class="sub">Recovered from the ${x.from}. Not in History.</div>` : `<div class="hd">${esc(e.h)}</div><div class="sub"><a class="link" data-dom="${e.d}">${esc(e.d)}</a>${x.n ? ` · visited ${x.n} times` : ""}${x.more ? ` · <span class="more">+${x.more} more on this page</span>` : ""}</div>`;
    return `<div class="ev click ${st.dom === e.d && !q ? "on" : ""}" data-open="${e.i}" data-tip="${esc(e.h)}||Time:${e.t.slice(11, 19)} UTC|Browser:${e.b}${x.url ? "|Address:" + x.url.slice(0, 40) : ""}"><span class="nd ${q ? "search" : e.k === "recovered" ? "rcv2" : ""}">${ico(GL[e.k])}</span><div class="bd">${head}</div><time>${hm(e.t)}</time></div>`;
  };
  const dossier = () => {
    const d = dos(st.dom), s = st.dom;
    return `<aside class="card dos"><div style="display:flex;gap:14px;align-items:center">${av(s, "lg sq")}<div style="min-width:0"><div class="t-headline" style="word-break:break-all">${esc(s)}</div><div class="t-subhead c-3">${d.cat}</div></div></div>
    ${d.missing ? `<div class="callout" style="margin-top:16px;background:transparent;box-shadow:0 0 0 1px rgba(243,194,79,.5) inset"><span style="color:var(--sev-medium)">${ico("alert")}</span><span>Missing from history. Cookies exist for this site but no visit was recorded: the history was wiped or this site was visited and cleared.</span></div>` : ""}
    <div class="big"><div><b>${d.v}</b><small>Visits</small></div><div><b>${d.rank || "n/a"}</b><small>Top Sites rank</small></div><div><b>${d.typed}</b><small>Typed in bar</small></div></div>
    <h5>When</h5><div class="ln"><span>First visit</span><span>${d.first || "none recorded"}</span></div><div class="ln"><span>Last visit</span><span>${d.last || "none recorded"}</span></div>
    <h5>What it left behind</h5><div class="ln"><span>Cookies</span><span>${d.ck}${d.hint ? "" : ""}</span></div>${d.hint ? `<div class="ln"><span>Account hint</span><span>${esc(d.hint)}</span></div>` : ""}<div class="ln"><span>Cache</span><span>${d.cache.join(", ")}</span></div>
    <h5>Saved login</h5>${d.login ? `<div class="ln"><span>Username</span><span class="mono">${esc(d.login.u)}</span></div><div class="ln"><span>Password</span><span>${d.login.pw ? "Stored (encrypted)" : "none"}</span></div>` : `<div class="t-subhead c-3">No saved login for this site.</div>`}
    <h5>Bookmark</h5><div class="t-subhead ${d.bm ? "" : "c-3"}">${d.bm ? ico("star").replace("<svg", '<svg style="width:14px;height:14px;display:inline;vertical-align:-2px;margin-right:6px"') + d.bm : "Not bookmarked."}</div></aside>
    <section class="card" style="margin-top:16px;padding:16px 20px"><button class="t-headline" data-bm style="display:flex;width:100%;align-items:center;justify-content:space-between;font-size:15px">Bookmarks <span class="c-3 t-subhead">${BM.reduce((a, f) => a + f[1].length, 0)} in ${BM.length} folders ${I("chevron").replace("<svg", `<svg style="display:inline;width:13px;height:13px;vertical-align:-2px;transform:rotate(${st.bm ? 90 : 0}deg)"`)}</span></button>${st.bm ? `<div class="bmt">${BM.map((f) => `<div class="f">${ico("folder")}${f[0]}</div>${f[1].map((n) => `<div class="it">${n}</div>`).join("")}`).join("")}</div>` : ""}</section>`;
  };
  const P = B.page({
    group: "net", navItem: ["Browser history", "globe", 4972, "medium"], title: "Browser history", viewName: "Journey", viewIcon: "story", count: "4,972 events from 3 browsers",
    sum: "What this person searched for, which pages it led to, and what they downloaded, in the order it happened.",
    table: () => ({ cols: ["Time (UTC)", "Browser", "Kind", "Title or search", "Site", "Detail"], rows: E.map((e) => [e.t.replace("T", " "), e.b, KL[e.k], e.h, e.d, e.x.size || e.x.engine || e.x.from || e.x.url || ""]) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="b" data-v="all">All browsers</button><button data-f="b" data-v="Chrome">Chrome</button><button data-f="b" data-v="Safari">Safari</button></div>${Object.entries(KL).map(([k, v]) => `<button class="chip" data-f="k" data-set data-v="${k}">${ico(GL[k])}${v} <span class="num" style="opacity:.6">${E.filter((e) => e.k === k).length}</span></button>`).join("")}<div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search titles and sites"></label></div>`;
      stage.innerHTML = `<div class="wj"><div id="jr"></div><div id="ds"></div></div>`;
      const draw = () => {
        const list = E.filter(pass), ss = sessions(list);
        document.getElementById("jr").innerHTML = ss.map((s) => { const doms = [...new Set(s.ev.map((e) => e.d))].slice(0, 5); return `<section class="card sess"><div class="sess-h"><div><div class="t-headline">${dd(s.ev[0].t)}, ${hm(s.ev[0].t)} to ${hm(s.ev[s.ev.length - 1].t)}</div><div class="t-subhead c-3">${s.b} · Profile 1 · ${s.ev.length} events</div></div><div class="fav">${doms.map((d) => `<span data-tip="${esc(d)}">${av(d, "sm sq")}</span>`).join("")}</div></div><div class="tl">${s.ev.map(evHtml).join("")}</div></section>`; }).join("") || `<div class="empty">No events match these filters.</div>`;
        document.getElementById("ds").innerHTML = dossier();
      };
      stage.addEventListener("click", (e) => {
        if (e.target.closest("[data-bm]")) { st.bm = !st.bm; draw(); return; }
        const dm = e.target.closest("[data-dom]"); if (dm) { st.dom = dm.dataset.dom; draw(); e.stopPropagation(); return; }
        const o = e.target.closest("[data-open]"); if (o) { const ev = E[+o.dataset.open]; if (ev.k !== "search") st.dom = ev.d; draw(); detail(ev.i, document.querySelector(`[data-open="${ev.i}"]`)); }
      });
      B.filters(bar, st, draw); draw();
    }
  });
  function detail(i, a, inst) {
    const e = E[i], x = e.x;
    B.sheet(`${B.head(esc(e.h), `${dd(e.t)}, ${e.t.slice(11, 19)} UTC · ${e.b}`, `<span class="pill tint">${KL[e.k].replace(/s$/, "")}</span>${e.k === "recovered" ? '<span class="pill warn">Not in History</span>' : ""}`)}<div class="sheet-body"><h4>Record</h4>${B.rec([["Site", e.d], ["Address", x.url], ["Search engine", x.engine], ["Saved to", x.path], ["Size", x.size], ["Recovered from", x.from], ["Browser", e.b + ", Profile 1"]])}<h4>Linked findings</h4><div class="inset t-subhead c-2">${e.k === "download" ? "COR-DROPPER-01: a downloaded program arrived, then ran" : "No correlated finding references this event."}</div></div><div class="sheet-foot"><button class="btn primary" style="flex:1" data-dom="${e.d}">Open site dossier</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();
