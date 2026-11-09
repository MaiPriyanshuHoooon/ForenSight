/* Coverage catalog: 18 archetype cards with iconographic previews, then all 209 sub-artifacts grouped by archetype. */
(function () {
  const { I, esc } = B, { archetypes: AR, map: MAP } = window.AMAP;
  const KEYS = Object.keys(AR), T = "#6ea8ff", T2 = "rgba(110,168,255,.45)", W = "rgba(255,255,255,.16)", W2 = "rgba(255,255,255,.08)";
  const PAGE = { conversation: "01-conversation", people: "02-people", "web-journey": "03-web-journey", "execution-ledger": "04-execution-ledger", "process-tree": "05-process-tree", "file-explorer": "06-file-explorer", content: "07-gallery", "hits-in-context": "08-hits-in-context", "persistence-board": "09-persistence-board", "permission-matrix": "10-permission-matrix", "connection-graph": "11-connection-graph", lifespan: "12-lifespan", "event-timeline": "13-event-timeline", console: "14-console", "app-shelf": "15-app-shelf", "evidence-chain": "16-evidence-chain", calendar: "17-calendar", "spec-sheet": "18-spec-sheet" };
  const r = (x, y, w, h, f, rx = 4) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${rx}" fill="${f}"/>`, c = (x, y, rr, f) => `<circle cx="${x}" cy="${y}" r="${rr}" fill="${f}"/>`, ln = (a, b, d, e, s = W, w = 1.4) => `<line x1="${a}" y1="${b}" x2="${d}" y2="${e}" stroke="${s}" stroke-width="${w}" stroke-linecap="round"/>`;
  const rep = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join("");
  const TH = {
    conversation: () => r(10, 12, 70, 18, W, 9) + r(80, 38, 70, 18, T2, 9) + r(10, 64, 54, 18, W, 9) + r(96, 88 - 2, 54, 0, W),
    people: () => rep(3, (i) => c(34 + i * 46, 38, 15, i === 1 ? T2 : W) + r(14 + i * 46, 62, 40, 6, W2, 3) + r(20 + i * 46, 74, 28, 5, W2, 3)),
    "web-journey": () => [[20, 70], [60, 36], [100, 62], [140, 24]].map((p, i, a) => (i ? ln(a[i - 1][0], a[i - 1][1], p[0], p[1], T2, 2) : "") + c(p[0], p[1], 7, i === 3 ? T : W)).join(""),
    "execution-ledger": () => rep(5, (i) => r(12, 12 + i * 17, 136, 11, W2, 5) + r(12, 12 + i * 17, [110, 80, 96, 40, 58][i], 11, i === 3 ? T : T2, 5)),
    "process-tree": () => ln(20, 14, 20, 84) + ln(20, 34, 50, 34) + ln(20, 60, 50, 60) + ln(70, 60, 70, 82) + ln(70, 82, 96, 82) + [[20, 14], [50, 34], [50, 60], [70, 82], [100, 82]].map((p, i) => r(p[0] - 6, p[1] - 6, 44, 12, i === 3 ? T2 : W, 4)).join(""),
    "file-explorer": () => r(12, 14, 34, 72, W2, 6) + r(54, 16, 46, 34, W, 6) + r(104, 16, 46, 34, W, 6) + r(54, 56, 46, 30, T2, 6) + r(104, 56, 46, 30, W2, 6),
    content: () => rep(6, (i) => r(12 + (i % 3) * 48, 14 + Math.floor(i / 3) * 40, 42, 34, i % 4 === 1 ? T2 : W, 7)),
    "hits-in-context": () => rep(5, (i) => r(12, 14 + i * 16, [130, 110, 124, 90, 118][i], 7, W2, 3)) + r(52, 46, 40, 7, T, 3) + r(30, 78, 34, 7, T, 3),
    "persistence-board": () => rep(3, (i) => r(12 + i * 49, 12, 44, 76, W2, 8) + rep(3 - i % 2, (j) => r(16 + i * 49, 18 + j * 22, 36, 16, i === 1 && j === 0 ? T2 : W, 5))),
    "permission-matrix": () => rep(4, (i) => rep(6, (j) => ((i * 7 + j * 3) % 5 < 2 ? c(24 + j * 22, 20 + i * 20, 6, T) : (i + j) % 3 === 0 ? `<circle cx="${24 + j * 22}" cy="${20 + i * 20}" r="5.5" fill="none" stroke="${W}" stroke-width="1.6"/>` : c(24 + j * 22, 20 + i * 20, 2, W2)))),
    "connection-graph": () => `<ellipse cx="80" cy="50" rx="26" ry="18" fill="none" stroke="${W}"/><ellipse cx="80" cy="50" rx="54" ry="34" fill="none" stroke="${W}" stroke-dasharray="2 4"/><ellipse cx="80" cy="50" rx="74" ry="46" fill="none" stroke="${W2}" stroke-dasharray="2 4"/>` + c(80, 50, 8, T) + [[54, 38], [104, 62], [26, 52], [134, 36], [112, 14], [50, 86]].map((p, i) => ln(80, 50, p[0], p[1], W2) + c(p[0], p[1], 4.5, i === 3 ? T : W)).join(""),
    lifespan: () => rep(5, (i) => r(10, 14 + i * 17, 140, 1, W2, 0) + r([14, 40, 22, 80, 56][i], 10 + i * 17, [60, 40, 30, 50, 70][i], 8, i === 2 ? T : T2, 4)),
    "event-timeline": () => ln(30, 10, 30, 90) + rep(4, (i) => c(30, 18 + i * 22, 5, i === 1 ? T : W) + r(46, 14 + i * 22, [90, 70, 100, 60][i], 8, W2, 4)),
    console: () => r(8, 8, 144, 84, "rgba(0,0,0,.35)", 8) + rep(5, (i) => r(16, 18 + i * 14, 8, 5, T2, 2) + r(30, 18 + i * 14, [90, 60, 106, 40, 76][i], 5, i === 2 ? T : W, 2)),
    "app-shelf": () => rep(6, (i) => r(12 + (i % 3) * 48, 14 + Math.floor(i / 3) * 40, 40, 34, i === 0 ? T2 : W, 9) + r(18 + (i % 3) * 48, 20 + Math.floor(i / 3) * 40, 12, 12, i === 0 ? T : W2, 4)),
    "evidence-chain": () => [[8, 40], [46, 40], [84, 40], [122, 40]].map((p, i) => r(p[0], p[1], 30, 22, i === 2 ? T2 : W, 6) + (i < 3 ? ln(p[0] + 31, 51, p[0] + 44, 51, W, 1.6) : "")).join("") + r(8, 70, 30, 14, W2, 5) + ln(38, 77, 122, 77, W2) ,
    calendar: () => rep(18, (i) => rep(5, (j) => r(14 + i * 7.6, 22 + j * 12, 6, 9, ["rgba(255,255,255,.07)", "rgba(110,168,255,.28)", "rgba(110,168,255,.55)", T][(i * 3 + j * 5 + (i % 4)) % 4], 2))),
    "spec-sheet": () => r(10, 12, 40, 40, T2, 12) + r(58, 18, 60, 8, W, 4) + r(58, 32, 42, 6, W2, 3) + rep(3, (i) => r(10, 62 + i * 11, 140, 6, W2, 3)) + `<circle cx="132" cy="30" r="14" fill="none" stroke="${W2}" stroke-width="5"/><circle cx="132" cy="30" r="14" fill="none" stroke="${T}" stroke-width="5" stroke-dasharray="52 90" transform="rotate(-90 132 30)"/>`
  };
  const count = (k) => Object.values(MAP).filter((m) => m.archetype === k).length;
  const sec = (k) => Object.entries(MAP).filter(([, m]) => m.archetype === k).sort((a, b) => a[0].localeCompare(b[0]));
  const cards = KEYS.map((k, i) => `<a class="cat-card" href="${PAGE[k]}.html"><div class="th"><svg viewBox="0 0 160 100" fill="none">${TH[k]()}</svg></div><div class="bd"><div class="no">${String(i + 1).padStart(2, "0")}</div><div class="nm">${AR[k].name}</div><div class="q">${esc(AR[k].question)}</div><div class="ft"><span>Showcase: ${esc(AR[k].showcase)}</span><span><b>${count(k)}</b> sub-artifacts</span></div></div></a>`).join("");
  const OSN = { macos: "Mac", windows: "Win", linux: "Linux", ios: "iPhone", android: "Android" };
  const state = { q: "", os: null };
  function lists() {
    return KEYS.map((k, i) => { const l = sec(k).filter(([n, m]) => (!state.q || n.toLowerCase().includes(state.q)) && (!state.os || m.os.includes(state.os))); if (!l.length) return "";
      return `<div class="sec-h" style="margin-top:34px"><h3>${String(i + 1).padStart(2, "0")} ${AR[k].name}</h3><span>${l.length} of ${count(k)}</span><a class="link t-subhead" style="margin-left:auto" href="${PAGE[k]}.html">Open the view</a></div><div class="pill-list">${l.map(([n, m]) => `<span class="sa ${m.secondary ? "" : ""}" data-n="${esc(n)}">${esc(n)}<span class="os">${m.os.map((o) => OSN[o] || o).join(", ")}</span></span>`).join("")}</div>`; }).join("");
  }
  function paint() {
    document.querySelector("#ls").innerHTML = lists();
    document.querySelectorAll("[data-os]").forEach((b) => b.setAttribute("aria-pressed", (b.dataset.os || null) === state.os));
    const n = Object.entries(MAP).filter(([nm, m]) => (!state.q || nm.toLowerCase().includes(state.q)) && (!state.os || m.os.includes(state.os))).length; document.querySelector("#tot").textContent = `${n} of ${Object.keys(MAP).length} shown`;
    document.querySelectorAll(".sa").forEach((s) => { const m = MAP[s.dataset.n]; B.tipOn(s, () => `<div class="tt">${esc(s.dataset.n)}</div><div style="max-width:300px;line-height:17px;color:var(--label-2)">${esc(m.why)}</div>${m.secondary ? `<div class="t-footnote c-3" style="margin-top:6px">Also fits: ${esc(AR[m.secondary].name)}</div>` : ""}`); });
  }
  document.querySelector(".page").innerHTML = `<div class="vh"><div><h1>Every artifact has a view<span class="n">209 sub-artifacts, 18 views</span></h1><p>Each module is shown in the shape its data actually has. This index proves none is left without a home, and shows what each view answers.</p></div></div><div class="cat-grid">${cards}</div>
    <div class="section-h" style="margin-top:56px"><h2>All 209 sub-artifacts, by view</h2><span class="aside" id="tot"></span></div><div class="fbar"><div class="seg"><button data-os="" aria-pressed="true">Every device</button>${Object.keys(OSN).map((o) => `<button data-os="${o}">${OSN[o]}</button>`).join("")}</div><span class="sp"></span><div class="search" style="width:260px;height:32px">${I("search")}<input id="q" placeholder="Find a sub-artifact" style="background:none;border:0;outline:0;color:inherit;font:inherit;width:100%"></div></div><div id="ls"></div>`;
  FS.mount({ page: "" });
  document.querySelectorAll("[data-os]").forEach((b) => (b.onclick = () => { state.os = b.dataset.os || null; paint(); }));
  document.querySelector("#q").oninput = (e) => { state.q = e.target.value.trim().toLowerCase(); paint(); };
  paint();
  window.__ready = true;
})();
