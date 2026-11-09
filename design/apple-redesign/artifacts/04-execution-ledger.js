/* Execution ledger: one row per program, corroboration dots, 30-day run strip, out-of-place pinned on top. */
(function () {
  const { esc, ico, av, dd } = B, I = FS.icon;
  const SRC = ["Amcache", "Prefetch", "Shimcache", "Process snapshot", "Binary integrity"];
  const NOW = new Date("2026-10-20T00:00:00Z");
  // [name, path, runs, [[daysAgo, count]...], src bits "10110", flags[], group, user, lastTime]
  const P = [
    ["TOR.EXE", "C:\\Users\\Manisha Malik\\Desktop\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe", 4, [[0, 1], [1, 1], [2, 1], [3, 1]], "11110", ["Runs from user folder"], "out", "Manisha Malik", "19 Oct, 20:58"],
    ["BLEACHBIT.EXE", "C:\\Program Files\\BleachBit\\bleachbit.exe", 1, [[1, 1]], "11110", ["Wiping tool", "Finding COR-CHAIN-01"], "out", "Manisha Malik", "19 Oct, 21:10"],
    ["SVCHOST-UPDATE.EXE", "C:\\Users\\Manisha Malik\\AppData\\Roaming\\svchost-update.exe", 3, [[48 % 30, 1], [20, 1], [6, 1]], "10110", ["Looks like a system name", "Unsigned"], "out", "Manisha Malik", "14 Oct, 02:14"],
    ["P2-INVOICE-VIEWER.PDF.EXE", "C:\\Users\\Manisha Malik\\Downloads\\p2-invoice-viewer.pdf.exe", 1, [[1, 1]], "11100", ["Double extension", "Runs from Downloads"], "out", "Manisha Malik", "19 Oct, 21:09"],
    ["SQLITE3.EXE", "C:\\Users\\Manisha Malik\\Downloads\\sqlite3.exe", 2, [[19, 1], [18, 1]], "11100", ["Runs from Downloads", "Unsigned"], "out", "Manisha Malik", "1 Oct, 22:12"],
    ["ACCFIXPACKFOLDERCLEANER.EXE", "C:\\Program Files (x86)\\Acer\\Care Center\\AccFixPackFolderCleaner.exe", 13, [[0, 2], [2, 3], [3, 1], [5, 2], [7, 1], [9, 2], [12, 1], [15, 1], [21, 2], [27, 1]], "11100", [], "third", "SYSTEM", "19 Oct, 20:40"],
    ["ONEDRIVE.EXE", "C:\\Users\\Manisha Malik\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", 41, [...Array(26).keys()].map((d) => [d, 1 + (d % 3)]), "11110", ["Outside Program Files"], "third", "Manisha Malik", "20 Oct, 00:02"],
    ["CHROME.EXE", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", 66, [...Array(30).keys()].filter((d) => d % 7 !== 3).map((d) => [d, 1 + ((d * 5) % 4)]), "11110", [], "third", "Manisha Malik", "19 Oct, 23:31"],
    ["7ZFM.EXE", "C:\\Program Files\\7-Zip\\7zFM.exe", 5, [[4, 1], [9, 2], [17, 1], [26, 1]], "11100", [], "third", "Manisha Malik", "16 Oct, 11:02"],
    ["ACCUSERPS.EXE", "C:\\Program Files\\AcerCCAgent\\AccUserPS.exe", 1, [[3, 1]], "11110", [], "third", "SYSTEM", "17 Oct, 18:49"],
    ["ACERGAICAMERAW.EXE", "C:\\Windows\\System32\\DriverStore\\FileRepository\\acergai\\AcerGAICameraW.exe", 11, [[0, 4], [3, 3], [7, 4]], "11111", [], "os", "SYSTEM", "19 Oct, 20:37"],
    ["TASKHOSTW.EXE", "C:\\Windows\\System32\\taskhostw.exe", 188, [...Array(30).keys()].map((d) => [d, 6]), "11111", [], "os", "SYSTEM", "20 Oct, 00:04"],
    ["SEARCHINDEXER.EXE", "C:\\Windows\\System32\\SearchIndexer.exe", 92, [...Array(30).keys()].map((d) => [d, 3]), "11011", [], "os", "SYSTEM", "20 Oct, 00:04"]
  ].map((p, i) => ({ i, name: p[0], path: p[1], runs: p[2], days: p[3], src: p[4].split("").map((c) => c === "1"), flags: p[5], g: p[6], user: p[7], last: p[8] }));
  const st = { win: window.VARIANT === "x" ? 30 : 30, src: new Set(), flag: false, q: "", os: false };
  const inWin = (p) => p.days.some((d) => d[0] < st.win);
  const pass = (p) => inWin(p) && (!st.src.size || [...st.src].every((s) => p.src[+s])) && (!st.flag || p.flags.length) && (!st.q || (p.name + p.path).toLowerCase().includes(st.q.toLowerCase()));
  const spark = (p) => { const w = st.win, bw = 150 / w, mx = Math.max(...p.days.map((d) => d[1]), 2); return `<svg viewBox="0 0 150 30" width="150" height="30" data-tip="${esc(p.name)} \u2014 runs per day||Window:last ${w} days|Latest run:${p.last}|Total runs:${p.runs}">${p.days.filter((d) => d[0] < w).map((d) => { const h = Math.max(4, d[1] / mx * 28); return `<rect x="${150 - (d[0] + 1) * bw + 0.5}" y="${30 - h}" width="${Math.max(1.5, bw - 1.5)}" height="${h}" rx="1.2" fill="var(--tint)"/>`; }).join("")}<path d="M0 29.5H150" stroke="var(--hairline-strong)"/></svg>`; };
  const row = (p) => `<div class="lg-row click" data-open="${p.i}"><div class="nm">${av(p.name.replace(".EXE", ""), "sq")}<div style="min-width:0"><b>${esc(p.name)}</b><small>${esc(p.path)}</small></div></div><div>${spark(p)}</div><div class="runs" data-tip="Run count||Total:${p.runs}">${p.runs}</div><div><div class="dots">${p.src.map((on, k) => `<i class="${on ? "on" : ""}" data-tip="${SRC[k]}||${on ? "Seen here" : "Not seen here"}"></i>`).join("")}<em>${p.src.filter(Boolean).length} of 5</em></div><div class="last" style="margin-top:3px">Last ${p.last}</div></div><div class="lg-flags">${p.flags.map((f) => `<span class="pill ${/Finding/.test(f) ? "tint" : "line"}">${f}</span>`).join("")}</div></div>`;
  const dayBars = () => { const w = st.win, out = []; for (let d = w - 1; d >= 0; d--) { let a = 0, o = 0; P.forEach((p) => p.days.forEach((x) => { if (x[0] === d) (p.g === "out" ? (o += x[1]) : (a += x[1])); })); out.push([d, a, o]); } const mx = Math.max(...out.map((x) => x[1] + x[2])); const bw = 1100 / w;
    return `<svg class="chart" viewBox="0 0 1160 170" width="100%" height="170"><g>${[0, .5, 1].map((f) => `<line class="grid-line" x1="40" x2="1160" y1="${140 - f * 120}" y2="${140 - f * 120}"/><text x="30" y="${144 - f * 120}" text-anchor="end">${Math.round(mx * f)}</text>`).join("")}</g>${out.map((x, k) => { const h1 = x[1] / mx * 120, h2 = x[2] / mx * 120, X = 50 + k * bw, d = new Date(NOW - x[0] * 864e5).toISOString().slice(0, 10); return `<g data-tip="${dd(d + "T")}||Runs:${x[1] + x[2]}|Out of place:${x[2]}|Others:${x[1]}"><rect x="${X}" y="${140 - h1}" width="${bw - 3}" height="${h1}" rx="2" fill="var(--tint)" opacity=".75"/><rect x="${X}" y="${140 - h1 - h2}" width="${bw - 3}" height="${h2}" rx="2" fill="var(--label-1)"/></g>${k % Math.ceil(w / 8) === 0 ? `<text x="${X}" y="162">${dd(d + "T").slice(0, -5)}</text>` : ""}`; }).join("")}</svg>`; };
  const sec = (title, sub, list, extra) => `<div class="lg-sec"><h3>${title}</h3><span>${sub}</span></div>${list.map(row).join("")}${extra || ""}`;
  B.page({
    group: "exec", navItem: ["Programs run", "play", 214, "high"], title: "Programs run", viewName: "Ledger", viewIcon: "list", count: "1,382 programs from 3,904 records",
    sum: "One row per program, not per record. A program seen in five places is stronger evidence than one seen in one.",
    table: () => ({ cols: ["Program", "Path", "Run count", "Sources", "Last run", "Flags"], rows: P.map((p) => [p.name, p.path, p.runs, SRC.filter((s, k) => p.src[k]).join("; "), p.last, p.flags.join("; ")]) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="win" data-v="7">7 days</button><button data-f="win" data-v="14">14 days</button><button data-f="win" data-v="30">30 days</button></div>${SRC.slice(0, 4).map((s, k) => `<button class="chip" data-f="src" data-set data-v="${k}">${s}</button>`).join("")}<button class="chip" data-f="flag" data-bool>Flagged only</button><div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search programs"></label></div>`;
      stage.innerHTML = `<section class="card" id="ov" style="margin-bottom:22px"><div class="card-head"><div><h3>Runs per day</h3><div class="sub">Every program run in the window, counted from Prefetch, Amcache and BAM times</div></div>${B.tools("ov")}</div><div id="ovc"></div><div class="legend" style="margin-top:8px"><span><i style="background:var(--tint);opacity:.75"></i>Programs in normal places</span><span><i style="background:var(--label-1)"></i>Programs out of place</span></div></section><div class="stage" id="lg"></div>`;
      const draw = () => {
        const l = P.filter(pass), by = (g) => l.filter((p) => p.g === g);
        document.getElementById("ovc").innerHTML = dayBars();
        document.getElementById("lg").innerHTML = `<div class="lg-head" style="padding:0 22px 0 22px;margin:8px 8px 0"><span>Program</span><span>Runs per day, last ${st.win} days</span><span style="text-align:right">Runs</span><span>Seen in</span><span style="text-align:right">Flags</span></div>` +
          sec("Out of place", `${by("out").length} programs run from user folders, disguised names, or flagged by an analyzer`, by("out")) + sec("Third-party", `${by("third").length} installed applications`, by("third")) +
          `<div class="lg-sec"><h3>Windows and OS</h3><span>${by("os").length + 38} programs, shown on request</span></div>` + (st.os ? by("os").map(row).join("") : "") + `<button class="lg-fold click" data-f="os" data-bool style="width:calc(100% - 16px)"><span>${st.os ? "Hide" : "Show"} Windows and OS programs (${by("os").length + 38}) \u2014 all from C:\\Windows, signed by Microsoft</span>${I("chevron")}</button>`;
      };
      const cardEl = document.getElementById("ov"), steps = [7, 14, 30];
      B.wireTools(cardEl, { in: () => { st.win = steps[Math.max(0, steps.indexOf(st.win) - 1)]; draw(); B.sync(bar, st); }, out: () => { st.win = steps[Math.min(2, steps.indexOf(st.win) + 1)]; draw(); B.sync(bar, st); }, reset: () => { st.win = 30; draw(); B.sync(bar, st); } });
      stage.addEventListener("click", (e) => { const o = e.target.closest("[data-open]"); if (o) return detail(+o.dataset.open, o); const f = e.target.closest("[data-f]"); if (f) { st.os = !st.os; draw(); } });
      B.filters(bar, st, () => { st.win = +st.win; draw(); }); st.win = 30; draw();
      if (window.VARIANT === "drawer") detail(0, stage.querySelector('[data-open="0"]'), true);
    }
  });
  function detail(i, a, inst) {
    const p = P[i], g = (n, rows) => `<div class="srcg"><h6>${n}<span>${p.src[SRC.indexOf(n)] ? "1 record" : ""}</span></h6>${B.rec(rows)}</div>`;
    B.sheet(`${B.head(esc(p.name), esc(p.path), p.flags.map((f) => `<span class="pill line">${f}</span>`).join(""))}<div class="sheet-body"><h4>Why this row is here</h4><div class="t-body c-2">${p.src.filter(Boolean).length === 5 ? "Seen in every source, so it did run." : `Seen in ${p.src.filter(Boolean).length} of 5 sources. ${p.g === "out" ? "It lives outside Program Files and Windows, which is where people put programs they brought themselves." : ""}`}</div><h4>Every record that fed this row</h4>
      ${p.src[1] ? g("Prefetch", [["Run count", p.runs], ["Last runs", p.last + "; 18 Oct, 19:02; 17 Oct, 10:40"], ["Volume serial", "5C2E-91A7"], ["Files it loaded", "7 outside system folders", 0]]) : ""}${p.src[0] ? g("Amcache", [["First seen", "17 Oct 2026, 20:11 UTC"], ["Publisher", p.flags.includes("Unsigned") ? "Not signed" : "Signed"], ["SHA-1", "9f2c\u2026d41e"]]) : ""}${p.src[2] ? g("Shimcache", [["Last modified", "17 Oct 2026, 20:11 UTC"]]) : ""}${p.src[3] ? g("Process snapshot", [["Seen running", "at capture time"]]) : ""}</div><div class="sheet-foot"><button class="btn primary" style="flex:1">Show in Story${I("chevron")}</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();
