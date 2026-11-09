/* B1 shared lib: shell wiring, drawer, tooltip, filters, View|Table toggle. Offline, no fetch. */
(function () {
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const X = {
    msg: '<path d="M5 6.5A2.5 2.5 0 0 1 7.5 4h9A2.5 2.5 0 0 1 19 6.5v6a2.5 2.5 0 0 1-2.5 2.5H11l-4 3.5V15A2.5 2.5 0 0 1 5 12.5z"/>',
    phone: '<path d="M6.5 4h3l1.5 4-2 1.3a10 10 0 0 0 5.7 5.7L16 13l4 1.5v3a2 2 0 0 1-2 2A14 14 0 0 1 4.5 6a2 2 0 0 1 2-2z"/>',
    video: '<rect x="3.5" y="6.5" width="12" height="11" rx="2.5"/><path d="M15.5 10.5l5-3v9l-5-3z"/>',
    clip: '<path d="M19 11l-7 7a4.5 4.5 0 0 1-6.4-6.4l7.5-7.5a3 3 0 0 1 4.2 4.2l-7.5 7.5a1.5 1.5 0 0 1-2.1-2.1L14 8"/>',
    image: '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><circle cx="9" cy="10" r="1.6"/><path d="M4 17l5-4.5 4 3.5 3-2.5 4.5 4"/>',
    star: '<path d="M12 4l2.4 5 5.4.7-4 3.8 1 5.4L12 16.3 7.2 18.9l1-5.4-4-3.8 5.4-.7z"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    eyeoff: '<path d="M3 3l18 18M10 6a9 9 0 0 1 2-.5C18 5.5 21.5 12 21.5 12a14 14 0 0 1-3 3.6M6.4 7.6A14 14 0 0 0 2.5 12S6 18.5 12 18.5a9 9 0 0 0 3.6-.8"/>',
    pin: '<path d="M12 21s6-5.6 6-10.5a6 6 0 0 0-12 0C6 15.4 12 21 12 21z"/><circle cx="12" cy="10.5" r="2.2"/>',
    login: '<path d="M14 4.5h4.5A1.5 1.5 0 0 1 20 6v12a1.5 1.5 0 0 1-1.5 1.5H14M10 8l4 4-4 4M14 12H4"/>',
    power: '<path d="M12 3.5v8M7.2 6.5a7.5 7.5 0 1 0 9.6 0"/>',
    cal: '<rect x="4" y="5.5" width="16" height="14" rx="2.5"/><path d="M4 10h16M8.5 3.5v4M15.5 3.5v4"/>',
    bolt: '<path d="M13 3.5L5.5 13.5H12l-1 7 7.5-10H12z"/>',
    users: '<circle cx="9" cy="9" r="3"/><circle cx="17" cy="10" r="2.4"/><path d="M3.5 19c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5M15.5 14.8c2.4-.3 4.4.9 5 4"/>',
    folderx: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    note: '<path d="M6 4h12v16H6z"/><path d="M9 9h6M9 12.5h6M9 16h3"/>',
    list: '<path d="M8 6.5h12M8 12h12M8 17.5h12M4 6.5h.01M4 12h.01M4 17.5h.01"/>',
    table: '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><path d="M3.5 10h17M9.5 5v14"/>',
    grid: '<rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5"/>',
    tag: '<path d="M4 4h8l8 8-8 8-8-8z"/><circle cx="8.5" cy="8.5" r="1.2"/>',
    cut: '<path d="M4 4l16 16M20 4L4 20"/>'
  };
  const ico = (n, c) => (X[n] ? `<svg class="${c || ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6">${X[n]}</svg>` : FS.icon(n, c));
  const hue = (s) => { let h = 0; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return [196, 214, 236, 256, 276, 298, 322, 176][h % 8]; };
  const ini = (s) => String(s).replace(/[^A-Za-z0-9 ]/g, "").trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "?";
  const av = (s, cls) => `<span class="av ${cls || ""}" style="--h:${hue(s)}">${esc(ini(s))}</span>`;
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const dd = (t) => `${+t.slice(8, 10)} ${MON[+t.slice(5, 7) - 1]} ${t.slice(0, 4)}`;
  const hm = (t) => t.slice(11, 16);

  /* sidebar: add the page's item if the shell's list lacks it */
  function nav(group, item) { const g = FS.GROUPS.find((x) => x.id === group); if (g && !g.items.some((i) => i[0] === item[0])) g.items.unshift(item); }

  /* tooltip: [data-tip="Title||Label:Value|Label:Value"] */
  let tipEl;
  document.addEventListener("mouseover", (e) => {
    const t = e.target.closest && e.target.closest("[data-tip]"); if (!t) return;
    const [tt, rest] = t.dataset.tip.split("||"); tipEl && tipEl.remove();
    tipEl = document.createElement("div"); tipEl.className = "tip";
    tipEl.innerHTML = `<div class="tt">${esc(tt)}</div>${(rest || "").split("|").filter(Boolean).map((l) => { const [k, ...v] = l.split(":"); return `<div class="tl"><span>${esc(k)}</span><b>${esc(v.join(":"))}</b></div>`; }).join("")}`;
    document.body.appendChild(tipEl); const r = t.getBoundingClientRect(), w = tipEl.offsetWidth;
    tipEl.style.left = Math.max(12, Math.min(innerWidth - w - 12, r.left + r.width / 2 - w / 2)) + "px"; tipEl.style.top = (r.top - tipEl.offsetHeight - 10 < 8 ? r.bottom + 10 : r.top - tipEl.offsetHeight - 10) + "px";
  });
  document.addEventListener("mouseout", (e) => { if (e.target.closest && e.target.closest("[data-tip]") && tipEl) { tipEl.remove(); tipEl = null; } });



  /* glass drawer: floats over content, grows from the trigger, closes by x, Esc or scrim */
  let cur;
  function close() { if (!cur) return; const { s, sc } = cur; cur = null; s.classList.add("pre"); document.body.classList.remove("has-sheet"); sc.remove(); setTimeout(() => s.remove(), 300); }
  function sheet(html, anchor, o) {
    o = o || {}; if (cur) { cur.s.remove(); cur.sc.remove(); cur = null; }
    const sc = document.createElement("div"); sc.className = "scrim"; sc.onclick = close;
    const s = document.createElement("aside"); s.className = "sheet" + (o.wide ? " wide" : ""); s.setAttribute("role", "dialog"); s.innerHTML = html;
    s.querySelector("[data-close]") && (s.querySelector("[data-close]").onclick = close);
    document.body.append(sc, s); document.body.classList.add("has-sheet"); cur = { s, sc };
    if (anchor && !o.instant) { const a = anchor.getBoundingClientRect(), r = s.getBoundingClientRect(); s.style.transformOrigin = `${a.left + a.width / 2 - r.left}px ${a.top + a.height / 2 - r.top}px`; s.classList.add("pre"); s.getBoundingClientRect(); requestAnimationFrame(() => s.classList.remove("pre")); }
    return s;
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { close(); document.querySelectorAll(".card.expanded").forEach((c) => c.classList.remove("expanded")); } });
  const head = (id, sub, sevs, extra) => `<div class="sheet-head"><div style="flex:1;min-width:0"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px">${sevs || ""}</div><div class="t-title3">${id}</div><div class="t-subhead c-3" style="margin-top:6px">${sub || ""}</div></div><button class="btn round" aria-label="Close" data-close>${FS.icon("x")}</button></div>`;
  const rec = (pairs) => `<dl class="rec">${pairs.filter((p) => p[1] != null && p[1] !== "").map((p) => `<dt>${esc(p[0])}</dt><dd>${p[2] ? p[1] : esc(p[1])}</dd>`).join("")}</dl>`;

  /* filters: segs are exclusive, data-set chips toggle a set member, data-bool chips toggle a flag */
  function filters(root, st, draw) {
    root.addEventListener("click", (e) => {
      const b = e.target.closest("[data-f]"); if (!b || !root.contains(b)) return;
      const f = b.dataset.f, v = b.dataset.v;
      if (b.dataset.bool !== undefined) st[f] = !st[f];
      else if (b.dataset.set !== undefined) { st[f].has(v) ? st[f].delete(v) : st[f].add(v); }
      else st[f] = v;
      draw(); syncPress(root, st);
    });
    root.addEventListener("input", (e) => { if (e.target.dataset.q !== undefined) { st.q = e.target.value; draw(); } });
    syncPress(root, st);
  }
  function syncPress(root, st) {
    root.querySelectorAll("[data-f]").forEach((b) => { const f = b.dataset.f; b.setAttribute("aria-pressed", String(b.dataset.bool !== undefined ? !!st[f] : b.dataset.set !== undefined ? st[f].has(b.dataset.v) : st[f] === b.dataset.v)); });
  }

  /* page: header with the View | Table toggle; view(host) draws the archetype, table() returns {cols, rows} */
  function page(o) {
    const pg = document.querySelector(".page"); let mode = window.TABLE ? "table" : "view";
    nav(o.group, o.navItem);
    pg.innerHTML = `<div class="page-head"><div><h1>${o.title}</h1><p>${o.sum}</p></div><div class="headr"><span class="cnt num">${o.count}</span><div class="seg" role="group" aria-label="Presentation"><button data-m="view" aria-pressed="${mode === "view"}">${ico(o.viewIcon || "grid")}${o.viewName}</button><button data-m="table" aria-pressed="${mode === "table"}">${ico("table")}Table</button></div></div></div><div id="bar"></div><div id="stage"></div>`;
    const stage = pg.querySelector("#stage"), bar = pg.querySelector("#bar");
    const draw = () => {
      pg.querySelectorAll("[data-m]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.m === mode)));
      bar.style.display = mode === "view" ? "" : "none";
      if (mode === "view") { stage.innerHTML = ""; o.view(stage, bar); return; }
      const t = o.table(); stage.innerHTML = `<div class="stage"><div style="padding:14px 18px 0;display:flex;align-items:center;gap:12px"><span class="sinput">${FS.icon("search")}<input data-tq placeholder="Filter rows"></span><span class="t-subhead c-3"><span id="tn">${t.rows.length}</span> raw rows, nothing hidden by the view</span></div><div class="tblwrap"><table class="table"><thead><tr>${t.cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${t.rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`;
      stage.querySelector("[data-tq]").oninput = (e) => { const q = e.target.value.toLowerCase(); let n = 0; stage.querySelectorAll("tbody tr").forEach((tr) => { const ok = tr.textContent.toLowerCase().includes(q); tr.style.display = ok ? "" : "none"; n += ok; }); stage.querySelector("#tn").textContent = n; };
    };
    pg.querySelectorAll("[data-m]").forEach((b) => (b.onclick = () => { mode = b.dataset.m; draw(); }));
    FS.mount({ page: "", group: o.group, item: o.navItem[0] });
    draw(); return { bar, stage, redraw: draw };
  }
  /* viz tools: zoom in/out/reset/expand on a card; handlers supplied by the view */
  const tools = (id) => `<div class="viz-tools" data-vt="${id}"><button data-a="in" aria-label="Zoom in" data-tip="Zoom in">${FS.icon("zoomIn")}</button><button data-a="out" aria-label="Zoom out" data-tip="Zoom out">${FS.icon("zoomOut")}</button><button data-a="reset" aria-label="Reset" data-tip="Reset view">${FS.icon("reset")}</button><button data-a="expand" aria-label="Expand" data-tip="Expand">${FS.icon("expand")}</button></div>`;
  function wireTools(card, h) { card.querySelectorAll(".viz-tools button").forEach((b) => (b.onclick = () => { const a = b.dataset.a; if (a === "expand") { card.classList.toggle("expanded"); return; } h[a] && h[a](); })); }
  const sev = (s) => `<span class="sev ${s}">${s[0].toUpperCase() + s.slice(1)}</span>`;
  window.B = { sync: syncPress, esc, ico, hue, av, dd, hm, MON, nav, sheet, close, head, rec, filters, page, tools, wireTools, sev };
  window.__inst = () => !!window.VARIANT;
})();
