/* App shell: sidebar + toolbar injected around <div class="main"><div class="page">. Usage: FS.mount({ page:'dashboard', group:'exec' }) */
(function () {
  /* theme: ?theme=blue|black beats localStorage; theme-blue.css is loaded from here so no page needs an edit */
  const SRC = document.currentScript && document.currentScript.src, qp = new URLSearchParams(location.search).get("theme");
  const THEMES = { black: "Black", midnight: "Midnight · blue chrome", inkroom: "Blue room · black cards", bluecards: "Black room · blue cards", horizon: "Horizon · blue to black", blue: "ForenSight Blue", abyss: "Abyss · darker blue", obsidian: "Obsidian · pure black", spruce: "Spruce · green", ember: "Ember · orange", aubergine: "Aubergine · violet", paper: "Case File · paper" };
  let theme = qp in THEMES ? qp : (() => { try { return localStorage.getItem("fs-theme"); } catch (e) { return null; } })() || "black";
  if (!(theme in THEMES)) theme = "black";
  const root = document.documentElement;
  if (SRC) ["blue", "midnight", "paper", "more"].forEach((t) => { const l = document.createElement("link"); l.rel = "stylesheet"; l.href = SRC.replace(/shell\.js.*$/, `theme-${t}.css`); document.head.appendChild(l); });
  const setTheme = (t) => { theme = t; if (t !== "black") root.setAttribute("data-theme", t); else root.removeAttribute("data-theme"); try { localStorage.setItem("fs-theme", t); } catch (e) {} const sel = document.getElementById("fs-theme"); if (sel) sel.value = t; };
  setTheme(theme);
  const P = {
    dashboard: '<rect x="3.5" y="3.5" width="7" height="8" rx="2"/><rect x="13.5" y="3.5" width="7" height="5" rx="2"/><rect x="13.5" y="11.5" width="7" height="9" rx="2"/><rect x="3.5" y="14.5" width="7" height="6" rx="2"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    story: '<path d="M5 4v16"/><circle cx="5" cy="7" r="1.6"/><circle cx="5" cy="15" r="1.6"/><path d="M10 7h9M10 11h6M10 15h9M10 19h5"/>',
    laptop: '<rect x="4.5" y="5" width="15" height="10.5" rx="2"/><path d="M2.5 19h19"/>',
    play: '<circle cx="12" cy="12" r="8.5"/><path d="M10.2 8.8l5 3.2-5 3.2z"/>',
    folder: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.6 3.6 5.4 3.6 8.5s-1.1 5.9-3.6 8.5c-2.5-2.6-3.6-5.4-3.6-8.5S9.5 6.1 12 3.5z"/>',
    repeat: '<path d="M4 11V9a3 3 0 0 1 3-3h11l-2.5-2.5M20 13v2a3 3 0 0 1-3 3H6l2.5 2.5"/>',
    cpu: '<rect x="6.5" y="6.5" width="11" height="11" rx="2.5"/><path d="M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3"/>',
    shield: '<path d="M12 3.5l7 2.5v5.5c0 4.2-2.8 7.4-7 9-4.2-1.6-7-4.8-7-9V6z"/><path d="M9 12l2.2 2.2L15.2 10"/>',
    lock: '<rect x="5.5" y="10.5" width="13" height="9.5" rx="2.5"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/>',
    target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.5"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4"/>',
    zoomIn: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4M11 8.5v5M8.5 11h5"/>',
    zoomOut: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4M8.5 11h5"/>',
    reset: '<path d="M4.5 12a7.5 7.5 0 1 0 2.4-5.5"/><path d="M4 4v4.5h4.5"/>',
    expand: '<path d="M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7"/>',
    chevron: '<path d="M9 5.5l6.5 6.5L9 18.5"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    doc: '<path d="M7 3.5h7l4 4V19a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 6 19V5A1.5 1.5 0 0 1 7.5 3.5z"/><path d="M14 3.5V8h4"/>',
    user: '<circle cx="12" cy="8.5" r="3.7"/><path d="M4.5 20c.8-3.7 3.7-5.5 7.5-5.5s6.7 1.8 7.5 5.5"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    alert: '<path d="M12 4l9 15.5H3z"/><path d="M12 10v4M12 16.8v.2"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    download: '<path d="M12 4v11M7.5 11l4.5 4.5L16.5 11M5 19.5h14"/>',
    filter: '<path d="M4 6h16M7 12h10M10 18h4"/>',
    usb: '<path d="M12 3.5v14M12 7.5l-3.5 2.5M12 12l4-2.5"/><circle cx="12" cy="19" r="1.8"/><circle cx="8" cy="10" r="1.2"/><rect x="14.5" y="7.5" width="3" height="2.5" rx=".6"/>',
    wifi: '<path d="M3.5 9.5a12 12 0 0 1 17 0M6.5 12.8a8 8 0 0 1 11 0M9.5 16a4 4 0 0 1 5 0"/><circle cx="12" cy="19" r=".8"/>',
    terminal: '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><path d="M7.5 10l3 2.5-3 2.5M12.5 15h4"/>',
    cloud: '<path d="M7 18.5a4.5 4.5 0 0 1-.6-8.9A6 6 0 0 1 18 11a3.8 3.8 0 0 1-.5 7.5z"/>',
    trash: '<path d="M5 7h14M9.5 7V4.5h5V7M7 7l.8 12.5h8.4L17 7"/>',
    key: '<circle cx="8" cy="15" r="3.5"/><path d="M10.5 12.5L19 4M16 7l2.5 2.5"/>',
    box: '<path d="M12 3.5l8 4.2v8.6l-8 4.2-8-4.2V7.7z"/><path d="M4 7.7l8 4.3 8-4.3M12 12v8.5"/>',
    layers: '<path d="M12 4l9 4.5-9 4.5-9-4.5z"/><path d="M3 12.5l9 4.5 9-4.5M3 16.5l9 4.5 9-4.5"/>',
    info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.8v.2"/>',
    external: '<path d="M14 4.5h5.5V10M19.5 4.5L11 13M18 14v4a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 5 18V8a1.5 1.5 0 0 1 1.5-1.5H10"/>',
    pulse: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
    scan: '<path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2M4 12h16"/>'
  };
  const icon = (n, cls = "") => `<svg aria-hidden="true" focusable="false" class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6">${P[n] || ""}</svg>`;

  const CASE = { no: "2026-CF-0905", host: "DESKTOP-69AG4NE", os: "Windows 11 Pro, build 22631", scan: "21 Oct 2026, 12:46 UTC", examiner: "P. Malik" };
  const TOP = [
    { id: "dashboard", name: "Dashboard", icon: "dashboard", href: "dashboard.html" },
    { id: "correlation", name: "Correlation", icon: "link", href: "correlation.html", pip: ["23", "high"] },
    { id: "story", name: "Story", icon: "story", href: "story.html" },
    { id: "machine", name: "Machine summary", icon: "laptop", href: "machine-summary.html" }
  ];
  /* artifact pages grouped by investigator intent; sev = worst flag inside */
  const GROUPS = [
    { id: "exec", name: "User execution and activity", items: [["Programs run", "play", 214, "high"], ["Running processes", "cpu", 63, "critical"], ["Recent files", "doc", 143, ""], ["Folders browsed", "folder", 61, ""], ["Sign-ins and accounts", "user", 96, "medium"], ["Command history", "terminal", 38, "medium"]] },
    { id: "files", name: "User files and storage", items: [["Documents and downloads", "download", 387, "high"], ["Deleted files", "trash", 52, "medium"], ["USB and external drives", "usb", 9, ""], ["Encrypted containers", "lock", 3, "critical"], ["Cloud-sync folders", "cloud", 4, ""]] },
    { id: "net", name: "Network and communications", items: [["Live connections", "pulse", 27, "critical"], ["Browser history", "globe", 4972, "medium"], ["Saved passwords and cookies", "key", 318, ""], ["Wi-Fi networks", "wifi", 14, ""]] },
    { id: "persist", name: "Persistence and non-standard programs", items: [["Startup items and services", "repeat", 41, "high"], ["Scheduled tasks", "clock", 12, "medium"], ["Programs outside system folders", "box", 66, "high"]] },
    { id: "sys", name: "Device and system", items: [["Installed software", "layers", 188, ""], ["Event logs", "doc", 11206, ""], ["Hardware and volumes", "cpu", 22, ""]] }
  ];
  const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
  const worst = (g) => g.items.map((i) => i[3]).filter(Boolean).sort((a, b) => RANK[b] - RANK[a])[0];
  const fmt = (n) => n.toLocaleString("en-US");

  function sidebar(o) {
    const top = TOP.map((t) => `<a class="nav-item nav-top" href="${t.href}" ${o.page === t.id ? 'aria-current="page"' : ""}>${icon(t.icon)}<span>${t.name}</span>${t.pip ? `<span class="pip"><i class="sevdot ${t.pip[1]}"></i>${t.pip[0]}</span>` : ""}</a>`).join("");
    const groups = GROUPS.map((g) => {
      const open = o.group === g.id, total = g.items.reduce((a, i) => a + i[2], 0), NS = (window.D && window.D.NAVSEV) || {};
      const sv = (i) => (i[0] in NS ? NS[i[0]] : i[3]);
      return `<button class="nav-group-h" aria-expanded="${open}">${icon("chevron")}<span>${g.name}</span><span class="pip-n">${fmt(total)}</span></button>
      <div class="nav-sub">${g.items.map((i) => `<a class="nav-item" href="${(window.FS_ART && window.FS_ART[i[0]]) || "#"}" ${o.item === i[0] ? 'aria-current="page"' : ""}>${icon(i[1])}<span>${i[0]}</span>${sv(i) ? `<i class="sevdot ${sv(i)}" style="margin-left:auto" role="img" aria-label="Worst finding here: ${sv(i)}"></i>` : `<span class="count">${fmt(i[2])}</span>`}</a>`).join("")}</div>`;
    }).join("");
    return `<aside class="sidebar" aria-label="Report navigation">
      <div class="sb-brand"><div class="sb-mark">${icon("scan")}</div><div><div class="t-headline" style="font-size:15px">ForenSight</div><div class="t-caption c-3">Triage report</div></div></div>
      <div class="sb-case"><div class="t-caption c-3">Case</div><div class="t-subhead w6 num">${CASE.no}</div><div class="t-footnote c-2" style="margin-top:2px">${CASE.host}</div></div>
      <nav class="sb-scroll">${top}<div class="sb-sep"></div>${groups}</nav>
      <div class="sb-foot"><a class="nav-item" href="#">${icon("shield")}<span>Scan integrity</span><span class="count">Verified</span></a></div></aside>`;
  }
  function toolbar() {
    return `<header class="toolbar"><div class="tb-ctx"><span>${icon("laptop")}${CASE.host}</span><span title="All times UTC, local (UTC+5:30) shown where it helps">${icon("clock")}Scanned ${CASE.scan}</span><span>${icon("user")}${CASE.examiner}</span></div><div class="tb-spacer"></div>
      <span class="tb-note">All times UTC, local (UTC+5:30) shown where it helps</span>
      <label class="search">${icon("search")}<input type="search" placeholder="Search every artifact" aria-label="Search every artifact"><span class="kbd">${/Mac|iP/.test(navigator.platform) ? "⌘K" : "Ctrl K"}</span></label><select class="theme-pick" id="fs-theme" aria-label="Colour theme">${Object.entries(THEMES).map(([k, v]) => `<option value="${k}"${theme === k ? " selected" : ""}>${v}</option>`).join("")}</select><button class="btn" id="fs-export" aria-haspopup="menu">${icon("download")}Export</button></header>`;
  }
  function mount(o) {
    const app = document.querySelector(".app"), main = document.querySelector(".main");
    app.insertAdjacentHTML("afterbegin", sidebar(o));
    main.insertAdjacentHTML("afterbegin", toolbar());
    document.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); document.querySelector(".search input").focus(); } });
    document.getElementById("fs-theme").addEventListener("change", (e) => setTheme(e.target.value));
    const ex = document.getElementById("fs-export");
    ex.addEventListener("click", () => menu(ex, [["Print this page as PDF", () => window.print()], ["Findings as CSV", () => {}], ["Evidence package (ZIP)", () => {}]]));
    document.querySelectorAll(".nav-group-h").forEach((b) => b.addEventListener("click", () => b.setAttribute("aria-expanded", b.getAttribute("aria-expanded") !== "true")));
  }
  const h2el = (h) => { const t = document.createElement("template"); t.innerHTML = h.trim(); return t.content.firstElementChild; };
  /* shared sheet: role=dialog, scrim, Esc / scrim / [data-close] close, focus trap, focus returns to opener */
  let cur = null;
  const FOCUSABLE = 'button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])';
  function sheetClose(instant) {
    if (!cur) return; const { s, scrim, opener, onClose } = cur; cur = null; tipHide();
    const done = () => { s.remove(); scrim.remove(); if (opener && opener.focus) opener.focus(); if (onClose) onClose(); };
    if (instant) return done();
    s.classList.add("pre"); scrim.classList.remove("in"); setTimeout(done, 300);
  }
  function sheetOpen({ label, html, onClose, instant }) {
    sheetClose(true);
    const opener = document.activeElement, scrim = h2el('<div class="scrim"></div>');
    const s = h2el(`<aside class="sheet ${instant ? "" : "pre anim"}" role="dialog" aria-modal="true" aria-label="${label}" tabindex="-1">${html}</aside>`);
    document.body.append(scrim, s); cur = { s, scrim, opener, onClose };
    s.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => sheetClose()));
    scrim.addEventListener("click", () => sheetClose());
    const enter = () => { s.classList.remove("pre"); scrim.classList.add("in"); (s.querySelector("[data-close]") || s).focus({ preventScroll: true }); };
    if (instant) { scrim.classList.add("in"); (s.querySelector("[data-close]") || s).focus({ preventScroll: true }); } else requestAnimationFrame(() => requestAnimationFrame(enter));
    return s;
  }
  document.addEventListener("keydown", (e) => {
    if (!cur) return;
    if (e.key === "Escape") { e.preventDefault(); sheetClose(); }
    if (e.key === "Tab") { const f = [...cur.s.querySelectorAll(FOCUSABLE)].filter((x) => !x.disabled); if (!f.length) return; const a = f[0], z = f[f.length - 1]; if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); } }
  });
  /* tooltip: one fixed node; bind(root, selector, htmlFn) wires hover and keyboard focus */
  let tipEl = null;
  const tipNode = () => tipEl || (tipEl = document.body.appendChild(h2el('<div class="tip tip-fixed" role="tooltip" hidden></div>')));
  function tipShowAt(html, x, y) { const t = tipNode(); t.innerHTML = html; t.hidden = false; const r = t.getBoundingClientRect(); t.style.left = Math.min(x + 16, innerWidth - r.width - 12) + "px"; t.style.top = (y + 18 + r.height > innerHeight ? y - r.height - 12 : y + 18) + "px"; }
  function tipShowFor(el, html, side) {
    const b = el.getBoundingClientRect(), t = tipNode(); t.innerHTML = html; t.hidden = false; const r = t.getBoundingClientRect();
    if (side === "side") { const right = b.right + 14 + r.width < innerWidth - 8; t.style.left = Math.max(8, right ? b.right + 14 : b.left - r.width - 14) + "px"; t.style.top = Math.max(8, Math.min(b.top + b.height / 2 - r.height / 2, innerHeight - r.height - 8)) + "px"; }
    else { t.style.left = Math.max(8, Math.min(b.left + b.width / 2 - r.width / 2, innerWidth - r.width - 8)) + "px"; t.style.top = b.bottom + 12 + "px"; }
  }
  function tipHide() { if (tipEl) tipEl.hidden = true; }
  function tipBind(root, sel, fn) {
    root.addEventListener("pointermove", (e) => { const t = e.target.closest(sel); const html = t && fn(t); if (!html) return tipHide(); tipShowAt(html, e.clientX, e.clientY); });
    root.addEventListener("pointerleave", tipHide);
    root.addEventListener("focusin", (e) => { const t = e.target.closest(sel); const html = t && fn(t); if (html) tipShowFor(t, html); });
    root.addEventListener("focusout", tipHide);
  }
  /* menu: items [[label, fn, checked?]] anchored under a button; closes on outside click or Esc */
  function menu(anchor, items) {
    document.querySelectorAll(".menu").forEach((m) => m.remove());
    const m = h2el(`<div class="menu" role="menu">${items.map((it, i) => `<button role="menuitem" data-i="${i}"><span class="ck">${it[2] ? icon("check") : ""}</span>${it[0]}</button>`).join("")}</div>`);
    document.body.append(m); const r = anchor.getBoundingClientRect(); m.style.top = r.bottom + 8 + "px"; m.style.left = Math.max(12, Math.min(r.left, innerWidth - 240)) + "px";
    const off = () => { m.remove(); document.removeEventListener("pointerdown", out, true); document.removeEventListener("keydown", esc, true); anchor.focus(); };
    const out = (e) => { if (!m.contains(e.target)) { m.remove(); document.removeEventListener("pointerdown", out, true); document.removeEventListener("keydown", esc, true); } };
    const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); off(); } };
    m.addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; const f = items[+b.dataset.i][1]; off(); f(); });
    setTimeout(() => { document.addEventListener("pointerdown", out, true); document.addEventListener("keydown", esc, true); }, 0);
    m.querySelector("button").focus();
  }
  window.FS = { icon, mount, fmt, CASE, GROUPS, sheet: { open: sheetOpen, close: sheetClose }, tip: { bind: tipBind, show: tipShowAt, showFor: tipShowFor, hide: tipHide }, menu };
})();
