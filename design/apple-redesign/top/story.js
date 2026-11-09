/* Story: time. A strip of active days, a zoomable lane chart, and three chapters that frame it. */
(function () {
  const I = FS.icon, { F, LANES, esc } = D, V = window.VARIANT || "";
  const DAY = 864e5, H = 3600e3;
  const st = { actor: "all", r0: 0, r1: 0, chapter: null, day: null, more: false };
  let W = 1100, expanded = false, scrimEl = null;
  const vis = () => F.filter((f) => st.actor === "all" || f.acct === st.actor);
  const chapDef = [
    { id: 1, test: (f) => f.ms < Date.parse("2026-10-19T00:00:00Z"), title: "Four things were set up to survive a reboot", lead: "Over eight days, two programs named like Windows components, a service started from a user folder and a downloaded database tool were set to run at boot." },
    { id: 2, test: (f) => f.ms >= Date.parse("2026-10-19T00:00:00Z") && f.ms < Date.parse("2026-10-20T00:00:00Z"), title: "One evening: defences down, a new account, new tools", lead: "Defender was turned off, two logs were cleared, an administrator account was created, and Tor, VeraCrypt and a flagged file arrived." },
    { id: 3, test: (f) => f.ms >= Date.parse("2026-10-21T00:00:00Z"), title: "Remote access, then two live indicators", lead: "The new account was used from another session, and two planted programs were still active when the scan ran." }
  ];
  const chapEvents = (c) => F.filter(c.test).sort((a, b) => a.ms - b.ms);
  const span = (list, pad) => { const a = Math.min(...list.map((f) => f.ms)), b = Math.max(...list.map((f) => f.ms)); const p = Math.max(pad, (b - a) * .08); return [a - p, b + p]; };
  const allExt = () => span(F, 6 * H);
  /* default view: the busiest 7 minutes */
  function burst() { const ev = F.map((f) => f.ms).sort((a, b) => a - b); let best = [0, ev[0]]; ev.forEach((s) => { const n = ev.filter((m) => m >= s && m < s + 420e3).length; if (n > best[0]) best = [n, s]; }); const s0 = Math.floor(best[1] / 60e3) * 60e3; return [s0, s0 + 420e3]; }
  const setRange = (a, b) => { st.r0 = a; st.r1 = b; };
  const def = burst(); setRange(...def);
  const fmtT = (m, step) => step >= DAY ? D.dm(m) : step < 60e3 ? D.hms(m) : D.hm(m);
  const loc = (m) => D.local(new Date(m).toISOString().slice(0, 19));
  const STEPS = [1e3, 5e3, 10e3, 30e3, 60e3, 120e3, 300e3, 600e3, 1800e3, H, 2 * H, 6 * H, 12 * H, DAY, 2 * DAY, 7 * DAY];

  function lanes() {
    W = svg.clientWidth || W;
    const L0 = 100, R = 24, RH = expanded ? 58 : 46, TOPY = 54, list = vis().filter((f) => f.ms >= st.r0 && f.ms <= st.r1);
    const X = (m) => L0 + (m - st.r0) / (st.r1 - st.r0) * (W - L0 - R);
    const shownLanes = LANES.filter((l) => list.some((f) => f.lane === l)), empty = LANES.filter((l) => !shownLanes.includes(l));
    let g = "", dots = "";
    const step = STEPS.find((s) => (s / (st.r1 - st.r0)) * (W - L0 - R) >= 96) || STEPS[STEPS.length - 1];
    const bodyH = Math.max(1, shownLanes.length) * RH;
    for (let m = Math.ceil(st.r0 / step) * step; m <= st.r1; m += step) { const x = X(m); g += `<line class="grid-line" x1="${x}" x2="${x}" y1="${TOPY - 8}" y2="${TOPY + bodyH}" stroke-dasharray="2 5"/><text x="${x}" y="16" text-anchor="middle" style="fill:var(--label-2)">${fmtT(m, step)}${step < DAY ? " UTC" : ""}</text>${step < DAY ? `<text x="${x}" y="31" text-anchor="middle">${loc(m)}</text>` : ""}`; }
    shownLanes.forEach((ln, li) => {
      const y = TOPY + li * RH + RH / 2;
      g += `<line class="grid-line" x1="${L0}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="0" y="${y + 4}" style="fill:var(--label-2);font-size:12.5px">${ln}</text>`;
      const ev = list.filter((f) => f.lane === ln).sort((a, b) => a.ms - b.ms), cl = [];
      ev.forEach((f) => { const c = cl[cl.length - 1]; if (c && X(f.ms) - X(c[c.length - 1].ms) <= 24) c.push(f); else cl.push([f]); });
      cl.forEach((c, k) => {
        const x = X(c.reduce((a, f) => a + f.ms, 0) / c.length), top = c.some((f) => f.sev === "critical") ? "critical" : c.some((f) => f.sev === "high") ? "high" : "medium", col = `var(--sev-${top})`, sel = c.some((f) => f.i === st.focus);
        const nextX = cl[k + 1] ? X(cl[k + 1][0].ms) : W;
        const lab = c.length === 1 && nextX - x > c[0].short.length * 6.4 + 30 && x + c[0].short.length * 6.4 + 24 < W - 4 ? `<text x="${x + 14}" y="${y + 4}" style="fill:var(--label-1);font-size:12px">${esc(c[0].short)}</text>` : "";
        const shape = c.length > 1 ? `<circle cx="${x}" cy="${y}" r="12" fill="${col}" stroke="var(--canvas)" stroke-width="2.5"/><text x="${x}" y="${y + 4}" text-anchor="middle" style="fill:#1a1204;font-weight:650;font-size:11.5px">${c.length}</text>`
          : top === "critical" ? `<rect x="${x - 7}" y="${y - 7}" width="14" height="14" rx="3" transform="rotate(45 ${x} ${y})" fill="${col}" stroke="var(--canvas)" stroke-width="2"/>` : `<circle cx="${x}" cy="${y}" r="7.5" fill="${col}" stroke="var(--canvas)" stroke-width="2.5"/>`;
        dots += `<g class="ev" tabindex="0" role="button" data-ids="${c.map((f) => f.i).join(",")}" aria-label="${c.length > 1 ? c.length + " events" : esc(c[0].title)}" style="cursor:pointer">${sel ? `<circle cx="${x}" cy="${y}" r="${c.length > 1 ? 18 : 15}" fill="none" stroke="var(--tint)" stroke-width="2"/>` : ""}<circle cx="${x}" cy="${y}" r="20" fill="transparent"/>${shape}${lab}</g>`;
      });
    });
    const stubY = TOPY + bodyH + 20;
    const stub = empty.length ? `<text class="lane-stub" x="0" y="${stubY}">No events in this view: ${empty.join(", ")}.</text>` : "";
    const outside = vis().length - list.length;
    const note = `<text class="lane-stub" x="${W}" y="${stubY}" text-anchor="end">${outside} event${outside === 1 ? "" : "s"} outside this view</text>`;
    const H2 = stubY + 12;
    svg.setAttribute("viewBox", `0 0 ${W} ${H2}`); svg.setAttribute("height", H2);
    svg.innerHTML = `${g}${dots}${stub}${note}<rect class="sel-rect" id="sel" y="${TOPY - 8}" height="${bodyH + 8}" width="0" rx="4"/>`;
    svg.dataset.l0 = L0; svg.dataset.r = R;
    const a = vis().length ? "" : "";
    sub.textContent = `${D.dm(st.r0)} ${D.hm(st.r0)} to ${D.dm(st.r1)} ${D.hm(st.r1)} UTC (${loc(st.r0)} to ${loc(st.r1)}). ${list.length} of ${vis().length} events in view.`;
    const full = st.r0 === def[0] && st.r1 === def[1], ext = allExt();
    tools.zin.disabled = st.r1 - st.r0 <= 10e3; tools.zout.disabled = st.r1 - st.r0 >= ext[1] - ext[0]; tools.reset.disabled = full;
  }
  function strip() {
    const days = {}; vis().forEach((f) => { (days[D.dkey(f.ms)] = days[D.dkey(f.ms)] || []).push(f); });
    const keys = Object.keys(days).sort(), mx = Math.max(1, ...keys.map((k) => days[k].length));
    let h = "";
    keys.forEach((k, i) => {
      if (i) { const gap = Math.round((Date.parse(k) - Date.parse(keys[i - 1])) / DAY) - 1; if (gap > 0) h += `<div class="gapmark">${gap} quiet day${gap > 1 ? "s" : ""}</div>`; }
      const n = days[k].length, on = st.r0 >= Date.parse(k) && st.r1 <= Date.parse(k) + DAY && st.r1 - st.r0 < DAY * .9;
      h += `<button class="day" data-day="${k}" aria-pressed="${on}" aria-label="${D.dm(Date.parse(k))}, ${n} events. Show this day."><b>${n}</b><i style="height:${Math.max(6, n / mx * 48)}px"></i><span>${D.dm(Date.parse(k))}</span></button>`;
    });
    return h;
  }
  function chapters() {
    return chapDef.map((c) => {
      const ev = chapEvents(c).filter((f) => vis().includes(f)), all = chapEvents(c);
      if (!ev.length) return `<section class="card chapter"><div><h3 class="t-title3" style="margin:0">${c.title}</h3><p class="t-subhead c-3">No events for this actor in this chapter.</p></div></section>`;
      const a = ev[0].ms, b = ev[ev.length - 1].ms, lim = c.id === 2 && !st.more ? 5 : 99, shown = ev.slice(0, lim);
      const when = D.dm(a) === D.dm(b) ? `${D.dm(a)} 2026, ${D.hm(a)} to ${D.hm(b)} UTC` : `${D.dm(a)} to ${D.dm(b)} 2026`;
      return `<section class="card chapter ${st.chapter === c.id ? "on" : ""}" aria-label="${c.title}"><div><button class="chapter-head" data-ch="${c.id}" aria-pressed="${st.chapter === c.id}"><div class="t-subhead c-3 num">${when}</div><h3 class="t-title3" style="margin:6px 0 10px">${c.title}</h3></button><p class="t-subhead c-2" style="margin:0;line-height:20px">${c.lead}</p><div class="t-footnote c-3" style="margin-top:14px">${ev.length === all.length ? ev.length : ev.length + " of " + all.length} events. <button class="link" data-ch="${c.id}">Show on timeline</button></div></div>
        <div>${shown.map((f) => Find.row(f, { story: true, sel: f.i === st.focus })).join("")}${ev.length > shown.length ? `<div style="padding:6px 8px"><button class="btn ghost" data-more>Show ${ev.length - shown.length} more${I("chevron")}</button></div>` : ""}</div></section>`;
    }).join("");
  }
  function actorSeg() {
    const acts = ["all", ...D.ACTORS.filter((a) => F.some((f) => f.acct === a))];
    return `<div class="seg" role="group" aria-label="Whose activity">${acts.map((a) => `<button data-actor="${a}" aria-pressed="${st.actor === a}">${a === "all" ? "Everyone" : a} <span class="n">${a === "all" ? F.length : F.filter((f) => f.acct === a).length}</span></button>`).join("")}</div>`;
  }
  function render() { actorHost.innerHTML = actorSeg(); stripHost.innerHTML = strip(); lanes(); chapHost.innerHTML = chapters(); count.textContent = `${vis().length} of ${F.length} events, oldest first within each chapter`; }

  const evTip = (ids) => { const l = ids.map((i) => F[i]); if (l.length === 1) { const f = l[0]; return `<div class="tl" style="margin-bottom:6px"><span><i class="sevdot ${f.sev}"></i> ${D.sevText(f)}</span><b>${D.hms(f.ms)} UTC</b></div><div class="tt">${esc(f.title)}</div><div class="t-footnote c-3">${D.local(f.t, true)}. ${esc(f.acct)}. Click for the chain.</div>`; } return `<div class="tt">${l.length} events close together</div>${l.slice(0, 5).map((f) => `<div class="tl"><span>${esc(f.short)}</span><b>${D.hms(f.ms)}</b></div>`).join("")}<div class="t-footnote c-3" style="margin-top:6px">Click to expand.</div>`; };
  const frame = (a, b) => { setRange(a, b); lanes(); stripHost.innerHTML = strip(); };
  let svg, sub, tools, card, stripHost, chapHost, actorHost, count;
  const setExpanded = (on) => { expanded = on; card.classList.toggle("viz-expanded", on); if (on) { scrimEl = document.body.appendChild(Object.assign(document.createElement("div"), { className: "scrim in" })); scrimEl.style.zIndex = 49; scrimEl.onclick = () => setExpanded(false); } else if (scrimEl) scrimEl.remove(); tools.exp.setAttribute("aria-label", on ? "Close expanded view" : "Expand"); lanes(); };

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Story</h1><p>What happened on this machine, in the order it happened. Pick a day, a chapter or a dot to see it up close.</p></div><div id="actors"></div></div>
  <div class="card" id="tcard"><div class="card-head"><div><h3>Timeline</h3><p class="sub" id="sub"></p></div>
    <div class="viz-tools" role="toolbar" aria-label="Timeline view"><button id="zin" aria-label="Zoom in">${I("zoomIn")}</button><button id="zout" aria-label="Zoom out">${I("zoomOut")}</button><button id="reset" aria-label="Reset view">${I("reset")}</button><button id="exp" aria-label="Expand">${I("expand")}</button></div></div>
    <div class="strip" id="strip" role="group" aria-label="Days with events"></div>
    <div class="flex between" style="margin:22px 0 10px"><div class="legend"><span><i class="dia" style="width:9px;height:9px;display:inline-block;background:var(--sev-critical);transform:rotate(45deg);border-radius:2px"></i>Critical, live indicator</span><span><i class="fill-high" style="border-radius:50%"></i>High</span><span><i class="fill-medium" style="border-radius:50%"></i>Medium</span><span class="c-3">A number is several events close together; click it to expand. Drag across the lanes to zoom.</span></div></div>
    <div class="chart-wrap"><svg class="chart" id="lanes" role="group" aria-label="Events in lanes over time"></svg></div></div>
  <div class="section-h"><h2>In three chapters</h2><span class="aside" id="count"></span></div>
  <div class="stack gap5" id="chap"></div>`;
  FS.mount({ page: "story" });
  svg = document.getElementById("lanes"); sub = document.getElementById("sub"); card = document.getElementById("tcard"); stripHost = document.getElementById("strip"); chapHost = document.getElementById("chap"); actorHost = document.getElementById("actors"); count = document.getElementById("count");
  tools = { zin: document.getElementById("zin"), zout: document.getElementById("zout"), reset: document.getElementById("reset"), exp: document.getElementById("exp") };
  tools.zin.onclick = () => { const c = (st.r0 + st.r1) / 2, h = Math.max(5e3, (st.r1 - st.r0) / 4); frame(c - h, c + h); };
  tools.zout.onclick = () => { const c = (st.r0 + st.r1) / 2, h = (st.r1 - st.r0), e = allExt(); let a = c - h, b = c + h; if (b - a > e[1] - e[0]) [a, b] = e; frame(a, b); };
  tools.reset.onclick = () => { st.chapter = null; frame(...def); chapHost.innerHTML = chapters(); };
  tools.exp.onclick = () => setExpanded(!expanded);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && expanded) setExpanded(false); });
  render();
  Find.wire(document.querySelector(".main"));
  FS.tip.bind(svg, ".ev", (t) => evTip(t.dataset.ids.split(",").map(Number)));
  svg.addEventListener("click", (e) => { const g = e.target.closest(".ev"); if (!g || drag) return; const ids = g.dataset.ids.split(",").map(Number); if (ids.length === 1) { st.focus = ids[0]; Find.open(F[ids[0]]); } else { const [a, b] = span(ids.map((i) => F[i]), 5e3); frame(a, b); } });
  svg.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.classList.contains("ev")) e.target.dispatchEvent(new MouseEvent("click", { bubbles: true })); });
  let sx = null, drag = false;
  const tx = (e) => { const r = svg.getBoundingClientRect(), L0 = +svg.dataset.l0, R = +svg.dataset.r, x = (e.clientX - r.left) / r.width * W; return Math.max(L0, Math.min(W - R, x)); };
  svg.addEventListener("pointerdown", (e) => { if (e.target.closest(".ev")) return; sx = tx(e); drag = false; svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", (e) => { if (sx == null) return; const x = tx(e); if (Math.abs(x - sx) > 6) drag = true; const s = document.getElementById("sel"); s.setAttribute("x", Math.min(sx, x)); s.setAttribute("width", Math.abs(x - sx)); });
  svg.addEventListener("pointerup", (e) => { if (sx == null) return; const x = tx(e), L0 = +svg.dataset.l0, R = +svg.dataset.r, t = (px) => st.r0 + (px - L0) / (W - L0 - R) * (st.r1 - st.r0); const a = Math.min(sx, x), b = Math.max(sx, x); sx = null; if (b - a > 14) { st.chapter = null; frame(t(a), t(b)); } else document.getElementById("sel").setAttribute("width", 0); setTimeout(() => (drag = false), 0); });
  stripHost.addEventListener("click", (e) => { const d = e.target.closest("[data-day]"); if (!d) return; const ev = vis().filter((f) => D.dkey(f.ms) === d.dataset.day); st.chapter = null; frame(...span(ev, 30e3)); chapHost.innerHTML = chapters(); });
  actorHost.addEventListener("click", (e) => { const b = e.target.closest("[data-actor]"); if (!b) return; st.actor = b.dataset.actor; render(); actorHost.querySelector(`[data-actor="${st.actor}"]`).focus(); });
  chapHost.addEventListener("click", (e) => { const c = e.target.closest("[data-ch]"); if (c) { const id = +c.dataset.ch; st.chapter = id; frame(...span(chapEvents(chapDef[id - 1]), 20e3)); chapHost.innerHTML = chapters(); card.scrollIntoView({ behavior: "smooth", block: "start" }); return; } if (e.target.closest("[data-more]")) { st.more = true; chapHost.innerHTML = chapters(); } });
  /* deep links: #day=YYYY-MM-DD from the Dashboard chart, #f=index from a drawer */
  const hash = new URLSearchParams(location.hash.slice(1));
  if (hash.get("day")) { const ev = vis().filter((f) => D.dkey(f.ms) === hash.get("day")); if (ev.length) frame(...span(ev, 30e3)); }
  if (hash.get("f") != null) { const f = F[+hash.get("f")]; if (f) { st.focus = f.i; frame(f.ms - 3 * 60e3, f.ms + 3 * 60e3); chapHost.innerHTML = chapters(); } }
  if (V === "hover") { st.focus = F.find((f) => f.rule === "ACCTABUSE").i; frame(...def); chapHost.innerHTML = chapters(); window.__demo = () => { const g = svg.querySelector(`.ev[data-ids="${st.focus}"]`); FS.tip.showFor(g, evTip([st.focus])); }; }
  if (V === "chapter") { st.chapter = 3; frame(...span(chapEvents(chapDef[2]), 20e3)); chapHost.innerHTML = chapters(); }
  window.__ready = true;
})();
