/* B2 shared helpers: mount with extra sidebar item, view header, table pane, drawer from trigger, tooltip, viz tools. */
window.B = (function () {
  const I = FS.icon;
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
  function mount(o) {
    FS.mount({ page: "", group: o.group, item: o.item });
    const sub = [...document.querySelectorAll(".nav-sub")][["exec", "files", "net", "persist", "sys"].indexOf(o.group)];
    if (sub && !sub.querySelector("[aria-current]")) {
      sub.querySelectorAll(".nav-item").forEach((a) => a.removeAttribute("aria-current"));
      sub.insertAdjacentHTML("afterbegin", `<a class="nav-item" href="#" aria-current="page">${I(o.icon || "doc")}<span>${o.item}</span><span class="count">${o.count || ""}</span></a>`);
    }
  }
  const tools = (id) => `<div class="viz-tools" data-tools="${id || ""}"><button data-act="in" aria-label="Zoom in">${I("zoomIn")}</button><button data-act="out" aria-label="Zoom out">${I("zoomOut")}</button><button data-act="reset" aria-label="Reset">${I("reset")}</button><button data-act="expand" aria-label="Expand">${I("expand")}</button></div>`;
  function wireTools(card, h) {
    card.querySelectorAll(".viz-tools button").forEach((b) => b.addEventListener("click", () => {
      const a = b.dataset.act;
      if (a === "expand") card.classList.toggle("expanded"); else if (h && h[a]) h[a]();
    }));
  }
  const head = (o) => `<div class="vh"><div><h1>${o.title}<span class="n">${o.count}</span></h1><p>${o.summary}</p></div><div class="right">${o.extra || ""}<div class="seg" role="group" aria-label="Representation"><button aria-pressed="true" data-pane="view">${o.view}</button><button aria-pressed="false" data-pane="table">Table</button></div></div></div>`;
  function table(cols, rows) {
    return `<div class="card" style="padding:8px 12px"><table class="table"><thead><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }
  function wireToggle() {
    const bs = document.querySelectorAll(".vh .seg button");
    bs.forEach((b) => b.addEventListener("click", () => {
      bs.forEach((x) => x.setAttribute("aria-pressed", x === b));
      document.querySelectorAll("[data-pane-body]").forEach((p) => (p.hidden = p.dataset.paneBody !== b.dataset.pane));
    }));
  }
  let cur = null;
  function closeSheet() {
    if (!cur) return; const s = cur; cur = null; s.classList.add("out"); if (s._scrim) s._scrim.remove(); document.body.classList.remove("has-sheet"); setTimeout(() => s.remove(), 260);
  }
  function sheet(html, trigger) {
    if (cur) { cur._scrim && cur._scrim.remove(); cur.remove(); cur = null; }
    const el = document.createElement("aside"); el.className = "sheet b2" + (window.VARIANT ? " now" : ""); el.innerHTML = html;
    document.body.appendChild(el); document.body.classList.add("has-sheet");
    const sr = el.getBoundingClientRect();
    if (trigger) { const r = trigger.getBoundingClientRect(); el.style.setProperty("--ox", Math.max(0, Math.min(100, ((r.left + r.width / 2 - sr.left) / sr.width) * 100)) + "%"); el.style.setProperty("--oy", Math.max(0, Math.min(100, ((r.top + r.height / 2 - sr.top) / sr.height) * 100)) + "%"); }
    el.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", closeSheet));
    const sc = document.createElement("div"); sc.style.cssText = "position:fixed;inset:0;z-index:39"; sc.addEventListener("click", closeSheet); document.body.appendChild(sc); el._scrim = sc; /* invisible scrim: click-away without dimming */
    cur = el; return el;
  }
  document.addEventListener("keydown", (e) => e.key === "Escape" && closeSheet());
  const closeBtn = `<button class="btn round" data-close aria-label="Close">${I("x")}</button>`;
  function tipHTML(t, lines) { return `<div class="tt">${t}</div>${lines.map((l) => `<div class="tl"><span>${l[0]}</span><b>${l[1]}</b></div>`).join("")}`; }
  let tipEl = null;
  function showTip(x, y, html) {
    if (!tipEl) { tipEl = document.createElement("div"); tipEl.className = "tip fx"; document.body.appendChild(tipEl); }
    tipEl.innerHTML = html; tipEl.style.display = "block";
    const w = tipEl.offsetWidth, h = tipEl.offsetHeight;
    tipEl.style.left = Math.min(x + 16, innerWidth - w - 16) + "px"; tipEl.style.top = Math.max(8, Math.min(y + 16, innerHeight - h - 8)) + "px";
  }
  const hideTip = () => tipEl && (tipEl.style.display = "none");
  function tipOn(el, fn) {
    el.addEventListener("mousemove", (e) => showTip(e.clientX, e.clientY, fn(e))); el.addEventListener("mouseleave", hideTip);
  }
  const hue = (s) => { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
  const mono = (name, sz) => { const h = 200 + (hue(name) % 90); return `<div class="mono-tile" style="${sz ? `width:${sz}px;height:${sz}px;font-size:${Math.round(sz * .36)}px;border-radius:${Math.round(sz * .28)}px;` : ""}background:linear-gradient(145deg,hsl(${h} 38% 46%),hsl(${h + 20} 40% 30%))">${esc(name.replace(/[^A-Za-z0-9 ]/g, "").split(" ").map((w) => w[0]).slice(0, 2).join("").toUpperCase())}</div>`; };
  const rng = (seed) => () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296);
  const two = (n) => String(n).padStart(2, "0");
  return { I, esc, mount, tools, wireTools, head, table, wireToggle, sheet, closeSheet, closeBtn, tipHTML, showTip, hideTip, tipOn, mono, rng, two };
})();
