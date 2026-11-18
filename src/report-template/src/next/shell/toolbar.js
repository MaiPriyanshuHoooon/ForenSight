// Top bar: scan context, time-zone toggle, search, theme picker, export menu.
import { el, fmtDateTimeUtc, fmtInstantZone, hasDisplayZone, displayZoneName, isUtcDisplayZone, isZoneTimeDisplay, setZoneTimeDisplay, onDisplayTimezoneChange } from "../../modules/dom.js";
import { exportCsv, exportJson } from "../../modules/export.js";
import { icon } from "./icons.js";
import { menu } from "./kit.js";
import { printExhibit, completePages, installNativePrint } from "./print.js";
import { fmtN } from "../../modules/dom.js";
import { viewExport } from "./viewexport.js";
import { THEMES, getTheme, setTheme } from "./theme.js";

const MAC = /Mac|iP/.test(navigator.platform);

function zoneToggle() {
  const zones = isUtcDisplayZone() ? [false] : [true, false];
  const bs = zones.map((z) => ({ z, b: el("button", { type: "button", onClick: () => setZoneTimeDisplay(z) }) }));
  const sync = () => bs.forEach(({ z, b }) => { b.textContent = z ? displayZoneName() : "UTC"; b.setAttribute("aria-pressed", String(isZoneTimeDisplay() === z)); });
  sync(); onDisplayTimezoneChange(sync);
  return el("div", { class: "seg no-print", role: "group", "aria-label": "Timestamp display time zone" }, bs.map((x) => x.b));
}

function searchBox(app) {
  const input = el("input", { type: "search", placeholder: "Search artifacts", "aria-label": "Search every artifact", autocomplete: "off" });
  const pop = el("div", { class: "menu nav-search-pop", role: "listbox", hidden: "" });
  const items = () => import("./sidebar.js").then((m) => m.navItems(app));
  const hide = () => { pop.hidden = true; };
  const go = (route) => { hide(); input.value = ""; input.blur(); app.go(route); };
  input.addEventListener("input", async () => {
    const q = input.value.trim().toLowerCase();
    if (!q) return hide();
    const hits = (await items()).filter((i) => i.label.toLowerCase().includes(q)).slice(0, 7);
    pop.replaceChildren(...hits.map((i) => el("button", { role: "option", onClick: () => go(i.route) }, [icon("doc"), el("span", { class: "grow" }, i.label), el("span", { class: "c-3 t-footnote" }, i.moduleName)])),
      el("button", { role: "option", onClick: () => go(`#/search/${encodeURIComponent(input.value.trim())}`) }, [icon("search"), el("span", { class: "grow" }, `Search every record for "${input.value.trim()}"`)]));
    pop.hidden = false;
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && input.value.trim()) go(`#/search/${encodeURIComponent(input.value.trim())}`);
    if (e.key === "Escape") { hide(); input.blur(); }
  });
  document.addEventListener("pointerdown", (e) => { if (!pop.contains(e.target) && e.target !== input) hide(); });
  document.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); } });
  return el("div", { class: "search-wrap no-print" }, [el("label", { class: "search" }, [icon("search"), input, el("span", { class: "kbd" }, MAC ? "⌘K" : "Ctrl K")]), pop]);
}

export function buildToolbar(app) {
  installNativePrint(app);
  const meta = app.meta, src = meta.EvidenceSource ?? {};
  const scanned = hasDisplayZone() ? fmtInstantZone(meta.ScanStartUtc) : fmtDateTimeUtc(meta.ScanStartUtc ?? "");
  const pick = el("select", { class: "theme-pick no-print", id: "fs-theme", "aria-label": "Colour theme", onChange: (e) => setTheme(e.target.value) }, Object.entries(THEMES).map(([k, v]) => el("option", { value: k, selected: getTheme() === k ? "" : null }, v)));
  window.addEventListener("fs-theme", () => { pick.value = getTheme(); });   // the constellation has its own picker; keep this one in step
  const copyLink = async () => {
    const url = location.href;
    try { await navigator.clipboard.writeText(url); return; } catch { /* file:// pages may refuse the async clipboard */ }
    const t = el("textarea", { style: "position:fixed;opacity:0" }); t.value = url; document.body.append(t); t.select();
    try { document.execCommand("copy"); } finally { t.remove(); }
  };
  const exp = el("button", { class: "btn no-print", "aria-haspopup": "menu", onClick: () => {
    const v = viewExport.cur;
    menu(exp, [
      ["-", "Print or save as PDF"],
      ["Summary exhibit: totals, charts, every screen's headline", () => printExhibit(app, "summary")],
      ["This page only, with its filters as shown", () => printExhibit(app, "page")],
      [`Complete record: every row, about ${fmtN(completePages(app))} pages`, () => printExhibit(app, "complete")],
      ...(v ? [["-", `This view: ${v.label}`], [`Rows shown as CSV (${fmtN(v.rows())})`, v.csv], [`Rows shown as JSON (${fmtN(v.rows())})`, v.json]] : []),
      ["-", "Whole report"],
      ["All facts as CSV (credentials masked)", async () => exportCsv(await app.verbatimFacts(), meta)],
      ["Full payload as JSON", async () => exportJson(await app.loadPayload(), meta)],
      ["-", "Share"],
      ["Copy link to this view (opens on this computer)", copyLink],
    ]);
    const m = document.querySelector(".menu"); // right-align under the button, inside the window
    if (m) { m.style.left = "auto"; m.style.right = Math.max(12, innerWidth - exp.getBoundingClientRect().right) + "px"; }
  } }, [icon("download"), "Export"]);
  return el("header", { class: "toolbar" }, [
    el("div", { class: "tb-ctx" }, [
      el("span", {}, [icon("laptop"), app.isPhone ? (src.Model ?? src.Identifier ?? "Phone") : (meta.HostOs ?? "Computer")]),
      el("span", { title: `Scan start ${scanned}` }, [icon("clock"), `Scanned ${scanned.slice(0, 16)}`]),
    ]),
    el("div", { class: "tb-spacer" }), zoneToggle(), searchBox(app), pick, exp,
  ]);
}
