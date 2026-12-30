// Top bar: scan context, time-zone toggle, search, theme picker, export menu.
import { el, fmtDateTimeUtc, fmtInstantZone, hasDisplayZone, displayZoneName, isUtcDisplayZone, isZoneTimeDisplay, setZoneTimeDisplay, onDisplayTimezoneChange } from "../../modules/dom.js";
import { exportWhole } from "../../modules/export.js";
import { icon } from "./icons.js";
import { menu } from "./kit.js";
import { printExhibit, completePages, installNativePrint } from "./print.js";
import { fmtN } from "../../modules/dom.js";
import { viewExport } from "./viewexport.js";
import { getTheme, themePicker } from "./theme.js";
import { copyText, confirmOn, odometer } from "./motion.js";

const MAC = /Mac|iP/.test(navigator.platform);

function zoneToggle() {
  const zones = isUtcDisplayZone() ? [false] : [true, false];
  const bs = zones.map((z) => ({ z, b: el("button", { type: "button", onClick: () => setZoneTimeDisplay(z) }) }));
  const sync = () => bs.forEach(({ z, b }) => { b.textContent = z ? displayZoneName() : "UTC"; b.setAttribute("aria-pressed", String(isZoneTimeDisplay() === z)); });
  sync(); onDisplayTimezoneChange(sync);
  return el("div", { class: "seg no-print", role: "group", "aria-label": "Time zone for timestamps" }, bs.map((x) => x.b));
}

/** The label with the typed letters marked. */
const marked = (label, q) => { const i = label.toLowerCase().indexOf(q); return i < 0 ? label : [label.slice(0, i), el("mark", {}, label.slice(i, i + q.length)), label.slice(i + q.length)]; };

function searchBox(app) {
  const input = el("input", { type: "search", placeholder: "Search Artifacts", "aria-label": "Search all artifact types", autocomplete: "off", role: "combobox", "aria-expanded": "false", "aria-controls": "nav-search-pop", "aria-autocomplete": "list" });
  const pop = el("div", { class: "menu nav-search-pop", id: "nav-search-pop", role: "listbox", "aria-label": "Search results", hidden: "" });
  const items = () => import("./sidebar.js").then((m) => m.navItems(app));
  let at = -1;   // the option the arrow keys are on; focus stays in the box
  const point = (i) => { at = i; [...pop.children].forEach((b, k) => { b.setAttribute("aria-selected", String(k === i)); }); if (i < 0) input.removeAttribute("aria-activedescendant"); else input.setAttribute("aria-activedescendant", pop.children[i].id); };
  const hide = () => { pop.hidden = true; input.setAttribute("aria-expanded", "false"); point(-1); };
  const go = (route) => { hide(); input.value = ""; input.blur(); app.go(route); };
  const opt = (route, ic, kids) => el("button", { type: "button", role: "option", tabindex: "-1", onClick: () => go(route) }, [icon(ic), ...kids]);
  const searchAll = () => `#/search/${encodeURIComponent(input.value.trim())}`;
  input.addEventListener("input", async () => {
    const q = input.value.trim().toLowerCase();
    if (!q) return hide();
    const hits = (await items()).filter((i) => i.label.toLowerCase().includes(q)).slice(0, 7);
    if (input.value.trim().toLowerCase() !== q) return;   // a newer keystroke owns the list
    pop.replaceChildren(...hits.map((i) => opt(i.route, "doc", [el("span", { class: "grow" }, marked(i.label, q)), el("span", { class: "c-3 t-footnote" }, i.moduleName)])),
      opt(searchAll(), "search", [el("span", { class: "grow" }, `Search all artifacts for "${input.value.trim()}"`)]));
    [...pop.children].forEach((b, k) => { b.id = `nav-opt-${k}`; });
    pop.hidden = false; input.setAttribute("aria-expanded", "true"); point(-1);
  });
  input.addEventListener("keydown", (e) => {
    const n = pop.hidden ? 0 : pop.children.length;
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && n) { e.preventDefault(); point(e.key === "ArrowDown" ? (at + 1) % n : (at <= 0 ? n : at) - 1); }
    if (e.key === "Enter" && input.value.trim()) { if (n && at >= 0) pop.children[at].click(); else go(searchAll()); }
    if (e.key === "Escape") { e.preventDefault(); if (input.value) { input.value = ""; hide(); } else input.blur(); }   // clears first, then leaves
  });
  document.addEventListener("pointerdown", (e) => { if (!pop.contains(e.target) && e.target !== input) hide(); });
  document.addEventListener("keydown", (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.focus(); input.select(); } });
  return el("div", { class: "search-wrap no-print" }, [el("label", { class: "search" }, [icon("search"), input, el("span", { class: "kbd" }, MAC ? "⌘K" : "Ctrl K")]), pop]);
}

export function buildToolbar(app) {
  installNativePrint(app);
  const meta = app.meta, src = meta.EvidenceSource ?? {};
  const scanned = hasDisplayZone() ? fmtInstantZone(meta.ScanStartUtc) : fmtDateTimeUtc(meta.ScanStartUtc ?? "");
  const pick = themePicker();
  window.addEventListener("fs-theme", () => { pick.value = getTheme(); });   // the constellation has its own picker; keep this one in step
  const copyLink = async () => { const ok = await copyText(location.href); confirmOn(exp, ok, ok ? "Link Copied" : "Link Not Copied"); };
  // the export button shows how far a large export has come
  const whole = async (kind) => {
    const label = [...exp.childNodes], n = odometer(); exp.disabled = true;
    try { await exportWhole(app, kind, (done) => { if (!n.node.isConnected) exp.replaceChildren("Exporting ", n.node, " artifacts"); n.set(done); }); exp.replaceChildren(...label); }
    catch { exp.replaceChildren(...label); confirmOn(exp, false, "Export Not Completed"); }
    finally { exp.disabled = false; }
  };
  const exp = el("button", { class: "btn no-print", "aria-haspopup": "menu", onClick: () => {
    const v = viewExport.cur;
    menu(exp, [
      ["-", "Print or Save as PDF"],
      ["Summary Exhibit", () => printExhibit(app, "summary")],
      ["This Page Only", () => printExhibit(app, "page")],
      [`Complete Record (about ${fmtN(completePages(app))} pages)`, () => printExhibit(app, "complete")],
      ...(v ? [["-", `This view: ${v.label}`], [`Rows Shown as CSV (${fmtN(v.rows())})`, v.csv], [`Rows Shown as JSON (${fmtN(v.rows())})`, v.json]] : []),
      ["-", "Whole Report"],
      ["All Artifacts as CSV", () => whole("csv")],
      ["Full Report Data as JSON", () => whole("json")],
      ["-", "Share"],
      ["Copy Link to This View", copyLink],
    ]);
    const m = document.querySelector(".menu"); // right-align under the button, inside the window
    if (m) { m.style.transformOrigin = "top right"; m.style.left = "auto"; m.style.right = Math.max(12, innerWidth - exp.getBoundingClientRect().right) + "px"; }
  } }, [icon("download", "ic-dl"), "Export"]);
  return el("header", { class: "toolbar" }, [
    el("div", { class: "tb-ctx" }, [
      el("span", {}, [icon("laptop"), app.isPhone ? (src.Model ?? src.Identifier ?? "Phone") : (meta.HostOs ?? "Computer")]),
      el("span", { title: `Scan start ${scanned}` }, [icon("clock"), `Scanned ${scanned.slice(0, 16)}`]),
    ]),
    el("div", { class: "tb-spacer" }), zoneToggle(), searchBox(app), pick, exp,
  ]);
}
