// Evidence Map artifact panel: type line, headline, one time, correlated finding rows, every field; pure DOM, no state.
import { el, fmtInstant, isInstant } from "../../modules/dom.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../modules/field-labels.js";
import { XML_RE, xmlRows } from "../views/drawer.js";
import { landInTable } from "../views/table.js";
import { cleanText } from "../shell/text.js";
import { icon } from "../shell/icons.js";
import { tierOf, factTime } from "./constellation-model.js";
import { previewEl, thumbSrc } from "../views/ui.js";
import { zoomPhotos } from "../views/lightbox.js";
import { sevPill } from "../shell/kit.js";
import { subRoute } from "../shell/sidebar.js";
import { buildCards } from "./correlation-cards.js";
import { headlineOf, jargonLine } from "./constellation-headline.js";
import { factTitle } from "./constellation-model.js";

const scalar = (v) => v != null && v !== "" && typeof v !== "object";
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n) => String(n).padStart(2, "0");
/** "12 Nov 2026 21:04", always UTC like the data. */
export const humanWhen = (ms) => { const d = new Date(ms); return `${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`; };

/** One-line label for a list row: the same headline the panel opens with. */
export const rowLabel = (f) => cleanText(headlineOf(f));

/** The correlated findings that cite this artifact, as the Dashboard's compact rows (the Correlated Findings page summary); filled once the cards exist. */
function citedRows(app, f) {
  const refs = String(f.Fields?.finding_refs ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  if (!refs.length) return null;
  const list = el("div", { class: "cited-g" }), box = el("div", { class: "cn-cited", hidden: true }, [el("small", {}, "Correlated Findings"), list]);
  app.allFacts().then((facts) => {
    const { byId } = buildCards(facts), cards = [...new Map(refs.filter((r) => byId.has(r)).map((r) => [byId.get(r).id, byId.get(r)])).values()];
    if (!cards.length) return;
    list.replaceChildren(...cards.map((c) => el("a", { class: "cited-row link-row", href: `#/correlation/${encodeURIComponent(c.id)}` }, c.d.summary)));
    box.hidden = false;
  }).catch(() => {});
  return box;
}

/** Panel body for one fact: name line, headline, time, correlated findings, all fields. */
export function factStory(f, { sub, moduleName = "", app }) {
  const F = f.Fields ?? {}, ms = factTime(f), jl = jargonLine(sub, moduleName, f.SubArtifact);
  const head = el("div", { class: "story" }, [el("small", {}, moduleName ? `${sub} · ${moduleName}` : sub), jl ? el("small", { class: "jl" }, jl) : null]);
  const hl = el("div", { class: "hd" }, [el("p", { class: "hs" }, cleanText(headlineOf(f)) || cleanText(factTitle(f))), ms != null ? el("span", { class: "when", title: `${new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, "")} UTC` }, `${humanWhen(ms)} UTC`) : null]);
  const all = Object.entries(F).filter(([k, v]) => scalar(v) && !isHiddenField(k) && !/^data:/.test(String(v))).slice(0, 80);
  const vv = (k, v) => clip(cleanText(String(fmtInstant(fieldValueFor(k, v)))), 400);
  // event XML is decoded into labelled rows (rule 28); a row whose label is already shown is skipped
  const plain = all.filter(([, v]) => !XML_RE.test(String(v))).map(([k, v]) => [fieldLabelFor(k, isInstant(v)), vv(k, v)]), seen = new Set(plain.map(([l]) => l.toLowerCase()));
  const rows = [...plain, ...all.filter(([, v]) => XML_RE.test(String(v))).flatMap(([, v]) => xmlRows(String(v)) ?? []).filter(([l]) => !seen.has(String(l).toLowerCase()) && seen.add(String(l).toLowerCase())).map(([l, x]) => [l, clip(cleanText(String(x)), 400)])];
  return [head, hl, app ? citedRows(app, f) : null,
    rows.length ? el("details", { class: "allf", open: "" }, [el("summary", {}, [`All Fields`, el("b", { class: "num" }, String(rows.length))]), el("dl", { class: "kv" }, rows.flatMap(([l, x]) => [el("dt", {}, l), el("dd", {}, x)]))]) : null];
}

/** The pictures a fact carries (its own thumbnail plus its ThumbnailStrip), as the Gallery's lightbox cards want them; [] when none. */
export function factPictures(f) {
  const F = f.Fields ?? {}; let strip = [];
  try { const l = JSON.parse(F.ThumbnailStrip); if (Array.isArray(l)) strip = l.filter((e) => e && /^thumbs\//.test(e.file ?? "")); } catch { /* no strip */ }
  const base = (p) => String(p ?? "").split(/[\\/]/).pop();
  return [...(thumbSrc(F) != null ? [{ F, file: base(F.path ?? F.file_path), path: F.path ?? F.file_path ?? "" }] : []), ...strip.map((e) => ({ F: { ThumbnailFile: e.file, ThumbnailSourceWidth: e.w, ThumbnailSourceHeight: e.h }, file: base(e.path), path: e.path ?? "" }))];
}
/** A picture block for the detail panel: the cover, a strip of the rest, and the Gallery lightbox on click; null when the fact has no picture. */
export function photoBlock(f, sub) {
  const pics = factPictures(f); if (!pics.length) return null;
  const card = { x: pics[0].F, file: pics[0].file, strip: pics, kind: sub, f, value: factTitle(f) };
  const open = (pi, from) => zoomPhotos({ cards: [card], card, pi, from, info: () => ({ note: pics[0].path || "" }) });
  const mk = (pi, cls) => { const b = el("button", { type: "button", class: cls, "aria-label": pi === 0 ? "Enlarge the picture" : `Enlarge picture ${pi + 1}` }, [previewEl(pics[pi].F, { onFail: () => b.classList.add("miss") }), pi === 0 ? el("span", { class: "zm" }, icon("expand")) : null]); b.addEventListener("click", () => open(pi, b)); return b; };
  return el("div", { class: "photo" }, [mk(0, "cover"), pics.length > 1 ? el("div", { class: "strip" }, pics.slice(0, 7).map((_, i) => mk(i, "thumb"))) : null, el("small", {}, `${pics.length} picture${pics.length === 1 ? "" : "s"}${pics[0].file ? ` · ${pics[0].file}` : ""}. Click to enlarge.`)]);
}

let refocus = false;
const navBtn = (cls, label, off, go) => el("button", { type: "button", class: `cn-b ${cls}`, title: label, "aria-label": label, disabled: off ? "" : null, onClick: go }, icon("chevron"));
/** The Evidence Map right panel for one artifact row; nav: { index(f), count(), go(i) } steps through the list the row came from. */
export function rowPanelFor({ cur, app, nav }, { f, sub }) {
  const tier = tierOf(f), story = factStory(f, { sub, moduleName: cur.name, app }).filter(Boolean), pic = photoBlock(f, sub);
  if (pic) story.splice(2, 0, pic);
  const i = nav ? nav.index(f) : -1, n = nav ? nav.count() : 0, step = (d) => { if (nav && i + d >= 0 && i + d < n) { refocus = true; nav.go(i + d); } };
  const body = el("div", { class: "pb", tabindex: "-1" }, [...story, el("div", { class: "row" }, [el("a", { class: "cn-pill", href: subRoute(cur.id, sub), title: "The full table of this artifact type", onClick: () => landInTable(f) }, ["Open in Table", icon("external")])])]);
  const onKey = (e) => { const k = e.key; if (e.target.closest("input, textarea, a, summary")) return; if (k === "ArrowUp" || k === "ArrowLeft") { e.preventDefault(); step(-1); } else if (k === "ArrowDown" || k === "ArrowRight") { e.preventDefault(); step(1); } };
  body.addEventListener("keydown", onKey);
  if (refocus) { refocus = false; requestAnimationFrame(() => body.focus({ preventScroll: true })); }
  // previous/next sit in a fixed footer under the scrolling body
  const foot = nav && n > 1 ? el("div", { class: "pf" }, [navBtn("up", "Previous artifact", i <= 0, () => step(-1)), el("span", { class: "num" }, `${i + 1} of ${n}`), navBtn("dn", "Next artifact", i < 0 || i >= n - 1, () => step(1))]) : null;
  return [tier ? el("div", { class: "ph" }, [sevPill(tier, f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : null)]) : null, body, foot].filter(Boolean);
}
