// Record drawer: glass sheet floating over content; Esc closes; decoded + raw per field; prev/next through siblings.
import { buildCards } from "../screens/correlation-cards.js";
import { el, icon, sevPill, isScored, tipHide, PREVIEW_KEY, previewEl, carvedHref, fmtBytes } from "./ui.js";
import { fmtInstant, isInstant } from "../../modules/dom.js";
import { fieldLabelFor, fieldValueFor, isHiddenField, isRedundantField, prettyEnum } from "../../modules/field-labels.js";
import { headlineOf, jargonLine } from "../screens/constellation-headline.js";
import { factTime } from "../screens/constellation-model.js";
import { cleanText } from "../shell/text.js";
import { displayName, moduleLabel } from "../shell/names.js";
import { severityTier } from "../../modules/theme.js";
import { zoomImage, zoomButton } from "./lightbox.js";
import { slideIn } from "../shell/motion.js";
import { structuredContentView, CONTENT_VIEWER_FIELDS } from "../../modules/content-viewer.js";

let cur = null;
const FOCUSABLE = 'button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])';
const LONG = 160;

export function closeRecord(instant) {
  if (!cur) return;
  const { sheet, scrim, opener, onClose } = cur; cur = null; tipHide();
  const done = () => { sheet.remove(); scrim.remove(); if (!document.querySelector("aside.sheet")) document.body.classList.remove("has-sheet"); if (opener?.focus) opener.focus({ preventScroll: true }); onClose?.(); };
  if (instant) { const d = document.documentElement; d.setAttribute("data-handover", ""); requestAnimationFrame(() => requestAnimationFrame(() => d.removeAttribute("data-handover"))); return done(); }
  sheet.classList.add("pre"); scrim.classList.remove("in"); setTimeout(done, 280);
}

export { prettyEnum };

// Findings that cite this record (finding_refs), resolved against the Correlated Finding facts and linked, as main's correlation drawer does; unresolved ids are not listed.
function citedBy(app, f) {
  const refs = String(f.Fields?.finding_refs ?? "").split(",").filter(Boolean);
  if (!refs.length || f.SubArtifact === "Correlated Finding") return null;
  const list = el("div", { class: "cited-g" }), box = el("div", { class: "vw-cited", hidden: true }, [el("h4", {}, "Correlated Findings"), list]);
  // the same one-line summary the Correlated Findings page shows for the merged card
  app.allFacts().then((facts) => {
    const { byId } = buildCards(facts), cards = [...new Map(refs.filter((r) => byId.has(r)).map((r) => [byId.get(r).id, byId.get(r)])).values()];
    if (!cards.length) return;
    list.replaceChildren(...cards.map((c) => el("a", { class: "cited-row link-row", href: `#/correlation/${encodeURIComponent(c.id)}`, onClick: () => closeRecord(true) }, c.d.summary)));
    box.hidden = false;
  }).catch(() => {});
  return box;
}


export const XML_RE = /^\s*(<\?xml[^>]*>\s*)?<Event[\s>]/;
const spaced = (n) => String(n).replace(/([a-z])([A-Z])/g, "$1 $2").replace(/_/g, " ");
/** An event record's XML as plain label/value rows: the System fields that matter, then each EventData Name/value pair; null when it will not parse. */
export function xmlRows(text) {
  try {
    const d = new DOMParser().parseFromString(text, "application/xml");
    if (d.querySelector("parsererror")) return null;
    const q = (sel) => d.querySelector(sel), at = (sel, a) => q(sel)?.getAttribute(a);
    const rows = [["Event ID", q("System > EventID")?.textContent], ["Time", fmtInstant(at("System > TimeCreated", "SystemTime") ?? "")], ["Computer", q("System > Computer")?.textContent], ["Account", at("System > Security", "UserID")], ["Provider", at("System > Provider", "Name")], ["Channel", q("System > Channel")?.textContent]];
    for (const n of d.querySelectorAll("EventData > Data, UserData > * > *")) rows.push([n.getAttribute("Name") ? spaced(n.getAttribute("Name")) : spaced(n.localName), n.textContent]);
    return rows.filter(([, v]) => v != null && String(v).trim() !== "");
  } catch { return null; }
}

function fieldRow(key, value, allInstant) {
  const decoded = key === "sourceModuleId" ? moduleLabel(value) : prettyEnum(fmtInstant(fieldValueFor(key, value)));
  const text = key === "size_bytes" && /^\d+$/.test(String(value)) ? `${fmtBytes(value)} (${Number(value).toLocaleString("en-US")} bytes)` : typeof decoded === "string" ? decoded : String(decoded);
  const long = text.length > LONG || text.includes("\n");
  const dd = el("dd", { class: long || /path|file|cmd|command|url|hash|sha|raw/i.test(key) ? "mono" : "" }, text);
  return el("div", { class: "vw-field" }, [el("dt", {}, fieldLabelFor(key, isInstant(value))), dd]);
}

/** A recovered file itself: a player for audio and a link that opens it from the carved/ folder. */
function recoveredEl(F) {
  const href = carvedHref(F); if (!href) return null;
  return el("div", { style: "display:grid;gap:8px;margin:12px 0" }, [
    /\.wav$/i.test(href) ? el("audio", { controls: "", preload: "none", src: href, style: "width:100%" }) : null,
    el("a", { class: "vw-btn primary", href, target: "_blank", rel: "noopener", style: "justify-self:start" }, "Open Recovered File"),
    el("div", { class: "av-meta" }, "Opens from the carved folder. Keep that folder beside the report."),
  ].filter(Boolean));
}

/** Opens (or re-targets) the drawer. opts: { title, subtitle, siblings: Fact[], extra: Node|()=>Node, onClose, onBack } (onBack adds a Back button that closes the drawer, then runs it) */
export function openRecord(app, fact, opts = {}) {
  const siblings = opts.siblings ?? [];
  let idx = siblings.indexOf(fact);
  const reuse = !!cur;
  const opener = reuse ? cur.opener : document.activeElement;
  if (cur) closeRecord(true);
  const instant = reuse || document.documentElement.hasAttribute("data-handover") || document.documentElement.hasAttribute("data-instant"); // data-instant: set by screenshot tooling, where off-screen transitions never tick
  // same backdrop and page dim as the detail sheet; on a hand-over it is born visible, so nothing fades
  const scrim = el("div", { class: `scrim vw-scrim${instant ? " in" : ""}` });
  const sheet = el("aside", { class: `vw-sheet ${instant ? "" : "pre"}`, role: "dialog", "aria-modal": "true", "aria-label": "Artifact Details", tabindex: "-1" });
  document.body.append(scrim, sheet); document.body.classList.add("has-sheet");
  cur = { sheet, scrim, opener, onClose: opts.onClose };
  scrim.addEventListener("click", () => closeRecord());

  const prev = el("button", { type: "button", class: "vw-round", "aria-label": "Previous artifact" }, [icon("chevL")]);
  const next = el("button", { type: "button", class: "vw-round", "aria-label": "Next artifact" }, [icon("chevR")]);
  const close = el("button", { type: "button", class: "vw-round", "aria-label": "Close", "data-close": "" }, [icon("close")]);
  close.addEventListener("click", () => closeRecord());
  const pos = el("span", { class: "pos" }, "");
  const body = el("div", { class: "vw-sheet-body" });
  const head = el("div", { class: "vw-sheet-head" });
  sheet.append(head, body, el("div", { class: "vw-sheet-foot" }, [prev, pos, next]));

  function show(f) {
    const F = f.Fields ?? {}, seenRow = new Set(); // a label that repeats with the same value is listed once
    const fields = Object.entries(F).filter(([k, v]) => v != null && v !== "" && !isHiddenField(k) && !isRedundantField(k, F) && !PREVIEW_KEY.test(k)).filter(([k, v]) => { const id = `${fieldLabelFor(k)}\u0000${v}`; return !seenRow.has(id) && seenRow.add(id); });
    const txt = (k, v) => String(prettyEnum(fmtInstant(fieldValueFor(k, v))));
    for (let i = fields.length - 1; i >= 0; i--) { // a value that another field already holds in full is listed once, under the longer text
      const t = txt(...fields[i]); if (t.length < 30) continue;
      if (fields.some(([k2, v2], j) => j !== i && (txt(k2, v2) === t ? j < i : txt(k2, v2).includes(t)))) fields.splice(i, 1);
    }
    const ms0 = factTime(f); let timeShown = false; // the head already states the time once, so the field that carries it is not listed again
    for (let i = 0; i < fields.length && ms0 != null; i++) if (!timeShown && isInstant(fields[i][1]) && Date.parse(fields[i][1]) === ms0) { fields.splice(i, 1); timeShown = true; }
    const preview = previewEl(F, { sheet: true }); // inline image, else the thumbs/ file; removed if it will not load
    const own = (t) => (t && t !== f.SubArtifact ? t : null); // callers that pass the artifact type name as a title get the artifact's own headline instead
    const title = cleanText(own(typeof opts.title === "function" ? opts.title(f) : opts.title) ?? headlineOf(f) ?? headline(f, fields));
    const pvNote = () => ({ title, note: F.matchedValue ? `Matched: ${F.matchedValue}` : "" });
    if (preview) { preview.append(zoomButton(F, pvNote)); preview.addEventListener("click", () => zoomImage(F, { ...pvNote(), origin: preview })); }
    const modName = f.ModuleId ? moduleLabel(f.ModuleId) : "", subName = displayName(f.SubArtifact ?? "");
    const kind = typeof opts.subtitle === "function" ? opts.subtitle(f) : (opts.subtitle ?? (modName ? `${subName} · ${modName}` : subName));
    const jl = jargonLine(f.SubArtifact, modName, f.SubArtifact), ms = factTime(f);
    head.replaceChildren(
      el("div", { class: "ttl" }, [
        opts.onBack ? el("button", { type: "button", class: "btn vw-back", "data-back": "", "aria-label": "Back", onClick: () => { closeRecord(true); opts.onBack(); } }, [icon("chevL"), "Back"]) : null,
        isScored(f) ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, sevPill(f)) : null,
        el("div", { class: "kind" }, kind), jl ? el("div", { class: "jl" }, jl) : null,
        el("h2", {}, title), ms != null ? el("div", { class: "when", title: `${new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, "")} UTC` }, fmtInstant(new Date(ms).toISOString())) : null,
      ]), close);
    const structured = (() => { try { return structuredContentView(f); } catch { return null; } })();
    const shown = structured ? fields.filter(([k]) => !CONTENT_VIEWER_FIELDS.has(k)) : fields;
    const extra = typeof opts.extra === "function" ? opts.extra(f) : opts.extra;
    body.replaceChildren(...[
      preview,
      recoveredEl(F),
      extra,
      citedBy(app, f),
      structured ? el("div", {}, [structured]) : null,
      el("h4", {}, `All Fields (${shown.length})`),
      el("dl", { class: "vw-dl" }, shown.flatMap(([k, v]) => { const isX = typeof v === "string" && XML_RE.test(v), r = isX ? xmlRows(v) : null; if (isX && !r) return []; return r ? r.map(([l, x]) => el("div", { class: "vw-field" }, [el("dt", {}, l), el("dd", {}, x)])) : [fieldRow(k, v)]; })),
    ].filter(Boolean));
    body.scrollTop = 0;
    if (!sheet.contains(document.activeElement)) sheet.focus({ preventScroll: true }); // re-drawing the head drops focus; keep it inside so the arrow keys keep working
    prev.disabled = idx <= 0; next.disabled = idx < 0 || idx >= siblings.length - 1;
    pos.textContent = idx >= 0 ? `${(idx + 1).toLocaleString("en-US")} of ${siblings.length.toLocaleString("en-US")}` : "";
    opts.onShow?.(f);
  }
  const go = (d) => { const n = idx + d; if (n >= 0 && n < siblings.length) { idx = n; show(siblings[n]); slideIn([head.firstElementChild, body], d); } };
  prev.addEventListener("click", () => go(-1)); next.addEventListener("click", () => go(1));
  cur.go = go;
  sheet.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeRecord(); }
    else if (e.key === "ArrowLeft" && !/INPUT|TEXTAREA/.test(e.target.tagName)) go(-1);
    else if (e.key === "ArrowRight" && !/INPUT|TEXTAREA/.test(e.target.tagName)) go(1);
    else if (e.key === "Tab") {
      const f = [...sheet.querySelectorAll(FOCUSABLE)].filter((x) => !x.disabled); if (!f.length) return;
      const a = f[0], z = f[f.length - 1];
      if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
    }
  });
  show(fact);
  const enter = () => { sheet.classList.remove("pre"); scrim.classList.add("in"); close.focus({ preventScroll: true }); };
  if (instant) { scrim.classList.add("in"); close.focus({ preventScroll: true }); } else requestAnimationFrame(() => requestAnimationFrame(enter));
}
// Esc works even when focus has moved out of the sheet.
document.addEventListener("keydown", (e) => {
  if (!cur || cur.sheet.contains(e.target)) return;
  if (e.key === "Escape") { e.preventDefault(); closeRecord(); }
  else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) { e.preventDefault(); cur.go?.(e.key === "ArrowLeft" ? -1 : 1); }
});

/** Best one-line identity for a record: first populated name-like field, else the first short value. */
export function headline(f, fields = Object.entries(f.Fields ?? {}).filter(([, v]) => v != null && v !== "")) {
  const pref = ["name", "file_name", "title", "app", "process", "command", "path", "url", "domain", "username", "label", "description", "summary", "message"];
  for (const k of pref) { const v = f.Fields?.[k]; if (v != null && v !== "" && typeof v !== "object") return String(v).slice(0, 140); }
  const first = fields.find(([k, v]) => typeof v === "string" && !isInstant(v) && v.length < 140);
  return first ? String(first[1]) : f.SubArtifact;
}
export { severityTier };
