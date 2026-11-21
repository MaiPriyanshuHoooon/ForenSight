// Record drawer: glass sheet floating over content; Esc closes; decoded + raw per field; prev/next through siblings.
import { el, icon, sevPill, isScored, tipHide, PREVIEW_KEY, previewEl } from "./ui.js";
import { fmtInstant, isInstant } from "../../modules/dom.js";
import { fieldLabelFor, fieldValueFor } from "../../modules/field-labels.js";
import { severityTier } from "../../modules/theme.js";
import { zoomImage, zoomButton } from "./lightbox.js";
import { moduleLabel } from "../shell/names.js";
import { parseFinding } from "../../modules/correlation.js";
import { parseRules } from "../../modules/correlation-summary.js";
import { describe } from "../../modules/correlation-display.js";
import { structuredContentView, CONTENT_VIEWER_FIELDS } from "../../modules/content-viewer.js";

let cur = null;
const FOCUSABLE = 'button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])';
const LONG = 160;
const HIDDEN = new Set(["finding_refs", "rule_id", "rule_source"]); // internal ids stay in the data, not on screen

export function closeRecord(instant) {
  if (!cur) return;
  const { sheet, scrim, opener, onClose } = cur; cur = null; tipHide();
  const done = () => { sheet.remove(); scrim.remove(); if (opener?.focus) opener.focus({ preventScroll: true }); onClose?.(); };
  if (instant) { const d = document.documentElement; d.setAttribute("data-handover", ""); requestAnimationFrame(() => requestAnimationFrame(() => d.removeAttribute("data-handover"))); return done(); }
  sheet.classList.add("pre"); scrim.classList.remove("in"); setTimeout(done, 280);
}

const ENUM_RE = /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/;
const ENUM_NAMES = { IN_AADHAAR: "Aadhaar number", IN_PAN: "PAN number", IN_GSTIN: "GST number", IBAN_CODE: "Bank account (IBAN)", EMAIL_ADDRESS: "Email address", PHONE_NUMBER: "Phone number", CREDIT_CARD: "Card number", IP_ADDRESS: "IP address", API_KEY: "API key", SIM_ICCID: "SIM number", CRYPTO_SEED_PHRASE: "Seed phrase" };
/** Display only: SHOUTING_SNAKE enum values read as plain labels; the raw value stays in the drawer's "collected" line and in exports. */
export const prettyEnum = (v) => (typeof v === "string" && ENUM_RE.test(v) ? (ENUM_NAMES[v] ?? v.toLowerCase().replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase())) : v);

// Findings that cite this record (finding_refs), resolved against the Correlated Finding facts and linked, as main's correlation drawer does; unresolved ids are not listed.
function citedBy(app, f) {
  const refs = String(f.Fields?.finding_refs ?? "").split(",").filter(Boolean);
  if (!refs.length || f.SubArtifact === "Correlated Finding") return null;
  const list = el("div", { class: "vw-cited-l" }), box = el("div", { class: "vw-cited", hidden: true }, [el("h4", {}, "Cited By"), list]);
  Promise.all([app.subFacts?.("analyzers.correlation", "Correlated Finding"), app.subFacts?.("analyzers.correlation", "Correlation Coverage")]).then(([fs, cov]) => {
    // the same "<Rule Name> — <object>" title the Correlated Findings page shows
    const rules = parseRules(cov?.[0]), nameOf = (id) => rules.find((r) => r.rule_id === id)?.name;
    const byId = new Map(fs.map((x) => { const p = parseFinding(x); return [p.id, describe(p, nameOf).title]; }));
    const found = refs.filter((r) => byId.has(r));
    if (!found.length) return;
    list.replaceChildren(...found.map((id) => el("a", { class: "vw-cited-a", href: `#/correlation/${encodeURIComponent(id)}`, onClick: () => closeRecord(true) }, `${String(byId.get(id)).slice(0, 80)} \u203a`)));
    box.hidden = false;
  }).catch(() => {});
  return box;
}

// fields whose decoded value stands alone: a module id or a match word never repeats its raw form
const PLAIN_RAW = new Set(["sourceModuleId", "matchKind", "fieldName"]);

const XML_RE = /^\s*(<\?xml[^>]*>\s*)?<Event[\s>]/;
const spaced = (n) => String(n).replace(/([a-z])([A-Z])/g, "$1 $2").replace(/_/g, " ");
/** An event record's XML as plain label/value rows: the System fields that matter, then each EventData Name/value pair; null when it will not parse. */
function xmlRows(text) {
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
  const text = typeof decoded === "string" ? decoded : String(decoded);
  const rawStr = typeof value === "string" ? value : String(value);
  const showRaw = isInstant(value) || (text !== rawStr && !PLAIN_RAW.has(key));
  const long = text.length > LONG || text.includes("\n");
  const dd = el("dd", { class: long || /path|file|cmd|command|url|hash|sha|raw/i.test(key) ? "mono" : "" }, [text, showRaw ? el("span", { class: "raw" }, `Original value: ${rawStr.length > 400 ? rawStr.slice(0, 400) + "…" : rawStr}`) : null]);
  return el("div", { class: "vw-field" }, [el("dt", {}, fieldLabelFor(key, isInstant(value))), dd]);
}

/** Opens (or re-targets) the drawer. opts: { title, subtitle, siblings: Fact[], extra: Node|()=>Node, onClose, onBack } (onBack adds a Back button that closes the drawer, then runs it) */
export function openRecord(app, fact, opts = {}) {
  const siblings = opts.siblings ?? [];
  let idx = siblings.indexOf(fact);
  const reuse = !!cur;
  const opener = reuse ? cur.opener : document.activeElement;
  if (cur) closeRecord(true);
  const scrim = el("div", { class: "vw-scrim" });
  const instant = reuse || document.documentElement.hasAttribute("data-handover") || document.documentElement.hasAttribute("data-instant"); // data-instant: set by screenshot tooling, where off-screen transitions never tick
  const sheet = el("aside", { class: `vw-sheet ${instant ? "" : "pre"}`, role: "dialog", "aria-modal": "true", "aria-label": "Artefact Details", tabindex: "-1" });
  document.body.append(scrim, sheet);
  cur = { sheet, scrim, opener, onClose: opts.onClose };
  scrim.addEventListener("click", () => closeRecord());

  const prev = el("button", { type: "button", class: "vw-round", "aria-label": "Previous artefact" }, [icon("chevL")]);
  const next = el("button", { type: "button", class: "vw-round", "aria-label": "Next artefact" }, [icon("chevR")]);
  const close = el("button", { type: "button", class: "vw-round", "aria-label": "Close", "data-close": "" }, [icon("close")]);
  close.addEventListener("click", () => closeRecord());
  const pos = el("span", { class: "grow" }, "");
  const body = el("div", { class: "vw-sheet-body" });
  const head = el("div", { class: "vw-sheet-head" });
  sheet.append(head, body, el("div", { class: "vw-sheet-foot" }, [prev, next, pos, el("span", {}, "Press Esc to close")]));

  function show(f) {
    const F = f.Fields ?? {}, fields = Object.entries(F).filter(([k, v]) => v != null && v !== "" && !HIDDEN.has(k) && !PREVIEW_KEY.test(k));
    const preview = previewEl(F, { sheet: true }); // inline image, else the thumbs/ file; removed if it will not load
    const pvNote = () => ({ title: typeof opts.title === "function" ? opts.title(f) : (opts.title ?? headline(f)), note: F.matchedValue ? `Matched: ${F.matchedValue}` : "" });
    if (preview) { preview.append(zoomButton(F, pvNote)); preview.addEventListener("click", () => zoomImage(F, pvNote())); }
    const title = typeof opts.title === "function" ? opts.title(f) : (opts.title ?? headline(f, fields));
    const sub = typeof opts.subtitle === "function" ? opts.subtitle(f) : (opts.subtitle ?? `${f.SubArtifact}`);
    head.replaceChildren(
      el("div", { class: "ttl" }, [
        opts.onBack ? el("button", { type: "button", class: "btn vw-back", "data-back": "", "aria-label": "Back", onClick: () => { closeRecord(true); opts.onBack(); } }, [icon("chevL"), "Back"]) : null,
        isScored(f) ? el("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, sevPill(f)) : null,
        el("h2", {}, title), el("div", { class: "sub" }, sub),
      ]), close);
    const structured = (() => { try { return structuredContentView(f); } catch { return null; } })();
    const shown = structured ? fields.filter(([k]) => !CONTENT_VIEWER_FIELDS.has(k)) : fields;
    const extra = typeof opts.extra === "function" ? opts.extra(f) : opts.extra;
    body.replaceChildren(...[
      preview,
      extra,
      citedBy(app, f),
      structured ? el("div", {}, [structured]) : null,
      el("h4", {}, `All Fields (${shown.length})`),
      el("dl", { class: "vw-dl" }, shown.flatMap(([k, v]) => { const isX = typeof v === "string" && XML_RE.test(v), r = isX ? xmlRows(v) : null; if (isX && !r) return []; return r ? r.map(([l, x]) => el("div", { class: "vw-field" }, [el("dt", {}, l), el("dd", {}, x)])) : [fieldRow(k, v)]; })),
    ].filter(Boolean));
    body.scrollTop = 0;
    prev.disabled = idx <= 0; next.disabled = idx < 0 || idx >= siblings.length - 1;
    pos.textContent = idx >= 0 ? `${(idx + 1).toLocaleString("en-US")} of ${siblings.length.toLocaleString("en-US")}` : "";
    opts.onShow?.(f);
  }
  const go = (d) => { const n = idx + d; if (n >= 0 && n < siblings.length) { idx = n; show(siblings[n]); } };
  prev.addEventListener("click", () => go(-1)); next.addEventListener("click", () => go(1));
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
document.addEventListener("keydown", (e) => { if (cur && e.key === "Escape" && !cur.sheet.contains(e.target)) { e.preventDefault(); closeRecord(); } });

/** Best one-line identity for a record: first populated name-like field, else the first short value. */
export function headline(f, fields = Object.entries(f.Fields ?? {}).filter(([, v]) => v != null && v !== "")) {
  const pref = ["name", "file_name", "title", "app", "process", "command", "path", "url", "domain", "username", "label", "description", "summary", "message"];
  for (const k of pref) { const v = f.Fields?.[k]; if (v != null && v !== "" && typeof v !== "object") return String(v).slice(0, 140); }
  const first = fields.find(([k, v]) => typeof v === "string" && !isInstant(v) && v.length < 140);
  return first ? String(first[1]) : f.SubArtifact;
}
export { severityTier };
