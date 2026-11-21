// Constellation fact detail: a headline sentence, a risk callout and key chips built only from the row's own fields; the full field list stays collapsed. Pure DOM builders, no state.
import { el, fmtInstant, isInstant } from "../../modules/dom.js";
import { fieldLabelFor, fieldValueFor } from "../../modules/field-labels.js";
import archetypeMap from "../archetype-map.json";
import { cleanText } from "../shell/text.js";
import { icon } from "../shell/icons.js";
import { tierOf, factTime, factTitle } from "./constellation-model.js";
import { previewEl, thumbSrc } from "../views/ui.js";
import { zoomPhotos } from "../views/lightbox.js";
import briefs from "../../modules/sub-artifact-briefs.json";
import { fmtN } from "../../modules/dom.js";
import { sevPill } from "../shell/kit.js";
import { subRoute } from "../shell/sidebar.js";

const scalar = (v) => v != null && v !== "" && typeof v !== "object";
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n) => String(n).padStart(2, "0");
/** "12 Nov 2026 21:04", always UTC like the data. */
export const humanWhen = (ms) => { const d = new Date(ms); return `${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`; };
const first = (F, ...res) => { for (const re of res) for (const [k, v] of Object.entries(F)) if (re.test(k) && scalar(v) && String(v).trim()) return [k, String(v)]; return null; };
const val = (F, ...res) => first(F, ...res)?.[1] ?? null;
const tail = (p) => { const t = String(p).replace(/[\\/]+$/, "").split(/[\\/]/).pop(); return t || String(p); };
const hostOf = (u) => { try { return new URL(u).host || u; } catch { return String(u).split("/")[2] ?? String(u); } };
const acctOf = (F) => { const a = val(F, /^(user|username|user_name|account|owner|login_user|logged_in_user|user_account)$/i); if (a) return a; const h = val(F, /^home_folder$/i); return h ? tail(h) : null; };
const TCC = { SystemPolicyAllFiles: "Full Disk Access", ScreenCapture: "Screen Recording", Accessibility: "Accessibility control", ListenEvent: "Input Monitoring", PostEvent: "Keystroke injection", Camera: "Camera access", Microphone: "Microphone access", AddressBook: "Contacts access", Calendar: "Calendar access", Photos: "Photos access", SystemPolicyDesktopFolder: "Desktop folder access", SystemPolicyDocumentsFolder: "Documents folder access", SystemPolicyDownloadsFolder: "Downloads folder access", SystemPolicyRemovableVolumes: "Removable volume access", SystemPolicyNetworkVolumes: "Network volume access", AppleEvents: "Control of other apps", Reminders: "Reminders access", MediaLibrary: "Media library access" };
const SENSITIVE = /AllFiles|ScreenCapture|Accessibility|ListenEvent|PostEvent|Camera|Microphone|AppleEvents|AddressBook/;
const tccName = (s) => { const k = String(s).replace(/^kTCCService/, ""); return TCC[k] ?? k.replace(/([a-z])([A-Z])/g, "$1 $2"); };
const kindOf = (f, sub, arch) => {
  const F = f.Fields ?? {};
  if (F.service != null && F.client != null) return "privacy";
  if (/download/i.test(sub) || (F.target_path && F.source_url)) return "download";
  if (/usb|removable|device history/i.test(sub) || (F.vendor_id != null && F.serial_number != null)) return "usb";
  if (/delet|trash|recycle|carv/i.test(sub)) return "deleted";
  if (/login|logon|session|sudo|auth|ssh/i.test(sub)) return "auth";
  if (arch === "hits-in-context" || F.matchedValue != null) return "hit";
  if (arch === "persistence-board") return "persist";
  if (arch === "execution-ledger" || arch === "process-tree") return "exec";
  if (arch === "connection-graph") return "net";
  if (arch === "web-journey" || (F.url && F.title)) return "web";
  if (arch === "file-explorer" || arch === "content") return "file";
  return "generic";
};

/** Who did what to what: a list of strings and {b} emphasis runs, or null when the row lacks the fields a sentence needs. Never invents a part. */
function sentence(kind, f, sub) {
  const F = f.Fields ?? {}, who = acctOf(F), B = (x) => ({ b: cleanText(clip(String(x), 70)) });
  const by = who ? [" by ", B(who)] : [];
  if (kind === "privacy") { const sv = val(F, /^service$/), cl = val(F, /^client$/), av = val(F, /^auth_value$/) ?? ""; const verb = /allow|grant|^2$/i.test(av) ? "granted to" : /den|^0$/i.test(av) ? "denied for" : `set to ${av || "unknown"} for`; return [B(tccName(sv)), ` ${verb} `, B(cl), ...by]; }
  if (kind === "download") { const t = val(F, /^target_path$/i), u = val(F, /^source_url$/i); return t ? [...(who ? [B(who), " downloaded "] : ["Downloaded "]), B(tail(t)), ...(u ? [" from ", B(hostOf(u))] : [])] : null; }
  if (kind === "usb") { const d = val(F, /^(device_name|volume_name|product)$/i); return d ? [B(d), " was connected", ...(val(F, /^vendor$/i) ? [` (${val(F, /^vendor$/i)})`] : [])] : null; }
  if (kind === "deleted") { const p = val(F, /(path|name|file)/i); return p ? [B(tail(p)), " was deleted", ...by] : null; }
  if (kind === "auth") { const ev = val(F, /^(event|action|event_type|message|command)$/i); return who || ev ? [...(who ? [B(who)] : []), ev ? ` — ${clip(cleanText(ev), 90)}` : " logged an authentication event"] : null; }
  if (kind === "hit") { const m = val(F, /^matchedValue$/), l = val(F, /^(listName|matchKind)$/), w = val(F, /(file_path|path|foundIn|sourceSubArtifact)/i); return m ? [(l ? `${l} match ` : "Match "), B(m), ...(w ? [" in ", B(tail(w))] : [])] : null; }
  if (kind === "persist") { const n = val(F, /^name$/i), t = val(F, /^(target|program)$/i); return n ? [B(n), " is set to start automatically", ...(t ? [" and runs ", B(tail(t))] : [])] : null; }
  if (kind === "exec") { const n = val(F, /^(name|process_name|program|executable|app_name|path|file_path)$/i); return n ? [...(who ? [B(who), " ran "] : ["Ran "]), B(tail(n)), ...(val(F, /^(path|file_path|executable)$/i) && tail(n) !== n ? [] : [])] : null; }
  if (kind === "net") { const pr = val(F, /^(process|process_name|name|program)$/i), rm = val(F, /^(remote_address|remote_ip|dest|destination|remote)$/i), po = val(F, /^(remote_port|port)$/i); return rm ? [...(pr ? [B(pr), " connected to "] : ["Connection to "]), B(po ? `${rm}:${po}` : rm)] : null; }
  if (kind === "web") { const t = val(F, /^title$/i), u = val(F, /^url$/i); return u || t ? [...(who ? [B(who), " visited "] : ["Visited "]), B(t ?? hostOf(u)), ...(t && u ? [" on ", B(hostOf(u))] : [])] : null; }
  if (kind === "file") { const p = val(F, /(file_path|path|name|target)/i); return p ? [...(who ? [B(who), " touched "] : ["Touched "]), B(tail(p))] : null; }
  return null;
}

const FLAG_PATH = /(^|[\\/])(Downloads|tmp|Temp|var[\\/]tmp)([\\/]|$)/i;
const PRIV_IP = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.|::1|fe80|fc|fd)/i;
/** Flags the data itself supports; each is a short reason plus the field it came from. */
function flagsOf(F, kind) {
  const out = [];
  for (const [k, v] of Object.entries(F)) {
    if (!scalar(v)) continue; const s = String(v);
    if (/(path|file|target|program|exec|command|folder)/i.test(k) && FLAG_PATH.test(s)) out.push([k, /downloads/i.test(s.match(FLAG_PATH)[2]) ? "Sits in a Downloads folder" : "Sits in a temporary location"]);
    else if (/(remote|dest|ip|addr)/i.test(k) && /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && !PRIV_IP.test(s)) out.push([k, "External network address"]);
    else if (/(signed|signature|code_sign)/i.test(k) && /^(false|no|unsigned|invalid|0)$/i.test(s)) out.push([k, "Binary is not validly signed"]);
  }
  if (kind === "privacy" && SENSITIVE.test(String(F.service)) && /allow|grant|^2$/i.test(String(F.auth_value ?? ""))) out.push(["service", "Sensitive access is allowed"]);
  return out;
}

const pathNode = (p) => { const s = cleanText(String(p)), t = tail(s), i = s.length - t.length; return el("span", { class: "pth" }, [i > 0 ? el("i", {}, clip(s.slice(0, i), 46).replace(/^(.{20}).*(.{24})$/, "$1…$2")) : null, el("b", {}, t)]); };

/** Panel body for one fact: story first, then the evidence. Returns DOM nodes. */
export function factStory(f, { sub, brief, findings = [], moduleName = "" }) {
  const F = f.Fields ?? {}, tier = tierOf(f), arch = archetypeMap.map?.[sub]?.archetype, kind = kindOf(f, sub, arch), ms = factTime(f);
  const segs = sentence(kind, f, sub), flags = flagsOf(F, kind);
  const title = cleanText(factTitle(f));
  const when = ms != null ? el("span", { class: "when", title: `${new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, "")} UTC` }, `${humanWhen(ms)} UTC`) : null;
  const head = el("div", { class: "story" }, [el("small", {}, moduleName ? `${sub} · ${moduleName}` : sub), segs ? el("p", { class: "hs" }, [...segs.map((x) => (typeof x === "string" ? x : el("b", {}, x.b))), when ? el("span", { class: "dot" }, " · ") : null, when]) : el("p", { class: "hs" }, [el("b", {}, title), when ? el("span", { class: "dot" }, " · ") : null, when])]);
  // risk callout
  const reasons = [];
  for (const [k, v] of Object.entries(F)) if (scalar(v) && String(v).trim() && !/^(false|0|none|n\/a)$/i.test(String(v)) && /(severity_basis|risk|anomal|noise_reason|^why|reason|flag|indicator)/i.test(k) && !/_count|_utc$/i.test(k)) reasons.push([fieldLabelFor(k), clip(cleanText(String(v)), 240)]);
  const refs = String(F.finding_refs ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  for (const fd of findings) if (refs.includes(fd.id)) reasons.push(["Part of a correlated finding", cleanText(fd.title)]);
  for (const [, t] of flags) reasons.push(["Risk Indicator", t]);
  const hot = tier === "high" || tier === "critical", scored = tier === "medium" || hot;
  const risk = scored
    ? el("div", { class: `risk ${tier}${hot ? " hot" : ""}`, role: "note" }, [el("div", { class: "rh" }, [icon("alert"), el("b", {}, `${tier[0].toUpperCase()}${tier.slice(1)} risk`), f.Severity === "CriticalFde" ? el("em", {}, "Disk encryption") : f.Severity === "CriticalIoc" ? el("em", {}, "Live indicator") : null]),
      reasons.length ? el("ul", {}, reasons.slice(0, 4).map(([l, t]) => el("li", {}, [el("small", {}, l), el("span", {}, t)]))) : el("p", {}, "The analysers scored this artefact; no decoded reason is recorded.")])
    : el("div", { class: "risk calm", role: "note" }, [el("div", { class: "rh" }, [icon("shield"), el("b", {}, tier ? "Low risk" : "Not scored")]), el("p", {}, flags.length ? flags.map((x) => x[1]).join(" · ") : brief?.summary ? clip(brief.summary, 150) : "Recorded for context; not rated.")]);
  // key chips
  const chips = [], used = new Set();
  const chip = (lab, node, flag, raw) => { if (!node || chips.length >= 5) return; const key = String(raw ?? node.textContent ?? node); if (used.has(key)) return; used.add(key); chips.push(el("div", { class: `kc${flag ? " flag" : ""}` }, [el("small", {}, lab), el("div", { class: "kv2" }, [node])])); };
  const who = acctOf(F), what = first(F, /^(name|process_name|program|executable|app_name|bundle_id|client|display_name|device_name|title|matchedValue|command)$/i), where = first(F, /^(file_path|path|target_path|target|program|source_file|url|source_url|remote_address)$/i);
  if (who) chip("Who", el("span", {}, cleanText(clip(who, 40))), false, who);
  if (what) chip("What", el("span", {}, cleanText(clip(what[1], 60))), false, what[1]);
  if (where && where[1] !== what?.[1]) chip("Where", /url/i.test(where[0]) ? el("span", {}, cleanText(clip(where[1], 70))) : pathNode(where[1]), flags.some((x) => x[0] === where[0]), where[1]);
  if (ms != null) chip("When", el("span", { title: `${new Date(ms).toISOString()} UTC` }, `${humanWhen(ms)} UTC`), false, "when");
  const fl = flags[0] ?? (!scored && reasons[0] ? ["", reasons[0][1]] : null);
  if (fl) chip("Investigative Relevance", el("span", {}, clip(fl[1], 60)), true, fl[1]);
  const all = Object.entries(F).filter(([, v]) => scalar(v) && !/^data:/.test(String(v))).slice(0, 80);
  const vv = (k, v) => { const s = cleanText(String(fmtInstant(fieldValueFor(k, v)))); return clip(s, 400); };
  return [head, risk, chips.length ? el("div", { class: "kcs" }, chips) : null,
    brief ? el("div", { class: "about" }, [el("small", {}, "Description"), el("p", {}, brief.summary), ...(brief.matters ? [el("small", {}, "Investigative Relevance"), el("p", { class: "m" }, brief.matters)] : [])]) : null,
    all.length ? el("details", { class: "allf" }, [el("summary", {}, [`All Fields`, el("b", { class: "num" }, String(all.length))]), el("dl", { class: "kv" }, all.flatMap(([k, v]) => [el("dt", {}, fieldLabelFor(k, isInstant(v))), el("dd", {}, vv(k, v))]))]) : null];
}

/** One-line label for a list row: the objects of the headline sentence (what, to whom), else the fact's own title. */
export function rowLabel(f, sub) {
  const segs = sentence(kindOf(f, sub, archetypeMap.map?.[sub]?.archetype), f, sub), bs = segs ? segs.filter((x) => typeof x !== "string").map((x) => x.b).slice(0, 2) : [];
  return bs.length ? bs.join(" · ") : cleanText(factTitle(f));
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

const statTile = (ic, v, l) => el("div", { class: "st" }, [icon(ic), el("b", { class: "num" }, v), el("small", {}, l)]);
/** The Evidence Map right panel for one artefact row. */
export function rowPanelFor({ cur, findings, app }, { f, sub, siblings, preview }) {
  const b = cur.subs.find((x) => x.sub === sub), tier = tierOf(f), story = factStory(f, { sub, brief: briefs[sub], findings, moduleName: cur.name }).filter(Boolean), pic = photoBlock(f, sub);
  if (pic) story.splice(1, 0, pic);
  return [el("div", { class: "ph" }, [el("span", { class: "chip" }, preview ? `${sub} · preview` : sub), tier ? sevPill(tier, f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : null) : el("span", { class: "chip" }, "Not scored")]),
    el("div", { class: "pb" }, [...story,
      el("div", { class: "grid" }, [statTile("layers", fmtN(b?.count ?? 0), "Artefacts here"), statTile("alert", fmtN((b?.bucket.high ?? 0) + (b?.bucket.critical ?? 0)), "High or Critical"), statTile("folder", `${cur.total ? Math.max(1, Math.round(((b?.count ?? 0) / cur.total) * 100)) : 0}%`, "Of this module")]),
      el("div", { class: "row" }, [el("button", { type: "button", class: "cn-pill", onClick: () => app.openRecord(f, { title: sub, siblings }) }, ["Open Full Artefact", icon("chevron")]), el("a", { class: "cn-pill", href: subRoute(cur.id, sub), title: "The full table of this artefact type" }, ["Open in Table", icon("external")])])])];
}
