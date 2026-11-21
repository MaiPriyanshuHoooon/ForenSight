// Media Gallery model: every artifact that carries a picture, one tile per picture and matched value, with all the sources that found it.
import { thumbSrc } from "../views/ui.js";
import { severityTier } from "../../modules/theme.js";
import { hitItem } from "../views/archetypes/hits-gallery.js";
import { basename } from "../views/kit.js";

export const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const nameTime = (name) => { const m = /(\d{4})-(\d\d)-(\d\d)(?:[ _]at[ _](\d\d)[.:](\d\d)[.:](\d\d))?/.exec(name ?? ""); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : 0; };
const USER_PATH = /^(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/i;
const pathsOf = (x) => [x.path, ...String(x.alsoFoundAt ?? "").split("; ")].filter(Boolean);
const picKey = (x) => x.ThumbnailFile ?? `${String(x.ThumbnailBase64 ?? "").length}:${String(x.ThumbnailBase64 ?? "").slice(0, 96)}`;
const hasRegion = (x) => !!x.matchRegion && Number(x.ThumbnailSourceWidth) > 0 && Number(x.ThumbnailSourceHeight) > 0;

const num = (v) => Number(v) || 0;
/** The one normaliser for a matched value: kind (entity or list) plus lowercased value. */
export const hitKey = (f) => { const it = hitItem(f); return `${it.kind}|${canonValue(it.value)}`; };
// PDF text extracted with glued words yields emails like "Kaksha1x@gmail.com" or "x@gmail.comMobile"; the display merge folds them into the real address (the evidence text is never changed)
const EMAIL = /^[^@\s]+@[^@\s]+$/, TAIL = /^([^@\s]+@[a-z0-9.-]*?\.[a-z]{2,24})(?=[A-Z])/;
const cutTail = (v) => (v.includes("@") ? TAIL.exec(v)?.[1] ?? v : v);
let canon = new Map(); const cnt = new Map(), learnt = new WeakSet();
/** Learns the report's email values (any module's hit facts, each fact once) so a glued variant resolves to the shorter real address present in the same report. */
export function setEmailCanon(facts) {
  for (const f of facts) { if (!f.Fields?.matchedValue || learnt.has(f)) continue; learnt.add(f); const v = String(f.Fields.matchedValue); if (EMAIL.test(v)) { const k = cutTail(v).toLowerCase(); cnt.set(k, (cnt.get(k) ?? 0) + 1); } }
  canon = new Map();
  for (const k of cnt.keys()) {
    let best = null;
    for (const s of cnt.keys()) if (s !== k && s.length < k.length && k.endsWith(s) && s.indexOf("@") >= 8 && (!best || cnt.get(s) > cnt.get(best) || (cnt.get(s) === cnt.get(best) && s.length < best.length))) best = s;
    if (best) canon.set(k, best);
  }
}
export function canonValue(value) { if (!EMAIL.test(value)) return value.toLowerCase(); const k = cutTail(value).toLowerCase(); return canon.get(k) ?? k; }
const stripOf = (x) => { try { const l = JSON.parse(x.ThumbnailStrip); return Array.isArray(l) ? l.filter((e) => e && /^thumbs\//.test(e.file ?? "")) : []; } catch { return []; } };
const entry = (F, file, path = "") => ({ F, file: file || "", path });

/** `modName(id)` turns a module id into its display name. One tile per matched value; its strip holds every picture it was seen in. Returns { tiles, facts } (facts = picture-carrying facts before merging). */
export function galleryTiles(facts, modName = (id) => id) {
  setEmailCanon(facts);
  const by = new Map(); let n = 0;
  for (const f of facts) {
    const x = f.Fields; if (!x) continue;
    const own = thumbSrc(x) != null, strip = x.ThumbnailStrip ? stripOf(x) : [];
    if (!own && !strip.length) continue;
    n++;
    const it = hitItem(f), key = hitKey(f);
    const src = { sub: f.SubArtifact, mod: modName(x.sourceModuleId ?? f.ModuleId) };
    const pics = [...(own ? [entry(x, it.file, x.path)] : []), ...strip.map((e) => entry({ ThumbnailFile: e.file, ThumbnailSourceWidth: e.w, ThumbnailSourceHeight: e.h }, basename(e.path ?? ""), e.path))];
    const t = by.get(key);
    if (!t) by.set(key, { ...it, facts: [f], srcs: [src], kinds: new Set([it.kind]), region: own && hasRegion(x), pics, paths: new Set(pathsOf(x)), loose: pathsOf(x).length ? 0 : num(x.recordCount) || 1 });
    else {
      if (it.value.toLowerCase() === canonValue(it.value) && t.value.toLowerCase() !== canonValue(it.value)) t.value = it.value;
      t.facts.push(f); if (!t.srcs.some((s) => s.sub === src.sub && s.mod === src.mod)) t.srcs.push(src); t.kinds.add(it.kind); t.hay += ` ${it.hay}`; t.pics.push(...pics); pathsOf(x).forEach((p) => t.paths.add(p)); if (!pathsOf(x).length) t.loose += num(x.recordCount) || 1;
      if (RANK[it.tier] > RANK[t.tier] || (RANK[it.tier] === RANK[t.tier] && !t.region && own && hasRegion(x))) Object.assign(t, { f, x, tier: it.tier, kind: it.kind, file: it.file, src: it.src, region: (own && hasRegion(x)) || t.region });
      else t.region = t.region || (own && hasRegion(x));
    }
  }
  const tiles = [...by.values()];
  for (const t of tiles) {
    const seen = new Set();
    t.strip = t.pics.filter((e) => { const k = picKey(e.F); return seen.has(k) ? false : (seen.add(k), true); });
    delete t.pics; t.places = t.paths.size + t.loose; delete t.paths; delete t.loose;
    t.photos = t.strip.length;
    if (thumbSrc(t.x) == null) { t.x = t.strip[0].F; t.img = true; }   // strip-only value: the cover is its first picture
    t.t = nameTime(t.file); t.note = `${t.file || (t.src ? `from ${t.src}` : "No file")}${t.srcs.length > 1 ? ` · ${t.srcs.length} sources` : ""}`; t.title = `${t.kind}${t.value ? `: ${t.value}` : ""}${t.file ? ` in ${t.file}` : ""}. Found in ${t.srcs.map((s) => `${s.sub}`).join(", ")}.`;
  }
  return { tiles, facts: n };
}

export const MERGED_HIT_SUBS = new Set(["PII Hit", "Keyword Hit", "Regex Hit"]);
const CONF = { weak: 0, plausible: 1, validated: 2, confirmed: 3 };
const strength = (f) => [RANK[severityTier(f)] ?? 0, CONF[String(f.Fields?.confidence ?? "").toLowerCase()] ?? -1];
const stronger = (a, b) => { const x = strength(a), y = strength(b); return x[0] - y[0] || x[1] - y[1] || USER_PATH.test(a.Fields?.path ?? "") - USER_PATH.test(b.Fields?.path ?? ""); };
const trim = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);

/** Display-level merge of one hit sub-artifact: one row per kind and normalised value, headline = strongest member; facts stay per source in facts.json. */
export function mergeHits(facts) {
  const by = new Map();
  for (const f of facts) { if (!f.Fields) continue; const k = hitKey(f); (by.get(k) ?? by.set(k, []).get(k)).push(f); }
  return [...by.values()].map((g) => {
    const key = hitKey(g[0]).split("|").slice(1).join("|"), exact = g.filter((f) => hitItem(f).value.toLowerCase() === key), head = (exact.length ? exact : g).reduce((a, b) => (stronger(b, a) > 0 ? b : a));   // the headline shows the real address text when a member has it
    const subs = [...new Set(g.map((f) => f.Fields.sourceSubArtifact).filter(Boolean))];
    const paths = new Set(g.flatMap((f) => pathsOf(f.Fields)));
    const loose = g.reduce((n, f) => n + (pathsOf(f.Fields).length ? 0 : num(f.Fields.recordCount) || 1), 0);   // pathless members count via their record count
    paths.delete(head.Fields.path);
    const sum = (k) => g.reduce((n, f) => n + num(f.Fields[k]), 0);
    const Fields = { ...head.Fields, foundIn: subs.join(", ") };
    if (g.length > 1) {
      Object.assign(Fields, {
        occurrenceCount: String(g.reduce((n, f) => n + (num(f.Fields.occurrenceCount) || 1), 0)), pathCount: String(paths.size + (head.Fields.path ? 1 : 0) + loose), recordCount: String(sum("recordCount") || ""),
        alsoFoundAt: [...paths].join("; "),
        sourceHits: JSON.stringify(g.slice().sort((a, b) => stronger(b, a)).map((f) => ({ src: f.Fields.sourceSubArtifact, sev: f.Severity, conf: f.Fields.confidence, at: f.Fields.path, field: f.Fields.fieldName, snippet: trim(String(f.Fields.contextSnippet ?? f.Fields.matchedValue ?? ""), 240) }))),
      });
      if (!Fields.recordCount) delete Fields.recordCount;
      if (thumbSrc(Fields) == null) { const m = g.find((f) => thumbSrc(f.Fields) != null); if (m) for (const k of ["ThumbnailFile", "ThumbnailBase64", "ThumbnailMime", "ThumbnailSourceWidth", "ThumbnailSourceHeight"]) if (m.Fields[k] != null) Fields[k] = m.Fields[k]; }   // a picture from any source shows on the merged row
    }
    return { ...head, Fields };
  });
}
