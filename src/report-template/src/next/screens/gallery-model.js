// Media Gallery model: every artifact that carries a picture, one tile per picture and matched value, with all the sources that found it.
import { thumbSrc } from "../views/ui.js";
import { severityTier } from "../../modules/theme.js";
import { hitItem } from "../views/archetypes/hits-gallery.js";
import { basename } from "../views/kit.js";

export const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const nameTime = (name) => { const m = /(\d{4})-(\d\d)-(\d\d)(?:[ _]at[ _](\d\d)[.:](\d\d)[.:](\d\d))?/.exec(name ?? ""); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : 0; };
const USER_PATH = /^(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/i;
const pathsOf = (x) => [x.path, ...String(x.alsoFoundAt ?? "").split("; ")].filter(Boolean);
const b64Key = (x) => { const b = String(x.ThumbnailBase64 ?? ""); return b ? `${b.length}:${b.slice(0, 96)}:${b.slice(-96)}` : ""; };
let byFile = new Map();   // thumb file -> content key, so a strip entry joins its byte-identical copies
const picKey = (x) => b64Key(x) || (x.ThumbnailFile && byFile.get(x.ThumbnailFile)) || x.ThumbnailFile || "";
const hasRegion = (x) => !!x.matchRegion && Number(x.ThumbnailSourceWidth) > 0 && Number(x.ThumbnailSourceHeight) > 0;

const num = (v) => Number(v) || 0;
/** The one normaliser for a matched value: kind (entity or list) plus lowercased value. */
export const hitKey = (f) => { const it = hitItem(f); return `${it.kind}|${canonValue(it.value)}`; };
// PDF text glue like "etc.x@gmail.com" or "x@gmail.comMobile" folds into the real address for display; letter/digit prefixes ("abc1jane") stay their own value (evidence text never changed)
const EMAIL = /^[^@\s]+@[^@\s]+$/, TAIL = /^([^@\s]+@[a-z0-9.-]*?\.[a-z]{2,24})(?=[A-Z])/;
const cutTail = (v) => (v.includes("@") ? TAIL.exec(v)?.[1] ?? v : v);
let canon = new Map(); const cnt = new Map(), learnt = new WeakSet();
/** Learns the report's email values (any module's hit facts, each fact once) so a glued variant resolves to the shorter real address present in the same report. */
export function setEmailCanon(facts) {
  for (const f of facts) { if (!f.Fields?.matchedValue || learnt.has(f)) continue; learnt.add(f); const v = String(f.Fields.matchedValue); if (EMAIL.test(v)) { const k = cutTail(v).toLowerCase(); cnt.set(k, (cnt.get(k) ?? 0) + 1); } }
  canon = new Map();
  for (const k of cnt.keys()) {
    let best = null;
    for (const s of cnt.keys()) if (s !== k && s.length < k.length && k.endsWith(s) && /^[a-z]{1,3}\.$/.test(k.slice(0, k.length - s.length)) && (!best || cnt.get(s) > cnt.get(best) || (cnt.get(s) === cnt.get(best) && s.length < best.length))) best = s;
    if (best) canon.set(k, best);
  }
}
export function canonValue(value) { if (!EMAIL.test(value)) return value.toLowerCase(); const k = cutTail(value).toLowerCase(); return canon.get(k) ?? k; }
/** The address as it should read: the real address inside a glued variant, with the evidence text's own case. */
export function shownValue(v) { if (!EMAIL.test(v)) return v; const c = canonValue(v), i = v.toLowerCase().indexOf(c); return i >= 0 ? v.slice(i, i + c.length) : c; }
const stripOf = (x) => { try { const l = JSON.parse(x.ThumbnailStrip); return Array.isArray(l) ? l.filter((e) => e && /^thumbs\//.test(e.file ?? "")) : []; } catch { return []; } };
const entry = (F, file, path = "") => ({ F, file: file || "", path });

/** `modName(id)` turns a module id into its display name. One tile per picture, listing every matched value found on it with its own highlight. Returns { tiles, facts } (facts = picture-carrying facts before grouping). */
export function galleryTiles(facts, modName = (id) => id) {
  setEmailCanon(facts);
  const pages = new Map(); let n = 0;
  byFile = new Map(); for (const f of facts) { const x = f.Fields; if (x?.ThumbnailFile && x.ThumbnailBase64) byFile.set(x.ThumbnailFile, b64Key(x)); }
  for (const f of facts) {
    const x = f.Fields; if (!x) continue;
    const own = thumbSrc(x) != null, strip = x.ThumbnailStrip ? stripOf(x) : [];
    if (!own && !strip.length) continue;
    n++;
    const it = hitItem(f), key = hitKey(f), src = { sub: f.SubArtifact, mod: modName(x.sourceModuleId ?? f.ModuleId) };
    const at = (F, file, path, region) => {
      const pk = picKey(F); let p = pages.get(pk); if (!p) pages.set(pk, p = { F, file: file || "", path, locs: new Set(), ms: new Map() });
      if (path) p.locs.add(path); if (!p.file && file) p.file = file;
      if (own && F === x && !p.own) { p.F = x; p.own = true; }
      let m = p.ms.get(key); if (!m) p.ms.set(key, m = { key, kind: it.kind, value: shownValue(it.value), tier: it.tier, f, facts: [], srcs: [], regions: new Set(), hay: "" });
      m.facts.push(f); if (!m.srcs.some((q) => q.sub === src.sub && q.mod === src.mod)) m.srcs.push(src); m.hay += ` ${it.hay}`;
      if (RANK[it.tier] > RANK[m.tier]) Object.assign(m, { tier: it.tier, f, kind: it.kind });
      if (region) m.regions.add(region);
    };
    if (own) at(x, it.file, x.path, hasRegion(x) ? x.matchRegion : "");
    for (const e of strip) at({ ThumbnailFile: e.file, ThumbnailSourceWidth: e.w, ThumbnailSourceHeight: e.h }, basename(e.path ?? ""), e.path, "");
  }
  // pictures holding the same matched value set are one tile; the others are further pictures of it
  const sets = new Map();
  for (const p of pages.values()) { const k = [...p.ms.keys()].sort().join("\n"), g = sets.get(k); if (!g) { sets.set(k, p); p.more = []; continue; }
    const at = [...p.locs]; g.more.push({ F: p.F, file: p.file, path: p.path || at[0] || "", copies: at.filter((l) => l !== (p.path || at[0])) });   // other pictures keep their own copies; only copies of the cover are "locations"
    for (const [mk, m] of p.ms) { const gm = g.ms.get(mk); gm.facts.push(...m.facts); for (const q of m.srcs) if (!gm.srcs.some((r) => r.sub === q.sub && r.mod === q.mod)) gm.srcs.push(q); gm.hay += m.hay; } }
  const merged = [...sets.values()], where = new Map();   // value key -> pictures it is on
  for (const p of merged) for (const k of p.ms.keys()) where.set(k, (where.get(k) ?? 0) + 1);
  const tiles = [];
  for (const p of merged) {
    const matches = [...p.ms.values()].sort((a, b) => RANK[b.tier] - RANK[a.tier] || a.kind.localeCompare(b.kind) || a.value.localeCompare(b.value)), rs = [];
    for (const m of matches) { m.ri = []; for (const r of m.regions) for (const q of r.split(";")) { m.ri.push(rs.length); rs.push(q); } m.also = where.get(m.key) - 1; delete m.regions; }
    const F = { ...p.F, ...(rs.length ? { matchRegion: rs.join(";") } : {}) }, top = matches[0], it = hitItem(top.f), strip = [{ F, file: p.file, path: p.path, copies: [] }, ...p.more];
    tiles.push({ ...it, f: top.f, tier: top.tier, kind: top.kind, value: top.value, file: p.file, x: F, img: true, matches, facts: matches.flatMap((m) => m.facts), srcs: [...new Map(matches.flatMap((m) => m.srcs).map((q) => [q.sub + q.mod, q])).values()], kinds: new Set(matches.map((m) => m.kind)),
      region: rs.length > 0, strip, locations: [...p.locs], photos: strip.length, places: 1, hay: `${p.file} ${p.more.map((e) => e.file).join(" ")} ${matches.map((m) => m.hay).join(" ")}`.toLowerCase(), t: nameTime(p.file),
      title: `${p.file || "Picture"}: ${matches.map((m) => `${m.kind} ${m.value}`.trim()).join("; ")}` });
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
