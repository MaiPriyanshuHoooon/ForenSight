// Gallery model: every fact that carries a picture, one tile per picture and matched value, with all the sources that found it.
import { thumbSrc } from "../views/ui.js";
import { severityTier } from "../../modules/theme.js";
import { hitItem } from "../views/archetypes/hits-gallery.js";

export const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const nameTime = (name) => { const m = /(\d{4})-(\d\d)-(\d\d)(?:[ _]at[ _](\d\d)[.:](\d\d)[.:](\d\d))?/.exec(name ?? ""); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : 0; };
const picKey = (x) => x.ThumbnailFile ?? `${String(x.ThumbnailBase64 ?? "").length}:${String(x.ThumbnailBase64 ?? "").slice(0, 96)}`;
const hasRegion = (x) => !!x.matchRegion && Number(x.ThumbnailSourceWidth) > 0 && Number(x.ThumbnailSourceHeight) > 0;

const num = (v) => Number(v) || 0;
/** The one normaliser for a matched value: kind (entity or list) plus lowercased value. */
export const hitKey = (f) => { const it = hitItem(f); return `${it.kind}|${it.value.toLowerCase()}`; };
const stripOf = (x) => { try { const l = JSON.parse(x.ThumbnailStrip); return Array.isArray(l) ? l.filter((e) => e && /^thumbs\//.test(e.path ?? "")) : []; } catch { return []; } };
const entry = (F, file) => ({ F, file: file || "" });

/** `modName(id)` turns a module id into its display name. One tile per matched value; its strip holds every picture it was seen in. Returns { tiles, facts } (facts = picture-carrying facts before merging). */
export function galleryTiles(facts, modName = (id) => id) {
  const by = new Map(); let n = 0;
  for (const f of facts) {
    const x = f.Fields; if (!x) continue;
    const own = thumbSrc(x) != null, strip = x.ThumbnailStrip ? stripOf(x) : [];
    if (!own && !strip.length) continue;
    n++;
    const it = hitItem(f), key = hitKey(f);
    const src = { sub: f.SubArtifact, mod: modName(x.sourceModuleId ?? f.ModuleId) };
    const pics = [...(own ? [entry(x, it.file)] : []), ...strip.map((e) => entry({ ThumbnailFile: e.path, ThumbnailSourceWidth: e.w, ThumbnailSourceHeight: e.h }, e.file))];
    const t = by.get(key);
    if (!t) by.set(key, { ...it, facts: [f], srcs: [src], kinds: new Set([it.kind]), region: own && hasRegion(x), pics, places: num(x.pathCount) || 1 });
    else {
      t.facts.push(f); if (!t.srcs.some((s) => s.sub === src.sub && s.mod === src.mod)) t.srcs.push(src); t.kinds.add(it.kind); t.hay += ` ${it.hay}`; t.pics.push(...pics); t.places += num(x.pathCount) || 1;
      if (RANK[it.tier] > RANK[t.tier] || (RANK[it.tier] === RANK[t.tier] && !t.region && own && hasRegion(x))) Object.assign(t, { f, x, tier: it.tier, kind: it.kind, file: it.file, src: it.src, region: (own && hasRegion(x)) || t.region });
      else t.region = t.region || (own && hasRegion(x));
    }
  }
  const tiles = [...by.values()];
  for (const t of tiles) {
    const seen = new Set();
    t.strip = t.pics.filter((e) => { const k = e.file || picKey(e.F); return seen.has(k) ? false : (seen.add(k), true); });
    delete t.pics;
    t.photos = t.strip.length;
    if (thumbSrc(t.x) == null) { t.x = t.strip[0].F; t.img = true; }   // strip-only value: the cover is its first picture
    t.t = nameTime(t.file); t.note = `${t.file || (t.src ? `from ${t.src}` : "No file")}${t.srcs.length > 1 ? ` · ${t.srcs.length} sources` : ""}`; t.title = `${t.kind}${t.value ? `: ${t.value}` : ""}${t.file ? ` in ${t.file}` : ""}. Found by ${t.srcs.map((s) => `${s.sub}`).join(", ")}.`;
  }
  return { tiles, facts: n };
}

export const MERGED_HIT_SUBS = new Set(["PII Hit", "Keyword Hit", "Regex Hit"]);
const CONF = { weak: 0, plausible: 1, validated: 2, confirmed: 3 };
const strength = (f) => [RANK[severityTier(f)] ?? 0, CONF[String(f.Fields?.confidence ?? "").toLowerCase()] ?? -1];
const stronger = (a, b) => { const x = strength(a), y = strength(b); return x[0] - y[0] || x[1] - y[1]; };
const trim = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);

/** Display-level merge of one hit sub-artifact: one row per kind and normalised value, headline = strongest member; facts stay per source in facts.json. */
export function mergeHits(facts) {
  const by = new Map();
  for (const f of facts) { if (!f.Fields) continue; const k = hitKey(f); (by.get(k) ?? by.set(k, []).get(k)).push(f); }
  return [...by.values()].map((g) => {
    const head = g.reduce((a, b) => (stronger(b, a) > 0 ? b : a));
    const subs = [...new Set(g.map((f) => f.Fields.sourceSubArtifact).filter(Boolean))];
    const paths = new Set(g.flatMap((f) => [f.Fields.path, ...String(f.Fields.alsoFoundAt ?? "").split("; ")]).filter(Boolean));
    paths.delete(head.Fields.path);
    const sum = (k) => g.reduce((n, f) => n + num(f.Fields[k]), 0);
    const Fields = { ...head.Fields, foundIn: subs.join(", ") };
    if (g.length > 1) {
      Object.assign(Fields, {
        occurrenceCount: String(sum("occurrenceCount") || g.length), pathCount: String(sum("pathCount") || ""), recordCount: String(sum("recordCount") || ""),
        alsoFoundAt: [...paths].join("; "),
        sourceHits: JSON.stringify(g.slice().sort((a, b) => stronger(b, a)).map((f) => ({ src: f.Fields.sourceSubArtifact, sev: f.Severity, conf: f.Fields.confidence, at: f.Fields.path, field: f.Fields.fieldName, snippet: trim(String(f.Fields.contextSnippet ?? f.Fields.matchedValue ?? ""), 240) }))),
      });
      for (const k of ["pathCount", "recordCount"]) if (!Fields[k]) delete Fields[k];
    }
    return { ...head, Fields };
  });
}
