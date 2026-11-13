// Gallery model: every fact that carries a picture, one tile per picture and matched value, with all the sources that found it.
import { thumbSrc } from "../views/ui.js";
import { hitItem } from "../views/archetypes/hits-gallery.js";

export const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const nameTime = (name) => { const m = /(\d{4})-(\d\d)-(\d\d)(?:[ _]at[ _](\d\d)[.:](\d\d)[.:](\d\d))?/.exec(name ?? ""); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : 0; };
const picKey = (x) => x.ThumbnailFile ?? `${String(x.ThumbnailBase64 ?? "").length}:${String(x.ThumbnailBase64 ?? "").slice(0, 96)}`;
const hasRegion = (x) => !!x.matchRegion && Number(x.ThumbnailSourceWidth) > 0 && Number(x.ThumbnailSourceHeight) > 0;

/** `modName(id)` turns a module id into its display name. Returns { tiles, facts } (facts = picture-carrying facts before merging). */
export function galleryTiles(facts, modName = (id) => id) {
  const by = new Map(); let n = 0;
  for (const f of facts) {
    const x = f.Fields; if (!x || thumbSrc(x) == null) continue;
    n++;
    const it = hitItem(f), key = `${picKey(x)}|${it.value.toLowerCase()}`;
    const src = { sub: f.SubArtifact, mod: modName(x.sourceModuleId ?? f.ModuleId) };
    const t = by.get(key);
    if (!t) by.set(key, { ...it, facts: [f], srcs: [src], kinds: new Set([it.kind]), region: hasRegion(x) });
    else {
      t.facts.push(f); if (!t.srcs.some((s) => s.sub === src.sub && s.mod === src.mod)) t.srcs.push(src); t.kinds.add(it.kind); t.hay += ` ${it.hay}`;
      if (RANK[it.tier] > RANK[t.tier] || (RANK[it.tier] === RANK[t.tier] && !t.region && hasRegion(x))) Object.assign(t, { f, x, tier: it.tier, kind: it.kind, region: hasRegion(x) || t.region });
      else t.region = t.region || hasRegion(x);
    }
  }
  const tiles = [...by.values()];
  for (const t of tiles) { t.t = nameTime(t.file); t.note = `${t.file || (t.src ? `from ${t.src}` : "No file")}${t.srcs.length > 1 ? ` · ${t.srcs.length} sources` : ""}`; t.title = `${t.kind}${t.value ? `: ${t.value}` : ""}${t.file ? ` in ${t.file}` : ""}. Found by ${t.srcs.map((s) => `${s.sub}`).join(", ")}.`; }
  return { tiles, facts: n };
}
