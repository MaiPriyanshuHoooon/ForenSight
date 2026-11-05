// Shared helpers for batch C alternate views
export const pick = (F, keys) => { for (const k of keys) { const v = F?.[k]; if (v != null && v !== "" && v !== "None") return v; } return ""; };
const TS = /(_utc|_time|timestamp|_at|started|last_seen|first_seen|visited|created|modified|deleted)$/i;
export const parseT = (v) => {
  if (v == null || v === "") return NaN;
  if (typeof v === "number") return v > 1e11 ? v : v * 1000;
  const s = String(v).replace(/(\.\d{3})\d+/, "$1");
  return Date.parse(/Z|[+-]\d\d:?\d\d$/.test(s) ? s : s.replace(" ", "T") + "Z");
};
// First parseable time from preferred keys, else any time-looking key.
export const tsOf = (F, keys = []) => {
  for (const k of keys) { const t = parseT(F?.[k]); if (!Number.isNaN(t)) return t; }
  for (const k in F) if (TS.test(k)) { const t = parseT(F[k]); if (!Number.isNaN(t)) return t; }
  return NaN;
};
const p2 = (n) => String(n).padStart(2, "0");
export const fmtT = (ms) => {
  if (Number.isNaN(ms)) return "no time";
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
};
export const dayOf = (ms) => fmtT(ms).slice(0, 10);
// Safe element builder: text only via textContent.
export function h(tag, cls, text, attrs) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = String(text);
  if (attrs) for (const k in attrs) n.setAttribute(k, attrs[k]);
  return n;
}
// Rows for the active sub-artifact (filtered) plus unfiltered siblings of the same module.
export function family(ctx, subs) {
  const set = new Set(subs);
  const out = ctx.rows.filter((f) => set.has(f.SubArtifact));
  for (const f of ctx.allFacts ?? []) if (f.ModuleId === ctx.moduleId && set.has(f.SubArtifact) && f.SubArtifact !== ctx.subArtifact) out.push(f);
  return out;
}
export const clickable = (n, ctx, fact) => {
  n.tabIndex = 0; n.setAttribute("role", "button");
  n.addEventListener("click", () => ctx.openRecord(fact));
  n.addEventListener("keydown", (e) => { if (e.key === "Enter") ctx.openRecord(fact); });
  return n;
};
// Virtual list wrapper: renderItem(item, index) returns a Node.
export function vlist(ctx, container, items, renderItem, cls = "", rowHeight = 24) {
  const box = h("div", "bc-list " + cls);
  container.appendChild(box);
  ctx.virtualList(box, items, renderItem, { rowHeight });
  return box;
}
export const root = (container) => { container.textContent = ""; const r = h("div", "bc-root"); container.appendChild(r); return r; };
