// Hits in context: analyzer hits grouped by matched value, each occurrence a highlighted snippet with its source.
import { el, val, pill, clickable, highlight, search, num } from "./alt-views-batch-b-util.js";

export const valueOf = (f) => val(f, "matchedValue", "address", "ruleName", "sha256", "path", "indicator", "value") || "(no value)";

export function groupHits(rows) {
  const g = new Map();
  for (const f of rows) {
    const k = f.SubArtifact + "|" + valueOf(f);
    if (!g.has(k)) g.set(k, { key: k, value: valueOf(f), kind: val(f, "entityType", "matchKind", "chain", "listName") || f.SubArtifact, facts: [], places: 0 });
    const e = g.get(k);
    e.facts.push(f);
    e.places += num(val(f, "occurrenceCount")) || 1;
  }
  return [...g.values()].sort((a, b) => b.places - a.places);
}

const sourceOf = (f) => [val(f, "sourceSubArtifact") || f.SubArtifact, val(f, "path", "record_id", "fieldName", "counterpart")].filter(Boolean).join(" | ");

export const view = {
  id: "hits-in-context",
  label: "Hits in context",
  subArtifacts: ["Keyword Hit", "PII Hit", "Regex Hit", "YARA Hit", "Hash Match", "Crypto Address Watchlist Hit", "Phone Watchlist Hit", "Phone Indicator Match"],
  render(container, ctx) {
    const groups = groupHits(ctx.rows);
    const open = new Set();
    let filter = "";
    const root = el("div", "abb");
    const bar = el("div", "abb-bar");
    const list = el("div", "abb-hc-list");
    bar.append(search(ctx, (q) => { filter = q; draw(); }, "Filter by matched value"), el("span", "abb-muted", `${ctx.rows.length} hits, ${groups.length} distinct values`));
    root.append(bar, list);
    container.replaceChildren(root);

    const draw = () => {
      const flat = [];
      for (const g of groups) {
        if (filter && !g.value.toLowerCase().includes(filter)) continue;
        flat.push({ g });
        if (open.has(g.key)) g.facts.forEach((f) => flat.push({ f, g }));
      }
      const top = list.scrollTop;
      list.replaceChildren();
      if (!flat.length) { list.append(el("div", "abb-empty", "No hits.")); return; }
      ctx.virtualList(list, flat, (it) => {
        if (it.f) {
          const n = el("div", "abb-hc-occ");
          const snip = el("div", "abb-hc-snip abb-mono");
          const text = val(it.f, "contextSnippet", "summary", "note") || it.g.value;
          highlight(snip, text, [it.g.value]);
          n.append(snip, el("div", "abb-muted abb-trunc", sourceOf(it.f)));
          return clickable(n, it.f, ctx);
        }
        const g = it.g;
        const n = el("div", "abb-hc-head abb-item");
        n.tabIndex = 0;
        n.setAttribute("role", "button");
        n.setAttribute("aria-expanded", String(open.has(g.key)));
        const v = el("div", "abb-v");
        v.append(el("span", "abb-trunc", g.value), pill(g.kind), pill(`${g.places} place${g.places === 1 ? "" : "s"}`, "amber"));
        n.append(v, el("div", "abb-muted", g.facts[0].SubArtifact + (open.has(g.key) ? " (click to collapse)" : " (click to expand)")));
        const toggle = () => { open.has(g.key) ? open.delete(g.key) : open.add(g.key); draw(); };
        n.addEventListener("click", toggle);
        n.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
        return n;
      }, { rowHeight: 64 });
      list.scrollTop = top;
    };
    draw();
    return () => container.replaceChildren();
  },
};
