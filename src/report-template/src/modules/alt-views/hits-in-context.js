// Hits in context: analyzer hits grouped by matched value, each occurrence a highlighted snippet with its source.
import { fmtN } from "../dom.js";
import { el, val, pick, num, pill, sevTone, bdi, mark, clickable, search, facets, fieldLabelFor, fieldValueFor } from "./util.js";

const KIND = ["entityType", "matchKind", "chain", "listName"];
const WHERE = ["path", "record_id", "fieldName", "counterpart"];

export const valueOf = (f) => val(f, "matchedValue", "address", "ruleName", "sha256", "path", "indicator", "value") || "(no value)";
const kindOf = (f) => { const k = KIND.find((x) => pick(f.Fields, [x])); return k ? String(fieldValueFor(k, f.Fields[k])) : f.SubArtifact; };

export function groupHits(rows) {
  const g = new Map();
  for (const f of rows) {
    const k = f.SubArtifact + "|" + valueOf(f);
    if (!g.has(k)) g.set(k, { key: k, value: valueOf(f), kind: kindOf(f), facts: [], places: 0 });
    const e = g.get(k);
    e.facts.push(f);
    e.places += num(val(f, "occurrenceCount")) || 1;
  }
  return [...g.values()].sort((a, b) => b.places - a.places);
}

const sourceOf = (f) => {
  const k = WHERE.find((x) => pick(f.Fields, [x]));
  return [val(f, "sourceSubArtifact") || f.SubArtifact, k && `${fieldLabelFor(k)}: ${f.Fields[k]}`].filter(Boolean).join(" | ");
};

export const view = {
  id: "hits-in-context",
  label: "Hits in context",
  subArtifacts: ["Keyword Hit", "PII Hit", "Regex Hit", "YARA Hit", "Hash Match", "Crypto Address Watchlist Hit", "Phone Watchlist Hit", "Phone Indicator Match"],
  render(container, ctx) {
    let groups = [], vl = null;
    const open = new Set();
    const fb = facets(ctx.rows, [["Source", (f) => f.SubArtifact], ["Type", kindOf]], () => draw());
    const count = el("span", { class: "abb-muted" });
    let filter = "";
    const list = el("div", { class: "abb-hc-list" });
    const bar = el("div", { class: "abb-bar" }, [search((q) => { filter = q; draw(); }, "Filter by matched value"), count]);
    container.replaceChildren(el("div", { class: "abb" }, [bar, fb.node, list]));

    const draw = () => {
      const rows = ctx.rows.filter(fb.pass);
      groups = groupHits(rows);
      count.textContent = `${rows.length} hits, ${groups.length} distinct values`;
      const flat = [];
      for (const g of groups) {
        if (filter && !g.value.toLowerCase().includes(filter)) continue;
        flat.push({ g });
        if (open.has(g.key)) g.facts.forEach((f) => flat.push({ f, g }));
      }
      const top = list.scrollTop;
      if (!flat.length) { vl?.dispose(); vl = null; list.replaceChildren(el("div", { class: "abb-empty" }, "No hits.")); return; }
      // One list for the view's life: an expand/collapse swaps the items in place instead of tearing the list down and stacking a new scroller each click.
      if (vl) { vl.setItems(flat); list.scrollTop = top; return; }
      vl = ctx.virtualList(list, flat, (it) => {
        if (it.f) {
          const snip = mark(el("div", { class: "abb-hc-snip abb-mono", dir: "auto" }), val(it.f, "contextSnippet", "summary", "note") || it.g.value, [it.g.value], "plain"); // no fill: the match is bold + underlined only
          const k = num(val(it.f, "occurrenceCount")) || 1;
          const n = el("div", { class: "abb-hc-occ" }, [snip, el("div", { class: "abb-muted abb-trunc" }, [bdi(sourceOf(it.f)), k > 1 ? pill(`${fmtN(k)} occurrences in this place`) : null, it.f.Severity ? pill(it.f.Severity, sevTone(it.f.Severity)) : null].filter(Boolean))]);
          return clickable(n, ctx, it.f);
        }
        const g = it.g, expanded = open.has(g.key);
        const n = el("div", { class: "abb-hc-head abb-item", tabindex: "0", role: "button", "aria-expanded": String(expanded) }, [
          el("div", { class: "abb-v" }, [el("span", { class: "abb-trunc" }, bdi(g.value)), pill(g.kind), pill(`${fmtN(g.places)} place${g.places === 1 ? "" : "s"}`, "cyan")]),
          el("div", { class: "abb-muted" }, `${g.facts[0].SubArtifact} \u00b7 ${fmtN(g.facts.length)} record${g.facts.length === 1 ? "" : "s"}` + (g.places > g.facts.length ? `, ${fmtN(g.places)} occurrences (one snippet per record)` : "") + (expanded ? " (click to collapse)" : " (click to expand)")),
        ]);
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
