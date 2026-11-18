// Hits in context: analyzer hits grouped by matched value, each occurrence a highlighted snippet with its source.
import { fmtN } from "../dom.js";
import { el, val, pick, num, pill, sevTone, bdi, mark, clickable, search, facets, fieldLabelFor, fieldValueFor } from "./util.js";

const KIND = ["entityType", "matchKind", "chain", "listName"];
const WHERE = ["path", "record_id", "fieldName", "counterpart"];

export const HIT_SUBS = ["Keyword Hit", "PII Hit", "Regex Hit", "YARA Hit", "Hash Match", "Crypto Address Watchlist Hit", "Phone Watchlist Hit", "Phone Indicator Match"];

export const valueOf = (f) => val(f, "matchedValue", "address", "ruleName", "sha256", "path", "indicator", "value") || "(no value)";
const kindOf = (f) => { const k = KIND.find((x) => pick(f.Fields, [x])); return k ? String(fieldValueFor(k, f.Fields[k])) : f.SubArtifact; };

export function groupHits(rows) {
  const g = new Map();
  for (const f of rows) {
    const k = f.SubArtifact + "|" + valueOf(f);
    if (!g.has(k)) g.set(k, { key: k, value: valueOf(f), kind: kindOf(f), facts: [], paths: new Set(), loose: 0, occurrences: 0 });
    const e = g.get(k);
    e.facts.push(f);
    const ps = [val(f, "path"), ...String(val(f, "alsoFoundAt") ?? "").split("; ")].filter(Boolean);   // distinct paths; pathless facts count via recordCount
    ps.forEach((p) => e.paths.add(p)); if (!ps.length) e.loose += num(val(f, "recordCount")) || 1;
    e.occurrences += num(val(f, "occurrenceCount")) || 1;
  }
  return [...g.values()].map((e) => ({ ...e, places: e.paths.size + e.loose })).sort((a, b) => b.places - a.places || b.occurrences - a.occurrences);
}

const sourceOf = (f) => {
  const k = WHERE.find((x) => pick(f.Fields, [x]));
  return [val(f, "sourceSubArtifact") || f.SubArtifact, k && `${fieldLabelFor(k)}: ${f.Fields[k]}`].filter(Boolean).join(" | ");
};

const plural = (n, w) => `${fmtN(n)} ${w}${n === 1 ? "" : "s"}`;

export const view = {
  id: "hits-in-context",
  label: "Hits in context",
  subArtifacts: HIT_SUBS,
  render(container, ctx) {
    let groups = [], vl = null, pvl = null, sel = null;
    const fb = facets(ctx.rows, [["Source", (f) => f.SubArtifact], ["Type", kindOf]], () => draw());
    const count = el("span", { class: "abb-muted" });
    let filter = "";
    const list = el("div", { class: "abb-hc-list" });
    const phead = el("div", { class: "abb-hc-phead" });
    const plist = el("div", { class: "abb-hc-list" });
    const panel = el("div", { class: "abb-hc-panel" }, [phead, plist]);
    const bar = el("div", { class: "abb-bar" }, [search((q) => { filter = q; draw(); }, "Filter by matched value"), count]);
    container.replaceChildren(el("div", { class: "abb abb-hc" }, [bar, fb.node, el("div", { class: "abb-hc-split" }, [list, panel])]));

    const placeRow = (g) => (f) => {
      const snip = mark(el("div", { class: "abb-hc-snip abb-mono", dir: "auto" }), val(f, "contextSnippet", "summary", "note") || g.value, [g.value], "plain");
      const k = num(val(f, "occurrenceCount")) || 1;
      const n = el("div", { class: "abb-hc-occ" }, [snip, el("div", { class: "abb-muted abb-trunc" }, [bdi(sourceOf(f)), k > 1 ? pill(`${fmtN(k)} occurrences`) : null, f.Severity ? pill(f.Severity, sevTone(f.Severity)) : null].filter(Boolean))]);
      return clickable(n, ctx, f);
    };
    const drawPanel = (g) => {
      if (!g) { pvl?.dispose(); pvl = null; phead.replaceChildren(); plist.replaceChildren(el("div", { class: "abb-empty" }, "Select a value to see every place it was found.")); return; }
      phead.replaceChildren(el("div", { class: "abb-v" }, [el("span", { class: "abb-trunc" }, bdi(g.value)), pill(plural(g.places, "place"), "cyan"), g.occurrences > g.places ? pill(plural(g.occurrences, "occurrence")) : null].filter(Boolean)), el("div", { class: "abb-muted" }, "One row per record; click a place for its full record."));
      if (pvl) { pvl.setItems(g.facts); plist.scrollTop = 0; return; }
      pvl = ctx.virtualList(plist, g.facts, placeRow(g), { rowHeight: 64 });
    };

    const draw = () => {
      const rows = ctx.rows.filter(fb.pass);
      groups = groupHits(rows);
      count.textContent = `${fmtN(rows.length)} hits, ${fmtN(groups.length)} distinct values`;
      const flat = groups.filter((g) => !filter || g.value.toLowerCase().includes(filter));
      const top = list.scrollTop;
      if (!flat.length) { vl?.dispose(); vl = null; pvl?.dispose(); pvl = null; phead.replaceChildren(); plist.replaceChildren(); list.replaceChildren(el("div", { class: "abb-empty" }, "No hits.")); return; }
      if (!flat.some((g) => g.key === sel)) { sel = flat[0].key; if (pvl) pvl.dispose(), pvl = null; } // the shown value is always one that is in the list
      const cur = flat.find((g) => g.key === sel);
      const render = (g) => {
        const on = g.key === sel;
        const n = el("div", { class: "abb-hc-head abb-item" + (on ? " on" : ""), tabindex: "0", role: "button", "aria-pressed": String(on) }, [
          el("div", { class: "abb-v" }, [el("span", { class: "abb-trunc" }, bdi(g.value)), pill(g.kind)]),
          el("div", { class: "abb-hc-pills" }, [pill(plural(g.places, "place"), "cyan"), g.occurrences > g.places ? pill(plural(g.occurrences, "occurrence")) : null, el("span", { class: "abb-muted abb-trunc" }, g.facts[0].SubArtifact)].filter(Boolean)),
        ]);
        const pick = () => { if (sel === g.key) return; sel = g.key; vl.refresh(); pvl?.dispose(); pvl = null; drawPanel(g); };
        n.addEventListener("click", pick);
        n.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
        return n;
      };
      if (vl) vl.setItems(flat); else vl = ctx.virtualList(list, flat, render, { rowHeight: 64 });
      list.scrollTop = top;
      drawPanel(cur);
    };
    draw();
    return () => container.replaceChildren();
  },
};
