// Hits in context: matches grouped by the file they came from, each shown inside its own surrounding text.
import { el, icon, chip, sevPill, isScored } from "../ui.js";
import { opener, card, basename, dirname } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";

export const viable = (facts) => facts.length >= 5 && facts.some((f) => f.Fields?.contextSnippet != null);
const ENT = (f) => f.Fields.entityType ?? f.Fields.listName ?? f.Fields.matchKind ?? "Match";

export function mount(host, app, ctx) {
  const open = opener(app);
  const groups = new Map();
  for (const f of ctx.facts) { const x = f.Fields, ps = [x.path, ...String(x.alsoFoundAt ?? "").split("; ")].filter(Boolean); if (!ps.length) ps.push(`(${x.sourceSubArtifact ?? "no file"})`); for (const k of new Set(ps)) { if (!groups.has(k)) groups.set(k, { key: k, hits: [], bySev: 0 }); const g = groups.get(k); g.hits.push(f); if (isScored(f) && f.Severity !== "Low") g.bySev++; } }   // a value hit appears under every file it was seen in
  const st = { kind: new Set(), ent: new Set(), valid: false, q: "", sel: null, more: 80, gmore: 150 };
  const ents = new Map(); ctx.facts.forEach((f) => ents.set(ENT(f), (ents.get(ENT(f)) ?? 0) + 1));
  const nValid = ctx.facts.filter((f) => f.Fields.checksumValid === "True" || f.Fields.checksumValid === true).length;
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search files and matched text", "aria-label": "Search hits" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); st.more = 80; st.gmore = 150; draw(); });
  host.appendChild(el("div", { class: "av-bar" }, [...[...ents].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([e, n]) => chip(e, false, (on) => { on ? st.ent.add(e) : st.ent.delete(e); st.more = 80; draw(); }, n)), nValid ? chip("Checksum verified only", false, (on) => { st.valid = on; draw(); }, nValid) : null, el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])].filter(Boolean)));
  const rail = el("div", { class: "l" }), main = el("div", { class: "r" });
  host.appendChild(el("div", { class: "av-stage av-split" }, [rail, main]));
  const pass = (f) => (!st.ent.size || st.ent.has(ENT(f))) && (!st.valid || f.Fields.checksumValid === "True" || f.Fields.checksumValid === true) && (!st.q || `${f.Fields.matchedValue} ${f.Fields.contextSnippet} ${f.Fields.path}`.toLowerCase().includes(st.q));
  function draw() {
    const gs = [...groups.values()].map((g) => ({ ...g, list: g.hits.filter(pass) })).filter((g) => g.list.length).sort((a, b) => b.bySev - a.bySev || b.list.length - a.list.length);
    if (!gs.find((g) => g.key === st.sel)) st.sel = gs[0]?.key ?? null;
    rail.replaceChildren(...[el("div", { class: "av-meta", style: "padding:4px 8px 8px" }, `${fmtN(gs.length)} sources, ${fmtN(gs.reduce((n, g) => n + g.list.length, 0))} hits`), ...gs.slice(0, st.gmore).map((g) => {
      const row = el("button", { type: "button", class: `av-row ${g.key === st.sel ? "sel" : ""}`, style: "flex-direction:column;align-items:stretch;gap:2px" }, [el("div", { style: "display:flex;gap:8px" }, [icon("file", 14), el("span", { class: "grow", style: "font-weight:560" }, g.key.startsWith("(") ? g.key : basename(g.key)), el("span", { class: "n" }, fmtN(g.list.length))]), el("div", { class: "sub", style: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-left:22px" }, g.key.startsWith("(") ? "Not tied to a file" : dirname(g.key))]);
      row.addEventListener("click", () => { st.sel = g.key; st.more = 80; st.kind.clear(); draw(); }); return row;
    }), gs.length > st.gmore ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.gmore += 200; draw(); } }, "Show more sources") : null].filter(Boolean));
    const g = gs.find((x) => x.key === st.sel);
    if (!g) { main.replaceChildren(el("div", { class: "av-empty" }, "No hit matches these filters.")); return; }
    const kinds = new Map(); g.list.forEach((f) => kinds.set(ENT(f), (kinds.get(ENT(f)) ?? 0) + 1));
    const shownList = st.kind.size ? g.list.filter((f) => st.kind.has(ENT(f))) : g.list; // in-card filter: kinds within this source
    main.replaceChildren(...[el("h3", { class: "av-title" }, g.key.startsWith("(") ? g.key : basename(g.key)), el("div", { class: "av-meta", style: "margin-bottom:12px;overflow-wrap:anywhere" }, g.key.startsWith("(") ? "" : g.key), el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px" }, [...kinds].map(([k, n]) => chip(k, st.kind.has(k), (on) => { on ? st.kind.add(k) : st.kind.delete(k); st.more = 80; draw(); }, n))),
      ...shownList.slice(0, st.more).map((f) => {
        const x = f.Fields, v = String(x.matchedValue ?? ""), snip = String(x.contextSnippet ?? "");
        const verified = x.checksumValid === "True" || x.checksumValid === true;
        const card = el("button", { type: "button", style: "display:block;width:100%;text-align:left;padding:12px 14px;margin-bottom:8px;border-radius:var(--r-row);background:var(--fill-2);box-shadow:0 0 0 1px var(--hairline) inset" }, [
          el("div", { style: "display:flex;gap:8px;align-items:center;margin-bottom:6px;flex-wrap:wrap" }, [isScored(f) ? sevPill(f) : null, el("b", {}, ENT(f)), verified ? el("span", { class: "vw-flag" }, "Checksum verified") : null, x.confidenceTier ? el("span", { class: "vw-flag" }, x.confidenceTier) : null, el("span", { class: "av-meta", style: "margin-left:auto" }, x.fieldName ?? "")]),
          el("div", { class: "av-mono", style: "color:var(--label-2);line-height:1.55;overflow-wrap:anywhere;white-space:pre-wrap" }, highlight(snip.slice(0, 400), v ? [v.toLowerCase()] : [], [], []))]);
        card.addEventListener("click", () => open(f, shownList, { title: v.slice(0, 80) || ENT(f), subtitle: g.key }));
        return card;
      }), shownList.length > st.more ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.more += 120; draw(); } }, `Show more (${fmtN(shownList.length - st.more)} left)`) : null].filter(Boolean));
  }
  draw();
  return { destroy() {} };
}
