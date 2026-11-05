// Reader: list of notes/documents on the left, full text on the right with analyzer hits highlighted.
import { el, val, tsShort, pill, search, highlight } from "./alt-views-batch-b-util.js";

const BODY_CAP = 200000;
const base = (p) => p.split(/[\\/]/).filter(Boolean).pop() || p;

// Item shape per sub-artifact family; unknown families fall back to a key/value dump so nothing is hidden.
export function toItem(f) {
  const path = val(f, "path", "file_path", "source_path");
  const title = val(f, "title", "name", "file_name", "entry_name") || (path ? base(path) : "(untitled)");
  const folder = val(f, "folder", "directory", "container", "archive_path", "account") || (path ? path.slice(0, Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"))) : "") || "(no folder)";
  let body = val(f, "body", "text_content", "text", "preview");
  if (!body) body = Object.entries(f.Fields || {}).filter(([, v]) => v != null && v !== "").map(([k, v]) => `${k}: ${v}`).join("\n");
  return {
    fact: f, title, folder, body, path,
    deleted: val(f, "deleted") === "true" || /deleted|recovered|carved/i.test(f.SubArtifact + " " + val(f, "record_type", "status")),
    locked: val(f, "locked") === "true",
    when: val(f, "modified_utc", "created_utc", "modified", "last_modified_utc"),
    id: val(f, "record_id"),
  };
}

export const view = {
  id: "reader",
  label: "Reader",
  subArtifacts: ["Notes", "Document Content", "Recovered Documents", "Archive Contents"],
  render(container, ctx) {
    // Hit terms per source file/record, from analyzer facts that point at this sub-artifact.
    const hits = new Map();
    for (const h of ctx.allFacts || []) {
      if (val(h, "sourceSubArtifact") !== ctx.subArtifact) continue;
      const term = val(h, "matchedValue", "address");
      if (!term) continue;
      for (const k of [val(h, "path"), val(h, "record_id")]) {
        if (!k) continue;
        if (!hits.has(k)) hits.set(k, new Set());
        hits.get(k).add(term);
      }
    }
    const items = ctx.rows.map(toItem).sort((a, b) => a.folder.localeCompare(b.folder) || a.title.localeCompare(b.title));
    const root = el("div", "abb");
    const grid = el("div", "abb-rd");
    const list = el("div", "abb-rd-list");
    const pane = el("div", "abb-rd-pane");
    const bar = el("div", "abb-bar");
    let filter = "";
    let sel = null;
    bar.append(search(ctx, (q) => { filter = q; drawList(); }, "Filter by title or folder"));
    const left = el("div");
    left.style.cssText = "display:flex;flex-direction:column;min-height:0;border-right:1px solid var(--color-border-rest)";
    list.style.borderRight = "0";
    list.style.flex = "1";
    left.append(bar, list);
    grid.append(left, pane);
    root.append(grid);
    container.replaceChildren(root);

    const drawList = () => {
      const shown = items.filter((i) => !filter || (i.title + " " + i.folder).toLowerCase().includes(filter));
      const flat = [];
      let last = null;
      for (const i of shown) { if (i.folder !== last) { flat.push({ header: i.folder }); last = i.folder; } flat.push(i); }
      list.replaceChildren();
      if (!flat.length) { list.append(el("div", "abb-empty", "Nothing to read.")); return; }
      ctx.virtualList(list, flat, (it) => {
        if (it.header != null) return el("div", "abb-rd-folder abb-trunc", it.header);
        const n = el("div", "abb-rd-item abb-item" + (it.deleted ? " deleted" : ""));
        n.tabIndex = 0;
        n.setAttribute("role", "button");
        n.setAttribute("aria-selected", String(it === sel));
        const t = el("div", "abb-rd-t abb-trunc", it.title);
        const m = el("div", "abb-muted abb-trunc");
        if (it.locked) m.append(pill("locked", "amber"), " ");
        if (it.deleted) m.append(pill("deleted", "rose"), " ");
        if (hits.has(it.path) || hits.has(it.id)) m.append(pill("hits", "amber"), " ");
        m.append(tsShort(it.when));
        n.append(t, m);
        const pick = () => { sel = it; drawList(); drawPane(); };
        n.addEventListener("click", pick);
        n.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(); });
        return n;
      }, { rowHeight: 44 });
    };

    const drawPane = () => {
      pane.replaceChildren();
      if (!sel) { pane.append(el("div", "abb-empty", "Select an item.")); return; }
      const h = el("h3", "", sel.title);
      const meta = el("div", "abb-muted", [sel.folder, tsShort(sel.when)].filter(Boolean).join("  |  "));
      const open = el("button", "abb-btn", "Open record");
      open.addEventListener("click", () => ctx.openRecord(sel.fact));
      const terms = [...(hits.get(sel.path) || []), ...(hits.get(sel.id) || [])];
      const body = el("div", "abb-rd-body");
      const text = sel.body.length > BODY_CAP ? sel.body.slice(0, BODY_CAP) : sel.body;
      highlight(body, text, terms);
      pane.append(h, meta, open);
      if (terms.length) pane.append(el("div", "abb-muted", `${terms.length} analyzer hit value(s) highlighted.`));
      pane.append(body);
      if (sel.body.length > BODY_CAP) pane.append(el("div", "abb-muted", `Showing the first ${BODY_CAP} of ${sel.body.length} characters; open the record for the rest.`));
      if (!sel.body) body.textContent = "(no text recorded)";
    };
    sel = items[0] || null;
    drawList();
    drawPane();
    return () => container.replaceChildren();
  },
};
