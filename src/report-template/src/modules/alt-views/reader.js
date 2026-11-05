// Reader: list of notes/documents on the left, full text on the right with analyzer hits highlighted.
import { el, val, fmtV, pill, bdi, mark, search, facets, fieldLabelFor, fieldValueFor } from "./util.js";

const BODY_CAP = 200000;
const base = (p) => p.split(/[\\/]/).filter(Boolean).pop() || p;

// Item shape per sub-artifact family; a row with no text shows its populated fields under their plain-language labels so nothing is hidden.
export function toItem(f) {
  const path = val(f, "path", "file_path", "source_path");
  const title = val(f, "title", "name", "file_name", "entry_name") || (path ? base(path) : "(untitled)");
  const folder = val(f, "folder", "directory", "container", "archive_path", "account") || (path ? path.slice(0, Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"))) : "") || "(no folder)";
  let body = val(f, "body", "text_content", "text", "preview");
  if (!body) body = Object.entries(f.Fields || {}).filter(([, v]) => v != null && v !== "").map(([k, v]) => `${fieldLabelFor(k)}: ${fmtV(fieldValueFor(k, v))}`).join("\n");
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
    for (const h of ctx.allFacts) {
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
    const root = el("div", { class: "abb" });
    const grid = el("div", { class: "abb-rd" });
    const list = el("div", { class: "abb-rd-list" });
    const pane = el("div", { class: "abb-rd-pane" });
    const bar = el("div", { class: "abb-bar" });
    let filter = "";
    let sel = null;
    bar.append(search((q) => { filter = q; drawList(); }, "Filter by title or folder"));
    const fb = facets(items, [["Folder", (i) => i.folder], ["State", (i) => (i.deleted ? "deleted or recovered" : "")]], () => drawList());
    const left = el("div", { class: "abb-rd-left" });
    left.append(bar, ...(fb.node ? [fb.node] : []), list);
    grid.append(left, pane);
    root.append(grid);
    container.replaceChildren(root);

    const drawList = () => {
      const shown = items.filter((i) => fb.pass(i) && (!filter || (i.title + " " + i.folder).toLowerCase().includes(filter)));
      const flat = [];
      let last = null;
      for (const i of shown) { if (i.folder !== last) { flat.push({ header: i.folder }); last = i.folder; } flat.push(i); }
      list.replaceChildren();
      if (!flat.length) { list.append(el("div", { class: "abb-empty" }, "Nothing to read.")); return; }
      ctx.virtualList(list, flat, (it) => {
        if (it.header != null) return el("div", { class: "abb-rd-folder abb-trunc" }, bdi(it.header));
        const m = el("div", { class: "abb-muted abb-trunc" });
        if (it.locked) m.append(pill("locked", "slate"), " ");
        if (it.deleted) m.append(pill("deleted", "violet"), " ");
        if (hits.has(it.path) || hits.has(it.id)) m.append(pill("hits", "cyan"), " ");
        m.append(fmtV(it.when));
        const n = el("div", { class: "abb-rd-item abb-item" + (it.deleted ? " deleted" : ""), tabindex: "0", role: "button", "aria-selected": String(it === sel) }, [el("div", { class: "abb-rd-t abb-trunc" }, bdi(it.title)), m]);
        const choose = () => { sel = it; drawList(); drawPane(); };
        n.addEventListener("click", choose);
        n.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choose(); } });
        return n;
      }, { rowHeight: 44 });
    };

    const drawPane = () => {
      pane.replaceChildren();
      if (!sel) { pane.append(el("div", { class: "abb-empty" }, "Select an item.")); return; }
      const open = el("button", { class: "abb-btn" }, "Open record");
      open.addEventListener("click", () => ctx.openRecord(sel.fact));
      const terms = [...(hits.get(sel.path) || []), ...(hits.get(sel.id) || [])];
      const body = el("div", { class: "abb-rd-body" });
      if (sel.body) mark(body, sel.body.length > BODY_CAP ? sel.body.slice(0, BODY_CAP) : sel.body, terms); else body.textContent = "(no text recorded)";
      pane.append(el("h3", {}, bdi(sel.title)), el("div", { class: "abb-muted" }, [bdi(sel.folder), sel.when ? "  |  " + fmtV(sel.when) : ""]), open);
      if (terms.length) pane.append(el("div", { class: "abb-muted" }, `${terms.length} analyzer hit value(s) highlighted.`));
      pane.append(body);
      if (sel.body.length > BODY_CAP) pane.append(el("div", { class: "abb-muted" }, `Showing the first ${BODY_CAP} of ${sel.body.length} characters; open the record for the rest.`));
    };
    sel = items[0] || null;
    drawList();
    drawPane();
    return () => container.replaceChildren();
  },
};
