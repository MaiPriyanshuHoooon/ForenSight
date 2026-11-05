import "./alt-views-batch-c.css";
import { pick, h, clickable, vlist, root } from "./batch-c-util.js";

const SUBS = ["NTFS $MFT (Deleted)", "Recycle Bin", "Trash", "ShellBags", "LNK Files", "JumpList (AutomaticDestinations)", "JumpList (CustomDestinations)", "Recent Items (MRU)", "Recent Files (XBEL)", "File Activity Timeline", "NTFS $UsnJrnl", "macOS FSEvents", "ext4 Journal (Deleted)", "XFS Log (Deleted)", "Btrfs Backup Roots", "Orphaned Leaves (Deleted)", "Btrfs Backup Roots / Orphaned Leaves (Deleted)"];
const PATH = ["full_path", "path", "original_path", "target_path", "file_path", "href", "file_name", "name", "deleted_name"];
const DEL = /Deleted|Recycle|Trash/;

const mk = (name) => ({ name, kids: new Map(), files: [], n: 0, del: 0, sorted: null });

// Builds the folder index once from every path-bearing fact.
function buildTree(rows) {
  const top = mk("");
  for (const f of rows) {
    const F = f.Fields ?? {};
    let p = String(pick(F, PATH));
    if (!p) continue;
    p = p.replace(/^file:\/\//, "").replace(/\\/g, "/");
    try { if (/%[0-9a-f]{2}/i.test(p)) p = decodeURIComponent(p); } catch { /* keep raw */ }
    const del = DEL.test(f.SubArtifact) || F.deleted === true || F.deleted === "true";
    const seg = p.split("/").filter(Boolean);
    if (!seg.length) continue;
    const leaf = seg.pop();
    let node = top; node.n++; if (del) node.del++;
    for (const s of seg) {
      let c = node.kids.get(s); if (!c) node.kids.set(s, c = mk(s));
      node = c; node.n++; if (del) node.del++;
    }
    node.files.push({ name: leaf, f, del });
    node.sorted = null;
  }
  return top;
}
const kidsOf = (node) => (node.sorted ??= [
  ...[...node.kids.values()].sort((a, b) => a.name.localeCompare(b.name)).map((d) => ({ dir: d })),
  ...node.files.slice().sort((a, b) => a.name.localeCompare(b.name)).map((x) => ({ file: x })),
]);

export const view = {
  id: "file-explorer",
  label: "File explorer",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const set = new Set(SUBS);
    const rows = (ctx.allFacts ?? ctx.rows).filter((f) => set.has(f.SubArtifact));
    const top = buildTree(rows);
    r.appendChild(h("div", "bc-bar")).append(h("span", "bc-chip", `${top.n} paths`), h("span", "bc-chip", `${top.del} deleted`));
    const open = new Set([top]);
    let n = top; while (n.kids.size === 1 && !n.files.length) { n = n.kids.values().next().value; open.add(n); }
    const holder = h("div"); r.appendChild(holder);
    const draw = () => {
      const keep = holder.firstChild?.scrollTop;
      holder.textContent = "";
      const flat = [];
      const emit = (node, depth) => { for (const it of kidsOf(node)) { flat.push({ ...it, depth }); if (it.dir && open.has(it.dir)) emit(it.dir, depth + 1); } };
      emit(top, 0);
      const box = vlist(ctx, holder, flat, (it) => {
        const row = h("div", "bc-node bc-mono");
        row.style.paddingLeft = it.depth * 16 + 4 + "px";
        if (it.dir) {
          const d = it.dir;
          row.append(h("span", "bc-tw", open.has(d) ? "▾" : "▸"), h("span", d.del === d.n ? "bc-del" : "", d.name + "/"), h("span", "bc-muted", ` ${d.n}${d.del ? " · " + d.del + " deleted" : ""}`));
          row.addEventListener("click", () => { open.has(d) ? open.delete(d) : open.add(d); draw(); });
          row.tabIndex = 0; row.setAttribute("role", "button");
          row.addEventListener("keydown", (e) => { if (e.key === "Enter") row.click(); });
          return row;
        }
        row.append(h("span", "bc-tw", ""), h("span", it.file.del ? "bc-del" : "", it.file.name));
        if (it.file.del) row.appendChild(h("span", "bc-tag rose", "deleted"));
        return clickable(row, ctx, it.file.f);
      }, "bc-tree", 22);
      if (keep && box) box.scrollTop = keep;
    };
    draw();
    return () => r.remove();
  },
};
