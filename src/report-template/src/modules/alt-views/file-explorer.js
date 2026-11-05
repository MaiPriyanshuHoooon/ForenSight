import { hiddenChip, el, bdi, clickable, vlist, famChips, facets } from "./util.js";

const SUBS = ["NTFS $MFT (Deleted)", "Recycle Bin", "Trash", "ShellBags", "LNK Files", "JumpList (AutomaticDestinations)", "JumpList (CustomDestinations)", "Recent Items (MRU)", "Recent Files (XBEL)", "File Activity Timeline", "NTFS $UsnJrnl", "macOS FSEvents", "ext4 Journal (Deleted)", "XFS Log (Deleted)", "Btrfs Backup Roots / Orphaned Leaves (Deleted)"];
const PATH = ["full_path", "path", "original_path", "target_path", "file_path", "resolved_path", "href", "file_name", "name", "deleted_name"];
const DEL = /Deleted|Recycle|Trash/;

const mk = (name) => ({ name, kids: new Map(), files: [], n: 0, del: 0, sorted: null });

// Builds the folder index once from every path-bearing fact; only URI-shaped values (file:// or an href) are percent-decoded.
export function buildTree(rows) {
  const top = mk("");
  for (const f of rows) {
    const F = f.Fields ?? {};
    const key = PATH.find((k) => F[k] != null && F[k] !== "" && F[k] !== "None");
    if (!key) continue;
    let p = String(F[key]);
    const uri = key === "href" || p.startsWith("file://");
    p = p.replace(/^file:\/\//, "").replace(/\\/g, "/");
    if (uri) try { p = decodeURIComponent(p); } catch { /* keep raw */ }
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
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family(SUBS);
    const stat = el("div", { class: "bc-bar" });
    const fb = facets(fam.rows, [["Source", (f) => f.SubArtifact]], () => rebuild());
    const holder = el("div");
    r.append(stat, ...(fb.node ? [fb.node] : []), holder);
    let top = null;
    const open = new Set();
    const rebuild = () => {
      const rows = fam.rows.filter(fb.pass);
      top = buildTree(rows);
      open.clear(); open.add(top);
      let n = top; while (n.kids.size === 1 && !n.files.length) { n = n.kids.values().next().value; open.add(n); }
      stat.replaceChildren(el("span", { class: "bc-chip" }, `${top.n} paths`), el("span", { class: "bc-chip" }, `${top.del} deleted`), ...[hiddenChip(rows.length - top.n, "no path", "bc-chip")].filter(Boolean), ...famChips(fam, "bc-chip"));
      draw();
    };
    const draw = () => {
      const keep = holder.firstChild?.scrollTop;
      holder.replaceChildren();
      const flat = [], stack = kidsOf(top).slice().reverse().map((it) => [it, 0]);
      while (stack.length) {
        const [it, depth] = stack.pop();
        flat.push({ ...it, depth });
        if (it.dir && open.has(it.dir)) { const ks = kidsOf(it.dir); for (let i = ks.length - 1; i >= 0; i--) stack.push([ks[i], depth + 1]); }
      }
      const box = vlist(ctx, holder, flat, (it) => {
        const row = el("div", { class: "bc-node bc-mono" });
        row.style.paddingLeft = it.depth * 16 + 4 + "px";
        if (it.dir) {
          const d = it.dir, toggle = () => { open.has(d) ? open.delete(d) : open.add(d); draw(); };
          row.append(el("span", { class: "bc-tw" }, open.has(d) ? "▾" : "▸"), bdi(d.name + "/", d.del === d.n ? "bc-del" : ""), el("span", { class: "bc-muted" }, ` ${d.n}${d.del ? " · " + d.del + " deleted" : ""}`));
          row.addEventListener("click", toggle);
          row.tabIndex = 0; row.setAttribute("role", "button");
          row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
          return row;
        }
        row.append(el("span", { class: "bc-tw" }), bdi(it.file.name, it.file.del ? "bc-del" : ""));
        if (it.file.del) row.append(el("span", { class: "bc-tag" }, "deleted"));
        return clickable(row, ctx, it.file.f);
      }, "bc-tree", 22);
      if (keep && box) box.scrollTop = keep;
    };
    rebuild();
    return () => r.remove();
  },
};
