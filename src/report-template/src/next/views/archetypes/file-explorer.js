// File explorer: the folder tree the paths describe, with the items of the chosen folder beside it.
import { el, icon, chip, pickChip, fmtBytes } from "../ui.js";
import { typeOf, typeCounts } from "../../../modules/file-types.js";
import { opener, card } from "../kit.js";
import { fmtInstant, fmtN, highlight } from "../../../modules/dom.js";

const PATH_KEYS = ["reconstructed_path", "path", "original_path", "target_path", "file_path"];
const TIME_KEYS = ["deletion_time_utc", "content_modified_utc", "last_updated_utc", "modified_utc", "last_event_utc", "created_utc", "start_utc"];
const pathKeyOf = (facts) => PATH_KEYS.find((k) => facts.filter((f) => typeof f.Fields?.[k] === "string" && f.Fields[k].length > 1).length >= facts.length * 0.5);
export function viable(facts) {
  const k = pathKeyOf(facts); if (!k || facts.length < 12) return false;
  const dirs = new Set(); let deep = 0;
  for (const f of facts) { const p = f.Fields[k]; if (typeof p !== "string") continue; const d = p.split(/[\\/]/).filter(Boolean); dirs.add(d.slice(0, -1).join("/")); if (d.length > 3) deep++; }
  return dirs.size >= 5 && deep >= facts.length * 0.3;
}

export function mount(host, app, ctx) {
  const open = opener(app);
  const pk = pathKeyOf(ctx.facts);
  const rooted = ctx.facts.some((f) => String(f.Fields[pk] ?? "").startsWith("/"));
  const root = { name: rooted ? "/" : "Volume root", path: "", kids: new Map(), items: [], total: 0 };
  const SEP = !rooted && ctx.facts.some((f) => String(f.Fields[pk] ?? "").includes("\\")) ? "\\" : "/"; // folder paths keep the separator of the source
  const tk = TIME_KEYS.find((k) => ctx.facts.some((f) => f.Fields[k]));
  const items = [];
  for (const f of ctx.facts) {
    const p = f.Fields[pk]; if (typeof p !== "string" || !p) continue;
    const parts = p.split(/[\\/]/).filter(Boolean); const name = parts.pop() ?? p; let n = root;
    for (const s of parts) { if (!n.kids.has(s)) n.kids.set(s, { name: s, path: n.path ? n.path + SEP + s : rooted ? `/${s}` : s, kids: new Map(), items: [], total: 0, parent: n }); n = n.kids.get(s); }
    const it = { f, name, type: typeOf(name), node: n, dir: f.Fields.item_type === "Directory" || f.Fields.is_directory === "true" || f.Fields.is_directory === true, flag: flagOf(f), t: tk ? f.Fields[tk] : null, size: f.Fields.file_size ?? f.Fields.size_bytes };
    n.items.push(it); items.push(it);
  }
  function flagOf(f) { const x = f.Fields; return x.risk_indicator || (x.created_then_deleted ? "Created then deleted" : null) || (String(x.liveness ?? "").startsWith("Provably") ? "Indexed file not on disk" : null) || (x.deletion_time_utc ? "Deleted" : null); }
  const tally = (n) => { n.total = n.items.length; for (const k of n.kids.values()) { tally(k); n.total += k.total; } }; tally(root);
  const st = { sel: root, sub: true, types: new Set(), flagged: false, q: "", open: new Set([root]), more: 300 };
  // open down the first branching path so the tree is not a closed root
  let n0 = root; while (n0.kids.size === 1 && !n0.items.length) { st.open.add(n0); n0 = [...n0.kids.values()][0]; } st.open.add(n0); st.sel = n0;

  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search", "aria-label": "Search names" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); st.more = 300; drawList(); });
  const nFlag = items.filter((i) => i.flag).length;
  // file-type groups with counts; folders are their own group
  const FOLDERS = "Folders", nDir = items.filter((i) => i.dir).length;
  for (const i of items) if (i.dir) i.type = FOLDERS;
  const groups = [...(nDir ? [[FOLDERS, nDir]] : []), ...typeCounts(items.filter((i) => !i.dir).map((i) => i.name))];
  const types = groups.length > 1 ? el("div", { class: "vw-types no-print", role: "group", "aria-label": "File Type" }, [el("span", { class: "k" }, "File Type"), ...groups.map(([t, n]) => pickChip(t, st.types, t, () => { st.more = 300; drawList(); }, fmtN(n)))]) : null;
  host.appendChild(el("div", { class: "av-bar" }, [nFlag ? chip("Flagged Only", false, (on) => { st.flagged = on; st.more = 300; drawList(); }, nFlag) : null, chip("Include Subfolders", true, (on) => { st.sub = on; st.more = 300; drawList(); }), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])]));
  if (types) host.appendChild(types);
  const tree = el("div", { class: "l", role: "tree", "aria-label": "Folders" }), list = el("div", { class: "r" });
  const stage = el("div", { class: "av-stage av-split" }, [tree, list]);
  host.appendChild(stage);

  function drawTree() {
    const out = [];
    const walk = (n, d) => {
      const kids = [...n.kids.values()].sort((a, b) => b.total - a.total);
      const isOpen = st.open.has(n);
      const tw = el("button", { type: "button", class: "tw", style: `width:20px;height:20px;display:grid;place-items:center;color:var(--label-3);${kids.length ? "" : "visibility:hidden"}`, "aria-label": isOpen ? "Collapse" : "Expand" }, [icon(isOpen ? "chevD" : "chevR", 12)]);
      tw.addEventListener("click", (e) => { e.stopPropagation(); isOpen ? st.open.delete(n) : st.open.add(n); drawTree(); });
      const row = el("div", { class: `av-row ${st.sel === n ? "sel" : ""}`, style: `padding-left:${6 + d * 14}px`, role: "treeitem", tabindex: "0", title: n.path || "/" }, [tw, icon("folder", 14), el("span", { class: "grow" }, n.name), el("span", { class: "n" }, fmtN(n.total))]);
      const pick = () => { st.sel = n; st.open.add(n); st.more = 300; drawTree(); drawList(); };
      row.addEventListener("click", pick); row.addEventListener("keydown", (e) => e.key === "Enter" && pick());
      out.push(row);
      if (isOpen) kids.slice(0, 200).forEach((k) => walk(k, d + 1));
    };
    walk(root, 0);
    tree.replaceChildren(...out);
  }
  const gather = (n, acc) => { for (const x of n.items) acc.push(x); for (const k of n.kids.values()) gather(k, acc); return acc; };
  function drawList() {
    let rows = st.sub ? gather(st.sel, []) : st.sel.items.slice();
    rows = rows.filter((i) => (!st.flagged || i.flag) && (!st.q || i.name.toLowerCase().includes(st.q)) && (!st.types.size || st.types.has(i.type)));
    if (tk) rows.sort((a, b) => (b.t ?? "").localeCompare(a.t ?? ""));
    const crumbs = []; for (let n = st.sel; n; n = n.parent) crumbs.unshift(n);
    const head = el("div", { class: "av-bar", style: "margin-bottom:8px" }, [el("div", { style: "display:flex;flex-wrap:wrap;align-items:center;gap:2px" }, crumbs.flatMap((n, i) => [i ? icon("chevR", 12) : null, el("button", { type: "button", class: "vw-btn ghost", style: "height:26px", onClick: () => { st.sel = n; st.open.add(n); drawTree(); drawList(); } }, n.name)])), el("span", { class: "grow" }), el("span", { class: "vw-status" }, `${fmtN(rows.length)} items`)]);
    const terms = st.q ? [st.q] : [];
    const body = rows.slice(0, st.more).map((i) => {
      const sub = i.f.Fields.event_flags_decoded ?? i.f.Fields.kind ?? (st.sub && i.node !== st.sel ? i.node.path : "");
      const row = el("div", { class: "av-row", role: "button", tabindex: "0", style: "min-height:46px" }, [icon(i.dir ? "folder" : "file", 16), el("div", { class: "grow" }, [el("div", { style: "font-weight:560;overflow:hidden;text-overflow:ellipsis" }, highlight(i.name, terms, [], [])), el("div", { class: "sub", style: "overflow:hidden;text-overflow:ellipsis" }, String(sub))]), i.flag ? el("span", { class: "vw-flag" }, i.flag) : null, i.size != null && i.size !== "" ? el("span", { class: "n" }, fmtBytes(i.size) ?? "") : null, i.t ? el("span", { class: "n" }, fmtInstant(i.t).slice(0, 16)) : null]);
      const go = () => open(i.f, rows.map((r) => r.f), { title: i.name, subtitle: i.node.path || "/" });
      row.addEventListener("click", go); row.addEventListener("keydown", (e) => e.key === "Enter" && go());
      return row;
    });
    list.replaceChildren(head, ...body);
    if (!rows.length) list.appendChild(el("div", { class: "av-empty" }, "No items match these filters."));
    if (rows.length > st.more) list.appendChild(el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.more += 400; drawList(); } }, `Show more (${fmtN(rows.length - st.more)} left)`));
  }
  drawTree(); drawList();
  return { destroy() {} };
}
