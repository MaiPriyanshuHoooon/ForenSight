// Process tree: who started whom, rooted at launchd; folds identical siblings; filters by owner, non-OS, flagged.
import { el, icon, seg, chip, sevPill, isScored, tipBind, tipLine } from "../ui.js";
import { opener, basename, card } from "../kit.js";
import { fmtInstant } from "../../../modules/dom.js";

const OS_PATH = /^(\/System\/|\/usr\/(libexec|sbin|bin|lib)\/|\/sbin\/|\/bin\/|\/Library\/Apple\/|\/Library\/Developer\/CommandLineTools\/|\/private\/var\/db\/)/;
const FOLD_MIN = 5;

export function viable(facts) { return facts.some((f) => f.Fields?.ppid != null && f.Fields?.pid != null) && facts.length > 8; }

export function mount(host, app, ctx) {
  const open = opener(app);
  const nodes = new Map(), kids = new Map();
  for (const f of ctx.facts) {
    const x = f.Fields; if (x.pid == null) continue;
    nodes.set(String(x.pid), { f, pid: String(x.pid), ppid: String(x.ppid ?? ""), name: basename((x.image ?? x.cmdline ?? "").split(" ")[0]) || `pid ${x.pid}`, user: x.user ?? "", image: x.image ?? "", cmd: x.cmdline ?? "" });
  }
  const roots = [];
  for (const n of nodes.values()) { if (n.ppid !== n.pid && nodes.has(n.ppid)) { if (!kids.has(n.ppid)) kids.set(n.ppid, []); kids.get(n.ppid).push(n); } else roots.push(n); }
  for (const l of kids.values()) l.sort((a, b) => Number(a.pid) - Number(b.pid));
  const expanded = new Set(); const selected = { pid: null };
  const walkOpen = (n, d) => { if (d < 2 && kids.has(n.pid)) { expanded.add(n.pid); kids.get(n.pid).forEach((c) => walkOpen(c, d + 1)); } };
  roots.forEach((r) => walkOpen(r, 0));
  const flagged = (n) => !!n.f.Fields.finding_refs || isScored(n.f);
  const nonOs = (n) => !OS_PATH.test(n.image || n.cmd);
  const users = new Map(); nodes.forEach((n) => users.set(n.user, (users.get(n.user) ?? 0) + 1));
  const human = (n) => n.user && n.user !== "root" && !n.user.startsWith("_");
  const state = { who: "all", nonOs: false, flagged: false, q: "" };
  const nHuman = [...nodes.values()].filter(human).length, nRoot = users.get("root") ?? 0;

  const who = seg([{ key: "all", label: "Everyone", n: nodes.size }, { key: "human", label: "People", n: nHuman }, { key: "root", label: "root", n: nRoot }], "all", (k) => { state.who = k; draw(); }, "Owner");
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search name, command or pid", "aria-label": "Search processes" });
  q.addEventListener("input", () => { state.q = q.value.trim().toLowerCase(); draw(); });
  const nFlag = [...nodes.values()].filter(flagged).length;
  host.appendChild(el("div", { class: "av-bar" }, [who.node, chip("Only non-OS", false, (on) => { state.nonOs = on; draw(); }), chip("Flagged", false, (on) => { state.flagged = on; draw(); }, nFlag), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])]));

  const wrap = el("div", { class: "pt-wrap", role: "tree", "aria-label": "Process tree" });
  const status = el("div", { class: "vw-foot" }, [el("span", {}, ""), el("span", {}, "Click a row for its parent chain and every field")]);
  const c = card({ title: "Process tree", sub: "Rooted at the first process. Left edge: a finding refers to this process. Click an arrow to open a branch." });
  c.body.append(wrap, status);
  host.appendChild(c.card);

  const filtering = () => state.who !== "all" || state.nonOs || state.flagged || state.q;
  const matches = (n) => (state.who === "all" || (state.who === "human" ? human(n) : n.user === "root"))
    && (!state.nonOs || nonOs(n)) && (!state.flagged || flagged(n))
    && (!state.q || `${n.name} ${n.cmd} ${n.pid} ${n.user}`.toLowerCase().includes(state.q));
  function draw() {
    let keep = null;
    if (filtering()) {
      keep = new Set();
      for (const n of nodes.values()) if (matches(n)) { let p = n; while (p && !keep.has(p.pid)) { keep.add(p.pid); p = nodes.get(p.ppid); if (p && p.pid === n.pid) break; } }
    }
    const rows = [];
    const visit = (n, depth, last) => {
      if (keep && !keep.has(n.pid)) return;
      const list = (kids.get(n.pid) ?? []).filter((k) => !keep || keep.has(k.pid));
      const open = keep ? true : expanded.has(n.pid);
      rows.push({ n, depth, hasKids: list.length > 0, open });
      if (!open) return;
      const groups = new Map();
      for (const k of list) { const key = `${k.name}|${k.cmd.split(" ").slice(1).join(" ").slice(0, 40)}`; if (!groups.has(key)) groups.set(key, []); groups.get(key).push(k); }
      const done = new Set();
      for (const k of list) {
        const key = `${k.name}|${k.cmd.split(" ").slice(1).join(" ").slice(0, 40)}`, g = groups.get(key);
        const foldable = !keep && g.length >= FOLD_MIN && !g.some((x) => kids.has(x.pid) || flagged(x));
        if (foldable) {
          if (done.has(key)) continue; done.add(key);
          const fid = `fold:${n.pid}:${key}`;
          rows.push({ fold: g, fid, depth: depth + 1, open: expanded.has(fid) });
          if (expanded.has(fid)) g.forEach((x) => visit(x, depth + 2));
        } else visit(k, depth + 1);
      }
    };
    roots.filter((r) => !keep || keep.has(r.pid)).forEach((r) => visit(r, 0));
    wrap.replaceChildren(...rows.map(rowNode));
    if (!rows.length) wrap.appendChild(el("div", { class: "av-empty" }, "No process matches these filters."));
    status.firstChild.textContent = `${rows.filter((r) => r.n).length.toLocaleString("en-US")} of ${nodes.size.toLocaleString("en-US")} processes shown`;
  }
  function rowNode(r) {
    const pad = 8 + r.depth * 22;
    if (r.fold) {
      const row = el("div", { class: "pt-row", style: `padding-left:${pad}px`, role: "treeitem", tabindex: "0" }, [el("span", { class: "tw" }, [icon(r.open ? "chevD" : "chevR", 13)]), el("span", { class: "pt-fold" }, `${r.fold.length} × ${r.fold[0].name}`), el("span", { class: "cmd" }, r.open ? "identical siblings, listed below" : "identical siblings folded, click to list")]);
      const t = () => { expanded.has(r.fid) ? expanded.delete(r.fid) : expanded.add(r.fid); draw(); };
      row.addEventListener("click", t); row.addEventListener("keydown", (e) => { if (e.key === "Enter") t(); });
      return row;
    }
    const n = r.n, x = n.f.Fields;
    const tw = el("button", { type: "button", class: "tw", "aria-label": r.open ? "Collapse" : "Expand", style: r.hasKids ? "" : "visibility:hidden" }, [icon(r.open ? "chevD" : "chevR", 13)]);
    tw.addEventListener("click", (e) => { e.stopPropagation(); expanded.has(n.pid) ? expanded.delete(n.pid) : expanded.add(n.pid); draw(); });
    const pills = [];
    if (x.is_path_verified === "unverified") pills.push(el("span", { class: "vw-flag" }, "Unverified path"));
    if (isScored(n.f)) pills.push(sevPill(n.f));
    const row = el("div", { class: `pt-row ${selected.pid === n.pid ? "sel" : ""} ${flagged(n) ? "flagged" : ""}`, style: `padding-left:${pad}px`, role: "treeitem", tabindex: "0", "aria-expanded": r.hasKids ? String(r.open) : null },
      [...Array.from({ length: r.depth }, (_, k) => el("span", { class: "guide", style: `left:${8 + k * 22 + 10}px` })), tw, el("span", { class: "nm" }, n.name), el("span", { class: "pid" }, n.pid), el("span", { class: "cmd" }, n.cmd === n.image ? n.image : n.cmd), ...pills, el("span", { class: "pid" }, n.user)]);
    tipBind(row, () => [el("div", { class: "tt" }, n.name), tipLine("Process ID", n.pid), tipLine("Owner", n.user), tipLine("Started", fmtInstant(x.start_time_utc) ?? "unknown"), tipLine("Image", n.image)]);
    const go = () => { selected.pid = n.pid; open(n.f, ctx.facts, { title: n.name, subtitle: `Process ${n.pid}, owner ${n.user}`, extra: () => chain(n) }); draw(); };
    row.addEventListener("click", go); row.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    return row;
  }
  function chain(n) {
    const path = []; let p = n; const seen = new Set();
    while (p && !seen.has(p.pid)) { seen.add(p.pid); path.unshift(p); p = nodes.get(p.ppid); }
    return el("div", {}, [el("h4", {}, "What started it"), ...path.map((s, i) => el("div", { class: "av-row", style: `padding-left:${8 + i * 14}px;cursor:default` }, [el("span", { class: "grow" }, [el("b", {}, s.name), " ", el("span", { class: "av-mono" }, s.pid), el("div", { class: "sub" }, s.user)])]))]);
  }
  draw();
  return { destroy() {} };
}
