import { el, pick, bdi, clickable, vlist, famChips, sevTone, fieldLabelFor, facets } from "./util.js";

const SUBS = ["Process Snapshot"]; // only the sub-artifact whose real data carries parent/child depth (the phone and memory-footprint lists are flat)
const CROSS = ["Running Encryptor Process", "Known-Bad Process Image"]; // analyzer findings live in other modules
const RISK = ["risk_indicator", "risk", "path_class_risk", "why_it_matters"];
const INDENT_CAP = 60; // levels past this share one indent, nothing is hidden
const base = (p) => String(p ?? "").split(/[\\/]/).pop();

function toProc(f) {
  const F = f.Fields ?? {};
  return {
    f, sub: f.SubArtifact, pid: pick(F, ["pid", "process_id"]), ppid: pick(F, ["ppid", "parent_process_id"]),
    image: pick(F, ["image", "image_path", "process_name", "executable", "owner_command"]), cmd: pick(F, ["cmdline", "command_line"]), user: pick(F, ["user", "user_account"]),
    riskKey: RISK.find((k) => pick(F, [k])), risk: pick(F, RISK), kids: [], up: null, bad: CROSS.includes(f.SubArtifact),
  };
}

// Each process is listed once: a parent link that would close a loop is cut, and a parent is looked up within the process's own source (pids repeat across sources).
export function buildTree(procs) {
  const byPid = new Map();
  for (const p of procs) if (p.pid && !byPid.has(`${p.sub}|${p.pid}`)) byPid.set(`${p.sub}|${p.pid}`, p);
  for (const p of procs) { const par = p.ppid && p.ppid !== p.pid ? byPid.get(`${p.sub}|${p.ppid}`) : null; p.up = par && par !== p ? par : null; }
  const state = new Map();
  for (const p of procs) {
    const path = [];
    let c = p;
    while (c && !state.get(c)) { state.set(c, 1); path.push(c); c = c.up; }
    if (c && state.get(c) === 1) c.up = null;
    for (const n of path) state.set(n, 2);
  }
  const roots = [];
  for (const p of procs) (p.up ? p.up.kids : roots).push(p);
  return roots;
}

export const view = {
  id: "process-tree",
  label: "Process tree",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family([...SUBS, ...CROSS], { cross: CROSS });
    const procs = fam.rows.map(toProc);
    const stat = el("div", { class: "bc-bar" });
    const fb = facets(procs, [["User", (p) => p.user]], () => draw());
    const holder = el("div");
    r.append(stat, ...(fb.node ? [fb.node] : []), holder);
    let open = new Set(), inited = false, roots = [];
    const draw = () => {
      holder.replaceChildren();
      const shown = procs.filter(fb.pass);
      for (const p of shown) { p.kids = []; p.up = null; }
      roots = buildTree(shown);
      if (!inited) { open = new Set(roots.slice(0, 50)); inited = true; }
      const hot = shown.filter((p) => p.risk || p.bad).length;
      const exp = el("button", { class: "bc-chip" }, "Expand all"), col = el("button", { class: "bc-chip" }, "Collapse all");
      stat.replaceChildren(el("span", { class: "bc-chip" }, `${shown.length} processes`), el("span", { class: "bc-chip" }, `${hot} flagged`),
        el("span", { class: "bc-chip" }, fam.pending ? "known-bad: pending" : `${shown.filter((p) => p.bad).length} known-bad`), ...famChips(fam, "bc-chip"), exp, col);
      exp.addEventListener("click", () => { shown.forEach((p) => p.kids.length && open.add(p)); draw(); });
      col.addEventListener("click", () => { open.clear(); draw(); });
      const flat = [], stack = roots.slice().reverse().map((p) => [p, 0]);
      while (stack.length) {
        const [p, depth] = stack.pop();
        flat.push({ p, depth });
        if (open.has(p)) for (let i = p.kids.length - 1; i >= 0; i--) stack.push([p.kids[i], depth + 1]);
      }
      vlist(ctx, holder, flat, ({ p, depth }) => {
        const n = el("div", { class: "bc-node bc-mono" + (p.risk || p.bad ? " bc-hot" : "") });
        n.style.paddingLeft = `${Math.min(depth, INDENT_CAP) * 16 + 4}px`;
        const tw = el("span", { class: "bc-tw" }, p.kids.length ? (open.has(p) ? "▾" : "▸") : "");
        tw.addEventListener("click", (e) => { e.stopPropagation(); open.has(p) ? open.delete(p) : open.add(p); draw(); });
        n.append(tw, el("span", { class: "bc-muted" }, p.pid || "?"), bdi(base(p.image) || "(unnamed)", p.bad ? "bc-bad" : ""), p.user ? bdi(" " + p.user, "bc-muted") : "");
        if (depth > INDENT_CAP) n.append(el("span", { class: "bc-muted" }, ` depth ${depth}`));
        if (p.risk) n.append(el("span", { class: "bc-tag", title: fieldLabelFor(p.riskKey) }, bdi(p.risk.slice(0, 80))));
        if (p.bad) n.append(el("span", { class: "bc-tag " + sevTone(p.f.Severity) }, bdi(p.sub)));
        if (p.cmd) n.append(bdi(" " + p.cmd.slice(0, 120), "bc-muted"));
        return clickable(n, ctx, p.f);
      }, "bc-tree", 32);
    };
    draw();
    return () => r.remove();
  },
};
