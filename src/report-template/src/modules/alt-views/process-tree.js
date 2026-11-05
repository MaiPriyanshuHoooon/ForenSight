import "./alt-views-batch-c.css";
import { pick, h, family, clickable, vlist, root } from "./batch-c-util.js";

const SUBS = ["Process Snapshot", "Running Processes", "Process Memory Footprint", "Running Encryptor Process", "Known-Bad Process Image"];
const SHELL = /(^|[\\/])(sh|bash|zsh|dash|fish|cmd\.exe|powershell\.exe|pwsh(\.exe)?|python[\d.]*|nc|ncat)$/i;
const OUTER = /(firefox|chrome|chromium|safari|brave|edge|winword|excel|powerpnt|outlook|acrobat|acrord32|soffice|libreoffice)/i;
const base = (p) => String(p ?? "").split(/[\\/]/).pop();

function toProc(f) {
  const F = f.Fields ?? {};
  const pid = String(pick(F, ["pid", "process_id"]));
  const ppid = String(pick(F, ["ppid", "parent_process_id"]));
  const image = String(pick(F, ["image", "image_path", "process_name", "executable", "owner_command"]));
  const risk = String(pick(F, ["risk_indicator", "risk", "path_class_risk", "why_it_matters"]));
  return { f, pid, ppid, image, cmd: String(pick(F, ["cmdline", "command_line"])), user: String(pick(F, ["user", "user_account"])), risk, kids: [], bad: /Known-Bad|Encryptor/.test(f.SubArtifact), sub: f.SubArtifact };
}

export const view = {
  id: "process-tree",
  label: "Process tree",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const procs = family(ctx, SUBS).map(toProc);
    const byPid = new Map();
    for (const p of procs) if (p.pid && !byPid.has(p.pid)) byPid.set(p.pid, p);
    const roots = [];
    for (const p of procs) {
      const par = p.ppid && p.ppid !== p.pid ? byPid.get(p.ppid) : null;
      if (par && par !== p) { par.kids.push(p); p.parent = par; } else roots.push(p);
    }
    // unusual parent: a shell/interpreter under a browser or office app
    for (const p of procs) p.odd = !!p.parent && SHELL.test(base(p.image)) && OUTER.test(base(p.parent.image));
    // cycle guard: anything unreachable from a root is promoted to a root
    const seen = new Set();
    const walk = (p) => { if (seen.has(p)) return; seen.add(p); p.kids.forEach(walk); };
    roots.forEach(walk);
    for (const p of procs) if (!seen.has(p)) { roots.push(p); walk(p); }
    const hot = procs.filter((p) => p.odd || p.risk || p.bad).length;
    const bar = h("div", "bc-bar"); bar.append(h("span", "bc-chip", `${procs.length} processes`), h("span", "bc-chip", `${hot} flagged`));
    const exp = h("button", "bc-chip", "Expand all"), col = h("button", "bc-chip", "Collapse all"); bar.append(exp, col);
    r.appendChild(bar);
    const holder = h("div"); r.appendChild(holder);
    const open = new Set(roots.slice(0, 50));
    const draw = () => {
      holder.textContent = "";
      const flat = [];
      const emit = (p, depth) => { if (depth > 60) return; flat.push({ p, depth }); if (open.has(p)) p.kids.forEach((k) => emit(k, depth + 1)); };
      roots.forEach((p) => emit(p, 0));
      vlist(ctx, holder, flat, ({ p, depth }) => {
        const n = h("div", "bc-node bc-mono" + (p.odd || p.risk || p.bad ? " bc-hot" : ""));
        n.style.paddingLeft = depth * 16 + 4 + "px";
        const tw = h("span", "bc-tw", p.kids.length ? (open.has(p) ? "▾" : "▸") : "");
        tw.addEventListener("click", (e) => { e.stopPropagation(); open.has(p) ? open.delete(p) : open.add(p); draw(); });
        n.append(tw, h("span", "bc-muted", p.pid || "?"), h("span", p.bad ? "bc-bad" : "", base(p.image) || "(unnamed)"), h("span", "bc-muted", p.user ? " " + p.user : ""));
        if (p.odd) n.appendChild(h("span", "bc-tag rose", "unusual parent"));
        if (p.risk) n.appendChild(h("span", "bc-tag rose", p.risk.slice(0, 80)));
        if (p.bad) n.appendChild(h("span", "bc-tag rose", p.sub));
        if (p.cmd) n.appendChild(h("span", "bc-muted", " " + p.cmd.slice(0, 120)));
        return clickable(n, ctx, p.f);
      }, "bc-tree", 22);
    };
    exp.addEventListener("click", () => { procs.forEach((p) => p.kids.length && open.add(p)); draw(); });
    col.addEventListener("click", () => { open.clear(); draw(); });
    draw();
    return () => r.remove();
  },
};
