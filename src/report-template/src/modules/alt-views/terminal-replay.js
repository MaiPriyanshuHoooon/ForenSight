import "./alt-views-batch-c.css";
import { pick, tsOf, fmtT, h, family, clickable, vlist, root } from "./batch-c-util.js";

const SUBS = ["Shell Command History", "Auth/Sudo Log", "Auth / Logons (journald)", "Audit Log (auditd)", "Suspicious Command Behaviour"];
const CMD = ["command", "command_line", "decoded_command", "detail", "subject", "executable", "message"];
const WARN = ["risk_indicator", "risk", "signals", "behaviour", "anomaly_flag", "note"];

function toLine(f) {
  const F = f.Fields ?? {};
  const t = tsOf(F, ["timestamp_utc", "realtime_utc", "event_time"]);
  const user = pick(F, ["user_account", "user", "username", "run_as"]) || userFromPath(F.source_file) || "(unknown user)";
  const sess = pick(F, ["session_id", "terminal", "tty_line", "shell"]);
  const sudo = F.event_type === "sudo" || /sudo/i.test(f.SubArtifact) && F.elevated_to;
  return { f, t, user: String(user), sess: String(sess), cmd: String(pick(F, CMD)), warn: String(pick(F, WARN)), sudo, to: F.elevated_to, sub: f.SubArtifact };
}
const userFromPath = (p) => /^\/(?:home|Users)\/([^/]+)/.exec(String(p ?? ""))?.[1] ?? "";

export const view = {
  id: "terminal-replay",
  label: "Terminal replay",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const lines = family(ctx, SUBS).map(toLine).sort((a, b) => (a.t || 0) - (b.t || 0));
    const users = [...new Set(lines.map((l) => l.user))].sort();
    const bar = h("div", "bc-bar"); r.appendChild(bar);
    const sel = h("select"); sel.setAttribute("aria-label", "User");
    sel.appendChild(h("option", null, `All users (${users.length})`)).value = "";
    users.forEach((u) => { const o = h("option", null, u); o.value = u; sel.appendChild(o); });
    const q = h("input"); q.placeholder = "Filter commands"; q.setAttribute("aria-label", "Filter commands");
    bar.append(sel, q, h("span", "bc-chip", `${lines.length} lines`));
    const holder = h("div"); r.appendChild(holder);
    let box;
    const draw = () => {
      holder.textContent = "";
      const needle = q.value.toLowerCase();
      const items = [];
      let last = null;
      for (const l of lines) {
        if (sel.value && l.user !== sel.value) continue;
        if (needle && !l.cmd.toLowerCase().includes(needle)) continue;
        const key = l.user + "\u0000" + l.sess;
        if (key !== last) { items.push({ head: `${l.user}${l.sess ? " · " + l.sess : ""}` }); last = key; }
        items.push(l);
        if (l.warn) items.push({ warn: l.warn, f: l.f });
      }
      box = vlist(ctx, holder, items, (it) => {
        if (it.head) return h("div", "bc-hd bc-mono", it.head);
        if (it.warn) return clickable(h("div", "bc-warn", "⚠ " + it.warn), ctx, it.f);
        const n = h("div", "bc-item bc-mono");
        n.append(h("span", "bc-muted", fmtT(it.t) + " "), h("span", "bc-prompt", it.sudo ? `# sudo${it.to ? "→" + it.to : ""} ` : it.sub.startsWith("Audit") ? "audit> " : "$ "), document.createTextNode(it.cmd || "(no command recorded)"));
        return clickable(n, ctx, it.f);
      }, "bc-term", 22);
    };
    sel.addEventListener("change", draw); q.addEventListener("input", draw);
    draw();
    return () => { r.remove(); };
  },
};
