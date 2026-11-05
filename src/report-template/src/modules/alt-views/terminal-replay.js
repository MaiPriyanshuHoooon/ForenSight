import { el, pick, tsOf, fmtT, bdi, clickable, vlist, famChips, fieldLabelFor, facets } from "./util.js";

const SUBS = ["Shell Command History", "Auth/Sudo Log", "Auth / Logons (journald)", "Audit Log (auditd)", "Suspicious Command Behaviour"];
const CMD = ["command", "command_line", "decoded_command", "detail", "subject", "executable", "message"];
const WARN = ["risk_indicator", "risk", "signals", "behaviour", "anomaly_flag", "note"];
const userFromPath = (p) => /^\/(?:home|Users)\/([^/]+)/.exec(String(p ?? ""))?.[1] ?? "";

function toLine(f) {
  const F = f.Fields ?? {};
  const user = pick(F, ["user_account", "user", "username", "run_as"]) || userFromPath(F.source_file) || "(unknown user)";
  const sudo = F.event_type === "sudo" || (/sudo/i.test(f.SubArtifact) && F.elevated_to);
  return { f, t: tsOf(F, ["timestamp_utc", "realtime_utc", "event_time"]), user, sess: pick(F, ["session_id", "terminal", "tty_line", "shell"]), cmd: pick(F, CMD), warn: pick(F, WARN), warnKey: WARN.find((k) => pick(F, [k])), sudo, to: F.elevated_to, sub: f.SubArtifact };
}

export const view = {
  id: "terminal-replay",
  label: "Terminal replay",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family(SUBS);
    const lines = fam.rows.map(toLine).sort((a, b) => (a.t || 0) - (b.t || 0));
    const blockKey = (l) => l.user + "\u0000" + l.sess;
    const dated = new Set(lines.filter((l) => l.t).map(blockKey)); // a block with no time on any line shows no time gutter
    const users = [...new Set(lines.map((l) => l.user))].sort();
    const sel = el("select", { "aria-label": "User" }, [el("option", { value: "" }, `All users (${users.length})`), ...users.map((u) => el("option", { value: u }, u))]);
    const q = el("input", { placeholder: "Filter commands", "aria-label": "Filter commands" });
    r.appendChild(el("div", { class: "bc-bar" }, [sel, q, el("span", { class: "bc-chip" }, `${lines.length} lines`), ...famChips(fam, "bc-chip")]));
    const fb = facets(lines, [["Source", (l) => l.sub], ["Elevated", (l) => (l.sudo ? "sudo" : "")]], () => draw());
    if (fb.node) r.appendChild(fb.node);
    const holder = el("div");
    r.appendChild(holder);
    const draw = () => {
      holder.replaceChildren();
      const needle = q.value.toLowerCase();
      const items = [];
      let last = null;
      for (const l of lines) {
        if (!fb.pass(l) || (sel.value && l.user !== sel.value)) continue;
        if (needle && !l.cmd.toLowerCase().includes(needle)) continue;
        const key = blockKey(l);
        if (key !== last) { items.push({ k: "h", head: `${l.user}${l.sess ? " · " + l.sess : ""}` }); last = key; }
        items.push({ k: "l", l });
        if (l.warn) items.push({ k: "w", l });
      }
      vlist(ctx, holder, items, (it) => {
        if (it.k === "h") return el("div", { class: "bc-hd bc-mono" }, bdi(it.head));
        const l = it.l;
        if (it.k === "w") return clickable(el("div", { class: "bc-warn" }, ["⚠ ", fieldLabelFor(l.warnKey), ": ", bdi(l.warn)]), ctx, l.f);
        const prompt = l.sudo ? `# sudo${l.to ? "→" + l.to : ""} ` : l.sub.startsWith("Audit") ? "audit> " : "$ ";
        return clickable(el("div", { class: "bc-item bc-mono" }, [dated.has(blockKey(l)) ? el("span", { class: "bc-muted" }, fmtT(l.t) + " ") : null, el("span", { class: "bc-prompt" }, prompt), bdi(l.cmd || "(no command recorded)")].filter(Boolean)), ctx, l.f);
      }, "bc-term", 22);
    };
    sel.addEventListener("change", draw);
    q.addEventListener("input", draw);
    draw();
    return () => r.remove();
  },
};
