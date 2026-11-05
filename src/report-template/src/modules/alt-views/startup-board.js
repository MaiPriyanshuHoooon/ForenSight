// Startup board: persistence entries laid out by when they fire (boot / login / scheduled / other).
import { el, val, pill, bdi, clickable, famChips, fieldLabelFor, facets } from "./util.js";

const SUBS = ["Run Keys", "Scheduled Tasks", "Service Installs", "Persistence (cron)", "Persistence (systemd units)", "Persistence (XDG autostart)", "Persistence (rc.local)", "Persistence (On-Disk Catalog)", "Persistence (Live Snapshot)", "Persistence Path Evasion"];
const COLS = [["boot", "At boot"], ["login", "At login"], ["sched", "Scheduled"], ["other", "Other"]];

// Column derivation, one rule per sub-artifact.
export function columnOf(f) {
  const s = f.SubArtifact;
  switch (s) {
    // Run Keys fire at user logon; RunServices-style keys fire at boot.
    case "Run Keys": return /runservices/i.test(val(f, "key", "key_path", "name")) ? "boot" : "login";
    // Scheduled Tasks: trigger text decides (boot/startup, logon), anything else is time-based.
    case "Scheduled Tasks": { const t = val(f, "trigger_summary", "triggers"); return /boot|startup/i.test(t) ? "boot" : /log ?on/i.test(t) ? "login" : "sched"; }
    // Service Installs: a service is started by the service manager at boot.
    case "Service Installs": return "boot";
    // cron: @reboot is boot, every other schedule line is scheduled.
    case "Persistence (cron)": return /@reboot/.test(val(f, "entry")) ? "boot" : "sched";
    // systemd: .timer is scheduled, user scope is login, boot/multi-user/graphical targets are boot.
    case "Persistence (systemd units)": {
      if (/\.timer$/.test(val(f, "unit_name")) || val(f, "type") === "timer") return "sched";
      if (val(f, "scope") === "user") return "login";
      return /multi-user|sysinit|basic|graphical|default|boot/.test(val(f, "wanted_by")) ? "boot" : "other";
    }
    // XDG autostart entries run when the desktop session starts.
    case "Persistence (XDG autostart)": return "login";
    // rc.local runs at the end of boot.
    case "Persistence (rc.local)": return "boot";
    // launchd catalogue: interval/calendar is scheduled; RunAtLoad daemon is boot, agent is login.
    case "Persistence (On-Disk Catalog)": {
      if (val(f, "start_interval_or_calendar")) return "sched";
      const load = val(f, "run_at_load") === "true";
      const t = (val(f, "type") + " " + val(f, "scope")).toLowerCase();
      return load && /daemon/.test(t) ? "boot" : load && /agent/.test(t) ? "login" : "other";
    }
    // Live snapshot: classified from its type text (cron, login/startup/agent, daemon/service/boot).
    case "Persistence (Live Snapshot)": {
      const t = val(f, "type").toLowerCase();
      return /cron|timer|schedul|at job/.test(t) ? "sched" : /login|autostart|startup|agent|profile|bashrc|zshrc/.test(t) ? "login" : /daemon|service|boot|rc\.|init/.test(t) ? "boot" : "other";
    }
    // Path evasion is a finding about a path, not a trigger.
    default: return "other";
  }
}

export const title = (f) => val(f, "name", "task_name", "data_ServiceName", "unit_name", "entry", "executable", "exec", "subject", "program", "target") || f.SubArtifact;
const detail = (f) => val(f, "command", "data_ImagePath", "exec_command", "exec_start", "exec", "program", "target", "executable", "entry", "note");

export const view = {
  id: "startup-board",
  label: "Startup board",
  subArtifacts: SUBS,
  render(container, ctx) {
    const fam = ctx.family(SUBS);
    const board = el("div", { class: "abb-sb" });
    const fb = facets(fam.rows, [["Source", (f) => f.SubArtifact]], () => draw());
    const chips = famChips(fam, "abb-pill");
    container.replaceChildren(el("div", { class: "abb" }, [chips.length ? el("div", { class: "abb-bar" }, chips) : null, fb.node, board]));
    const draw = () => {
      board.replaceChildren();
      const cols = new Map(COLS.map(([k]) => [k, []]));
      for (const f of fam.rows) if (fb.pass(f)) cols.get(columnOf(f)).push(f);
      for (const [key, label] of COLS) {
        const list = cols.get(key);
        const body = el("div", { class: "abb-sb-list" });
        board.append(el("div", { class: "abb-sb-col" }, [el("h4", {}, [label, pill(String(list.length), list.some((f) => val(f, "risk_indicator")) ? "violet" : "")]), body]));
        if (!list.length) { body.append(el("div", { class: "abb-empty" }, "None")); continue; }
        list.sort((a, b) => !!val(b, "risk_indicator") - !!val(a, "risk_indicator"));
        ctx.virtualList(body, list, (f) => {
          const flag = val(f, "risk_indicator");
          const n = el("div", { class: "abb-sb-item" + (flag ? " flag" : ""), title: flag ? `${f.SubArtifact}: ${fieldLabelFor("risk_indicator")}: ${flag}` : f.SubArtifact }, [
            el("div", { class: "abb-trunc" }, [bdi(title(f)), flag ? " ⚑" : ""]),
            el("div", { class: "abb-muted abb-trunc" }, detail(f) ? bdi(detail(f)) : f.SubArtifact),
          ]);
          return clickable(n, ctx, f);
        }, { rowHeight: 64 });
      }
    };
    draw();
    return () => container.replaceChildren();
  },
};
