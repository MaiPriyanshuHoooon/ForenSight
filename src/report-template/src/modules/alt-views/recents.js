// Recents: phone-style call list, missed in red, consecutive same-counterpart calls collapsed.
import { el, val, tsShort, pill, clickable, num } from "./alt-views-batch-b-util.js";

const dur = (s) => { const n = num(s); if (!n) return ""; const m = Math.floor(n / 60); return n >= 3600 ? `${Math.floor(n / 3600)}h ${m % 60}m` : m ? `${m}m ${String(n % 60).padStart(2, "0")}s` : `${n}s`; };

// Missed = direction "missed", or an unanswered incoming call.
const isMissed = (f) => val(f, "direction") === "missed" || (val(f, "direction") === "incoming" && val(f, "answered") === "false");

export function collapse(rows) {
  const sorted = [...rows].sort((a, b) => val(b, "timestamp_utc").localeCompare(val(a, "timestamp_utc")));
  const out = [];
  for (const f of sorted) {
    const who = val(f, "counterpart", "counterpart_name") || "Unknown";
    const key = who + "|" + val(f, "app");
    const last = out[out.length - 1];
    if (last && last.key === key && last.missed === isMissed(f)) { last.count++; last.facts.push(f); continue; }
    out.push({ key, fact: f, count: 1, facts: [f], missed: isMissed(f) });
  }
  return out;
}

export const view = {
  id: "recents",
  label: "Recents",
  subArtifacts: ["Call Log", "WhatsApp Calls"],
  render(container, ctx) {
    const root = el("div", "abb");
    const bar = el("div", "abb-bar");
    let onlyMissed = false;
    const chip = el("button", "abb-chip", "Missed only");
    chip.setAttribute("aria-pressed", "false");
    chip.addEventListener("click", () => { onlyMissed = !onlyMissed; chip.setAttribute("aria-pressed", String(onlyMissed)); draw(); });
    const all = collapse(ctx.rows);
    bar.append(chip, el("span", "abb-muted", `${ctx.rows.length} calls, ${all.length} entries after grouping consecutive calls`));
    const list = el("div", "abb-rec-list");
    root.append(bar, list);
    container.replaceChildren(root);

    const renderItem = (it) => {
      const f = it.fact;
      const d = val(f, "direction");
      const row = el("div", "abb-rec-row" + (it.missed ? " missed" : ""));
      row.append(el("div", "abb-rec-arrow", it.missed ? "✕" : d === "outgoing" ? "↗" : "↙"));
      const name = el("div", "abb-rec-name");
      const label = val(f, "counterpart_name") || val(f, "counterpart") || "Unknown";
      const n = el("span", "abb-trunc", label);
      name.append(n);
      if (it.count > 1) name.append(el("span", "", `(${it.count})`));
      const app = val(f, "app");
      if (app) name.append(pill(app));
      const kind = val(f, "call_type");
      if (kind) name.append(pill(kind));
      const right = el("div", "abb-rec-right");
      right.append(el("div", "", it.missed ? "missed" : dur(val(f, "duration_seconds")) || (d || "")), el("div", "abb-muted", tsShort(val(f, "timestamp_utc"))));
      row.append(name, right);
      return clickable(row, f, ctx);
    };
    const draw = () => {
      const items = onlyMissed ? all.filter((i) => i.missed) : all;
      list.replaceChildren();
      if (!items.length) { list.append(el("div", "abb-empty", "No calls.")); return; }
      ctx.virtualList(list, items, renderItem, { rowHeight: 56 });
    };
    draw();
    return () => container.replaceChildren();
  },
};
