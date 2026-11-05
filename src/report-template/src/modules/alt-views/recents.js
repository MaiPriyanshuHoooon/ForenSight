// Recents: phone-style call list, missed marked with a cross, consecutive same-counterpart calls collapsed.
import { el, val, fmtV, parseT, dur, pill, bdi, clickable, fieldValueFor, facets, fld } from "./util.js";

// Missed = direction "missed", or an unanswered incoming call.
const isMissed = (f) => val(f, "direction") === "missed" || (val(f, "direction") === "incoming" && val(f, "answered") === "false");
const when = (f) => { const t = parseT(val(f, "timestamp_utc")); return Number.isNaN(t) ? -Infinity : t; };

export function collapse(rows) {
  const sorted = [...rows].sort((a, b) => when(b) - when(a));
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
    let onlyMissed = false;
    const chip = el("button", { class: "abb-chip", "aria-pressed": "false" }, "Missed only");
    chip.addEventListener("click", () => { onlyMissed = !onlyMissed; chip.setAttribute("aria-pressed", String(onlyMissed)); draw(); });
    const fb = facets(ctx.rows, [fld("app"), fld("direction"), fld("call_type")], () => draw());
    const list = el("div", { class: "abb-rec-list" });
    const note = el("span", { class: "abb-muted" });
    container.replaceChildren(el("div", { class: "abb" }, [el("div", { class: "abb-bar" }, [chip, note]), fb.node, list]));

    const renderItem = (it) => {
      const f = it.fact, d = val(f, "direction");
      const name = el("div", { class: "abb-rec-name" }, el("span", { class: "abb-trunc" }, bdi(val(f, "counterpart_name") || val(f, "counterpart") || "Unknown")));
      if (it.count > 1) name.append(el("span", {}, `(${it.count})`));
      if (val(f, "app")) name.append(pill(val(f, "app")));
      if (val(f, "call_type")) name.append(pill(val(f, "call_type")));
      const right = el("div", { class: "abb-rec-right" }, [el("div", {}, it.missed ? "missed" : dur(val(f, "duration_seconds")) || fieldValueFor("direction", d) || ""), el("div", { class: "abb-muted" }, fmtV(val(f, "timestamp_utc")))]);
      return clickable(el("div", { class: "abb-rec-row" + (it.missed ? " missed" : "") }, [el("div", { class: "abb-rec-arrow" }, it.missed ? "✕" : d === "outgoing" ? "↗" : "↙"), name, right]), ctx, f);
    };
    const draw = () => {
      const rows = ctx.rows.filter(fb.pass), all = collapse(rows);
      note.textContent = `${rows.length} calls, ${all.length} entries after grouping consecutive calls`;
      const items = onlyMissed ? all.filter((i) => i.missed) : all;
      list.replaceChildren();
      if (!items.length) { list.append(el("div", { class: "abb-empty" }, "No calls.")); return; }
      ctx.virtualList(list, items, renderItem, { rowHeight: 56 });
    };
    draw();
    return () => container.replaceChildren();
  },
};
