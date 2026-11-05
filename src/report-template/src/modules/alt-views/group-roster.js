// Group roster: per WhatsApp group, who created it and each member's membership bar over the group's lifespan.
import { el, val, tsShort, pill, clickable, search } from "./alt-views-batch-b-util.js";

const MEMBER_CAP = 300;
const split = (s) => (s ? s.split(";").map((x) => x.trim()).filter(Boolean) : []);
// Join key = the last +number in the entry (summary entries mask the display number but carry the real one in parentheses).
const keyOf = (s) => { const m = s.match(/\+\d+/g); return m ? m[m.length - 1] : s.toLowerCase(); };
const labelOf = (s) => s.replace(/\s*\[[^\]]*\]\s*$/, "");
const ms = (s) => { const t = Date.parse(s); return Number.isFinite(t) ? t : NaN; };

export function buildRoster(summary, events) {
  const members = new Map();
  const get = (entry) => {
    const k = keyOf(entry);
    if (!members.has(k)) members.set(k, { label: labelOf(entry), state: "former", join: NaN, end: NaN, joinFact: null, endFact: null });
    return members.get(k);
  };
  split(val(summary, "current_members")).forEach((e) => { get(e).state = "active"; });
  split(val(summary, "former_members")).forEach((e) => get(e));
  split(val(summary, "members_joined_or_added")).forEach((e) => get(e));
  split(val(summary, "members_removed")).forEach((e) => { const m = get(e); if (m.state !== "active") m.state = "removed"; });
  split(val(summary, "members_left")).forEach((e) => { const m = get(e); if (m.state !== "active") m.state = "left"; });
  for (const ev of events) {
    const a = val(ev, "action").toLowerCase();
    const t = ms(val(ev, "timestamp_utc"));
    for (const e of split(val(ev, "affected_members"))) {
      const m = get(e);
      if (/join|added/.test(a) && !(m.join <= t)) { m.join = t; m.joinFact = ev; }
      else if (/remov|left/.test(a) && !(m.end >= t)) { m.end = t; m.endFact = ev; if (m.state === "former") m.state = /left/.test(a) ? "left" : "removed"; }
    }
  }
  return members;
}

export const view = {
  id: "group-roster",
  label: "Group roster",
  subArtifacts: ["WhatsApp Group Summary"],
  render(container, ctx) {
    const byChat = new Map();
    for (const f of ctx.allFacts || []) {
      if (f.SubArtifact !== "WhatsApp Group Events") continue;
      const k = val(f, "chat_name");
      if (!byChat.has(k)) byChat.set(k, []);
      byChat.get(k).push(f);
    }
    const root = el("div", "abb");
    const grid = el("div", "abb-gr");
    const listWrap = el("div", "abb-gr-list");
    const scroll = el("div", "abb-gr-scroll");
    const detail = el("div", "abb-gr-detail");
    let filter = "";
    let sel = null;
    const bar = el("div", "abb-bar");
    bar.append(search(ctx, (q) => { filter = q; drawList(); }, "Filter groups"));
    listWrap.append(bar, scroll);
    grid.append(listWrap, detail);
    root.append(grid);
    container.replaceChildren(root);

    const nameOf = (f) => val(f, "chat_name") || "(unnamed group)";
    const drawList = () => {
      const items = ctx.rows.filter((f) => !filter || nameOf(f).toLowerCase().includes(filter));
      scroll.replaceChildren();
      if (!items.length) { scroll.append(el("div", "abb-empty", "No groups.")); return; }
      ctx.virtualList(scroll, items, (f) => {
        const n = el("div", "abb-gr-item");
        n.setAttribute("aria-selected", String(f === sel));
        n.append(el("div", "abb-trunc", nameOf(f)), el("div", "abb-muted abb-trunc", `${val(f, "current_members_count") || 0} members, ${val(f, "former_members_count") || 0} former`));
        n.addEventListener("click", () => { sel = f; drawList(); drawDetail(); });
        return n;
      }, { rowHeight: 52 });
    };

    const drawDetail = () => {
      detail.replaceChildren();
      if (!sel) { detail.append(el("div", "abb-empty", "Select a group.")); return; }
      const events = byChat.get(val(sel, "chat_name")) || [];
      const members = buildRoster(sel, events);
      const t0 = ms(val(sel, "group_created_utc", "first_utc"));
      const times = events.map((e) => ms(val(e, "timestamp_utc"))).filter(Number.isFinite);
      const t1 = Math.max(ms(val(sel, "last_utc")) || 0, ...times, t0 || 0);
      const lo = Number.isFinite(t0) ? t0 : Math.min(...times, t1);
      const span = Math.max(t1 - lo, 1);
      const head = el("div", "abb-gr-head", nameOf(sel));
      const meta = el("div", "abb-muted");
      meta.append(`Created ${tsShort(val(sel, "group_created_utc")) || "unknown"} by ${val(sel, "group_created_by") || "unknown"}. Last activity ${tsShort(val(sel, "last_utc")) || "unknown"}. `);
      meta.append(pill(`${val(sel, "current_members_count") || 0} current`), " ", pill(`${val(sel, "members_removed_count") || 0} removed`, "rose"), " ", pill(`${val(sel, "members_left_count") || 0} left`, "amber"));
      const open = el("button", "abb-btn", "Open group record");
      open.addEventListener("click", () => ctx.openRecord(sel));
      detail.append(head, meta, open, el("div", "abb-muted", `Bar = membership period (${tsShort(new Date(lo).toISOString())} to ${tsShort(new Date(t1).toISOString())}). Rose end = removed, amber end = left.`));
      const order = { active: 0, removed: 1, left: 2, former: 3 };
      const all = [...members.values()].sort((a, b) => order[a.state] - order[b.state]);
      const draw = (n) => {
        for (const m of all.slice(0, n)) {
          const row = el("div", "abb-mem");
          row.append(el("div", "abb-trunc", m.label));
          const track = el("div", "abb-mem-track");
          const s = Number.isFinite(m.join) ? m.join : lo;
          const e = m.state === "active" ? t1 : Number.isFinite(m.end) ? m.end : t1;
          const bar = el("div", "abb-mem-bar" + (m.state === "removed" || m.state === "left" ? " " + m.state : ""));
          bar.style.left = (((s - lo) / span) * 100).toFixed(2) + "%";
          bar.style.width = Math.max(((e - s) / span) * 100, 0.8).toFixed(2) + "%";
          track.append(bar);
          row.append(track, el("div", "abb-muted", m.state + (Number.isFinite(m.end) && m.state !== "active" ? " " + tsShort(new Date(m.end).toISOString()).slice(0, 10) : "")));
          clickable(row, m.endFact || m.joinFact || sel, ctx);
          detail.append(row);
        }
      };
      draw(MEMBER_CAP);
      if (all.length > MEMBER_CAP) {
        const more = el("button", "abb-btn abb-more", `Show all ${all.length} members`);
        more.addEventListener("click", () => { more.remove(); detail.querySelectorAll(".abb-mem").forEach((n) => n.remove()); draw(all.length); });
        detail.append(more);
      }
    };
    sel = ctx.rows[0] || null;
    drawList();
    drawDetail();
    return () => container.replaceChildren();
  },
};
