// Group roster: per WhatsApp group, who created it and each member's membership bar over the group's lifespan.
import { el, val, parseT, fmtV, fmtT, dayOf, pill, bdi, nameWarn, clickable, search, famChips } from "./util.js";

const MEMBER_CAP = 300;
const split = (s) => (s ? s.split(";").map((x) => x.trim()).filter(Boolean) : []);
// Join key = the last +number in the entry (summary entries mask the display number but carry the real one in parentheses).
const keyOf = (s) => { const m = s.match(/\+\d+/g); return m ? m[m.length - 1] : s.toLowerCase(); };
const labelOf = (s) => s.replace(/\s*\[[^\]]*\]\s*$/, "");
const ms = parseT;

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

// One group, one key: thread_id when both sides carry it (group names repeat), else the name.
const groupKey = (f) => (val(f, "thread_id") ? `t:${val(f, "thread_id")}` : `n:${val(f, "chat_name")}`);

export const view = {
  id: "group-roster",
  label: "Group roster",
  subArtifacts: ["WhatsApp Group Summary"],
  render(container, ctx) {
    const fam = ctx.family(["WhatsApp Group Summary", "WhatsApp Group Events"]);
    const byGroup = new Map();
    for (const f of fam.rows) {
      if (f.SubArtifact !== "WhatsApp Group Events") continue;
      const k = groupKey(f);
      if (!byGroup.has(k)) byGroup.set(k, []);
      byGroup.get(k).push(f);
    }
    const grid = el("div", { class: "abb-gr" });
    const scroll = el("div", { class: "abb-gr-scroll" });
    const detail = el("div", { class: "abb-gr-detail" });
    let filter = "", sel = null;
    const bar = el("div", { class: "abb-bar" }, [search((q) => { filter = q; drawList(); }, "Filter groups"), ...famChips(fam, "abb-pill")]);
    grid.append(el("div", { class: "abb-gr-list" }, [bar, scroll]), detail);
    container.replaceChildren(el("div", { class: "abb" }, grid));

    const nameOf = (f) => val(f, "chat_name") || "(unnamed group)";
    const drawList = () => {
      const items = ctx.rows.filter((f) => !filter || nameOf(f).toLowerCase().includes(filter));
      scroll.replaceChildren();
      if (!items.length) { scroll.append(el("div", { class: "abb-empty" }, "No groups.")); return; }
      ctx.virtualList(scroll, items, (f) => {
        const n = el("div", { class: "abb-gr-item", "aria-selected": String(f === sel) }, [el("div", { class: "abb-trunc" }, [bdi(nameOf(f)), nameWarn(f)]), el("div", { class: "abb-muted abb-trunc" }, `${val(f, "current_members_count") || 0} members, ${val(f, "former_members_count") || 0} former`)]);
        n.addEventListener("click", () => { sel = f; drawList(); drawDetail(); });
        return n;
      }, { rowHeight: 52 });
    };

    const drawDetail = () => {
      detail.replaceChildren();
      if (!sel) { detail.append(el("div", { class: "abb-empty" }, "Select a group.")); return; }
      const events = byGroup.get(groupKey(sel)) || [];
      const members = buildRoster(sel, events);
      const t0 = ms(val(sel, "group_created_utc", "first_utc"));
      const times = [t0, ms(val(sel, "last_utc")), ...events.map((e) => ms(val(e, "timestamp_utc")))].filter(Number.isFinite);
      const open = el("button", { class: "abb-btn" }, "Open group record");
      open.addEventListener("click", () => ctx.openRecord(sel));
      detail.append(
        el("div", { class: "abb-gr-head" }, [bdi(nameOf(sel)), nameWarn(sel)]),
        el("div", { class: "abb-muted" }, [
          "Created ", bdi(fmtV(val(sel, "group_created_utc")) || "unknown"), " by ", bdi(val(sel, "group_created_by") || "unknown"), ". Last activity ", bdi(fmtV(val(sel, "last_utc")) || "unknown"), ". ",
          pill(`${val(sel, "current_members_count") || 0} current`), " ", pill(`${val(sel, "members_removed_count") || 0} removed`, "violet"), " ", pill(`${val(sel, "members_left_count") || 0} left`, "slate"),
        ]),
        open,
      );
      const order = { active: 0, removed: 1, left: 2, former: 3 };
      const all = [...members.values()].sort((a, b) => order[a.state] - order[b.state]);
      if (!times.length) detail.append(el("div", { class: "abb-muted" }, "No dated events for this group: membership states are listed without a timeline."));
      const lo = Math.min(...times), t1 = Math.max(...times), span = Math.max(t1 - lo, 1);
      if (times.length) detail.append(el("div", { class: "abb-muted" }, `Bar = membership period (${fmtT(lo)} to ${fmtT(t1)}). Hatched = join time unknown. Solid end = still a member, dashed end = removed or left.`));
      const draw = (n) => {
        for (const m of all.slice(0, n)) {
          const track = el("div", { class: "abb-mem-track" });
          if (times.length && (Number.isFinite(m.join) || Number.isFinite(m.end) || m.state === "active")) {
            const known = Number.isFinite(m.join);
            const s = known ? m.join : lo;
            const e = m.state === "active" ? t1 : Number.isFinite(m.end) ? m.end : t1;
            const b = el("div", { class: "abb-mem-bar" + (m.state === "removed" || m.state === "left" ? " " + m.state : "") + (known ? "" : " unk") });
            b.style.left = (((s - lo) / span) * 100).toFixed(2) + "%";
            b.style.width = Math.max(((e - s) / span) * 100, 0.8).toFixed(2) + "%";
            track.append(b);
          }
          const row = el("div", { class: "abb-mem" }, [el("div", { class: "abb-trunc" }, bdi(m.label)), track, el("div", { class: "abb-muted" }, m.state + (Number.isFinite(m.end) && m.state !== "active" ? " " + dayOf(m.end) : ""))]);
          detail.append(clickable(row, ctx, m.endFact || m.joinFact || sel));
        }
      };
      draw(MEMBER_CAP);
      if (all.length > MEMBER_CAP) {
        const more = el("button", { class: "abb-btn abb-more" }, `Show all ${all.length} members`);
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
