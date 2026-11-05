// Group roster: per WhatsApp group, who created it and each member's membership bar over the group's lifespan.
import { el, val, parseT, fmtV, fmtT, pill, bdi, nameWarn, clickable, search, famChips, facets } from "./util.js";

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
const STATE = { active: "Current member", removed: "Removed", left: "Left", former: "Former member" };
const ORDER = { active: 0, removed: 1, left: 2, former: 3 };
const dateOf = (ms) => (Number.isFinite(ms) ? fmtT(ms) : "");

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
        const n = el("div", { class: "abb-gr-item", "aria-selected": String(f === sel) }, [el("div", { class: "abb-trunc" }, [bdi(nameOf(f)), nameWarn(f)]), el("div", { class: "abb-muted abb-trunc" }, `${val(f, "current_members_count") || 0} current, ${val(f, "former_members_count") || 0} former`)]);
        n.addEventListener("click", () => { sel = f; drawList(); drawDetail(); });
        return n;
      }, { rowHeight: 52 });
    };

    const drawDetail = () => {
      detail.replaceChildren();
      if (!sel) { detail.append(el("div", { class: "abb-empty" }, "Select a group.")); return; }
      const events = byGroup.get(groupKey(sel)) || [];
      const members = buildRoster(sel, events);
      const creator = val(sel, "group_created_by");
      const creatorKey = creator ? keyOf(creator) : null;
      const rows = [...members.entries()].map(([k, m]) => ({ k, m, creator: k === creatorKey })).sort((a, b) => (b.creator - a.creator) || ORDER[a.m.state] - ORDER[b.m.state]);
      const open = el("button", { class: "abb-btn" }, "Open group record");
      open.addEventListener("click", () => ctx.openRecord(sel));
      const admins = val(sel, "admins_count");
      const stat = (label, key) => el("div", { class: "gr-stat" }, [el("b", {}, val(sel, key) || "0"), el("span", {}, label)]);
      detail.append(
        el("div", { class: "abb-gr-head" }, [bdi(nameOf(sel)), nameWarn(sel)]),
        el("div", { class: "abb-muted" }, ["Created by ", bdi(creator || "unknown"), " on ", bdi(fmtV(val(sel, "group_created_utc")) || "an unknown date"), ". Last activity ", bdi(fmtV(val(sel, "last_utc")) || "unknown"), "."]),
        el("div", { class: "gr-stats" }, [stat("current members", "current_members_count"), stat("former members", "former_members_count"), stat("joined or added", "members_joined_or_added_count"), stat("removed", "members_removed_count"), stat("left", "members_left_count")]),
        el("div", { class: "abb-muted" }, admins ? `Admins: ${admins}. The backup records how many admins the group has, not who they are, so no member is marked admin.` : "The backup records no admin count for this group."),
        el("div", { class: "abb-muted gr-legend" }, "Current = in the member list at backup. Removed / Left = a removal or leave event is recorded (dates below). Former = listed as a former member with no dated event. Joined and Left or removed dates come from the group events."),
        open,
      );
      const fb = facets(rows, [["Status", (x) => STATE[x.m.state]], ["Role", (x) => (x.creator ? "Creator" : "Member")]], () => drawRows());
      if (fb.node) detail.append(fb.node);
      detail.append(el("div", { class: "gr-row gr-head" }, ["Member", "Role", "Status", "Joined", "Left or removed"].map((t) => el("span", {}, t))));
      const list = el("div", { class: "gr-list" });
      detail.append(list);
      const drawRows = () => {
        const shown = rows.filter(fb.pass);
        list.replaceChildren();
        if (!shown.length) { list.append(el("div", { class: "abb-empty" }, "No members.")); return; }
        ctx.virtualList(list, shown, (x) => {
          const m = x.m;
          const row = el("div", { class: "gr-row" }, [
            el("span", { class: "abb-trunc" }, bdi(m.label)),
            el("span", {}, x.creator ? "Creator" : "Member"),
            el("span", {}, pill(STATE[m.state], m.state === "active" ? "cyan" : m.state === "removed" ? "violet" : "slate")),
            el("span", { class: Number.isFinite(m.join) ? "" : "abb-muted" }, Number.isFinite(m.join) ? bdi(dateOf(m.join)) : "not recorded"),
            el("span", { class: Number.isFinite(m.end) ? "" : "abb-muted" }, Number.isFinite(m.end) ? bdi(dateOf(m.end)) : m.state === "active" ? "still a member" : "not recorded"),
          ]);
          return clickable(row, ctx, m.endFact || m.joinFact || sel);
        }, { rowHeight: 34 });
      };
      drawRows();
    };
    sel = ctx.rows[0] || null;
    drawList();
    drawDetail();
    return () => container.replaceChildren();
  },
};
