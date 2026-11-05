import { el, pick, bdi, clickable, vlist, nameWarn, fmtV, fieldLabelFor, fieldValueFor } from "./util.js";

const SUBS = ["Contacts", "Contact Interactions", "Accounts", "User Accounts", "Recently Logged-On Users", "Accounts (passwd/group)", "Saved Logins (Metadata)"];
const COUNT_SUBS = ["WhatsApp Messages", "Messages", "Call Log", "WhatsApp Calls"];
const LOGON = ["last_logon_utc", "last_login_utc", "login_time_utc"]; // the only keys that mean a logon
const WRITE = ["key_last_write_utc", "profile_key_last_write_utc", "profile_hive_last_write_utc", "created_utc"]; // registry write times: shown under their own label, never as a logon
const digits = (v) => String(v ?? "").replace(/\D/g, "").slice(-10);
const counts = new WeakMap(); // sibling fact array -> { number -> count }

function countIndex(ctx) {
  const idx = new Map();
  for (const sub of COUNT_SUBS) {
    const list = ctx.siblings(sub);
    let m = counts.get(list);
    if (!m) {
      counts.set(list, (m = new Map()));
      for (const f of list) { const k = digits(f.Fields?.counterpart); if (k.length >= 5) m.set(k, (m.get(k) ?? 0) + 1); }
    }
    for (const [k, n] of m) { let e = idx.get(k); if (!e) idx.set(k, (e = {})); e[sub] = n; }
  }
  return idx;
}

function phoneNumbers(F) {
  const v = F.phone_numbers ?? F.phone ?? F.counterpart;
  return (Array.isArray(v) ? v : String(v ?? "").split(/[,;|]/)).map((s) => String(s).trim()).filter(Boolean);
}
const hostOf = (u) => { try { return new URL(u).host || u; } catch { return u; } };

function toCard(f) {
  const F = f.Fields ?? {};
  const name = pick(F, ["name", "counterpart_name", "username", "username_value", "user", "user_account", "account_name", "account", "chat_name"]) || "(unnamed)";
  const kv = [];
  const add = (k, v) => { if (v !== "" && v != null) kv.push([k, String(v)]); };
  const addF = (key, v = F[key]) => add(fieldLabelFor(key), fmtV(fieldValueFor(key, v)));
  if (f.SubArtifact === "Contacts" || f.SubArtifact === "Contact Interactions") {
    const nums = phoneNumbers(F);
    add("Phone", nums.join(", ")); add("Email", Array.isArray(F.emails) ? F.emails.join(", ") : F.emails); add("Organisation", F.organisation);
    if (f.SubArtifact === "Contact Interactions") { addF("app"); addF("record_count"); addF("first_utc"); addF("last_utc"); }
    return { f, name, kv, nums };
  }
  add("Type", pick(F, ["account_type", "record", "type"])); add("App", pick(F, ["application", "owning_app", "app"]));
  addF("sid"); addF("uid"); add("Home", pick(F, ["home_dir", "home", "profile_path"])); addF("shell"); addF("status");
  const lk = LOGON.find((k) => pick(F, [k])) ?? WRITE.find((k) => pick(F, [k]));
  if (lk) add(f.SubArtifact === "Saved Logins (Metadata)" ? "Saved" : fieldLabelFor(lk), fmtV(F[lk]));
  if (f.SubArtifact === "Saved Logins (Metadata)") { const d = pick(F, ["date_created_utc"]); if (d) add("Saved", fmtV(d)); addF("browser"); add("Site", hostOf(pick(F, ["origin_url"]))); }
  add("Groups", F.group_name ?? F.groups); add("Host", pick(F, ["host", "origin"]));
  return { f, name, kv, nums: [] };
}

export const view = {
  id: "person-card",
  label: "Person cards",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const cards = ctx.rows.map(toCard);
    const needIdx = cards.some((c) => c.nums.length);
    const idx = needIdx ? countIndex(ctx) : null; // once per render
    const short = COUNT_SUBS.map((s) => ctx.trimOf?.(s) && s).filter(Boolean);
    const q = el("input", { placeholder: "Search people", "aria-label": "Search people" });
    r.appendChild(el("div", { class: "bc-bar" }, [q, el("span", { class: "bc-chip" }, `${cards.length} people`),
      needIdx ? el("span", { class: "bc-chip" }, "message and call counts: every row, joined on the last 10 digits, not filtered") : null,
      ...short.map((s) => el("span", { class: "bc-chip" }, `${s} was trimmed, counts may be low`))]));
    const holder = el("div");
    r.appendChild(holder);
    const draw = () => {
      holder.replaceChildren();
      const needle = q.value.toLowerCase();
      const shown = cards.filter((c) => !needle || (c.name + " " + c.kv.map((x) => x[1]).join(" ")).toLowerCase().includes(needle));
      // rows of 3 cards per virtual item keeps the grid virtualised
      const rowsOf = [];
      for (let i = 0; i < shown.length; i += 3) rowsOf.push(shown.slice(i, i + 3));
      vlist(ctx, holder, rowsOf, (group) => {
        const g = el("div", { class: "bc-grid" });
        g.style.gridTemplateColumns = "repeat(3, 1fr)"; g.style.padding = "5px";
        for (const c of group) {
          const card = el("div", { class: "bc-card" }, el("h4", {}, [bdi(c.name), nameWarn(c.f)]));
          for (const [k, v] of c.kv) card.append(el("div", { class: "bc-kv" }, [el("span", { class: "bc-muted" }, k), bdi(v.slice(0, 60))]));
          const e = idx && c.nums.length ? idx.get(digits(c.nums[0])) : null;
          if (e) card.append(el("div", { class: "bc-kv" }, [el("span", { class: "bc-muted" }, "Activity"), el("span", { class: "bc-prompt" }, Object.entries(e).map(([k, v]) => `${v} ${k}`).join(" · "))]));
          g.appendChild(clickable(card, ctx, c.f));
        }
        return g;
      }, "", 150);
    };
    q.addEventListener("input", draw);
    draw();
    return () => r.remove();
  },
};
