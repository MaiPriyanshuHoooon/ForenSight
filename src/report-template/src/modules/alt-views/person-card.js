import "./alt-views-batch-c.css";
import { pick, tsOf, fmtT, h, clickable, vlist, root } from "./batch-c-util.js";

const SUBS = ["Contacts", "Contact Interactions", "Accounts", "User Accounts", "Recently Logged-On Users", "Accounts (passwd/group)", "Saved Logins (Metadata)"];
const COUNT_SUBS = ["WhatsApp Messages", "Messages", "Call Log", "WhatsApp Calls"];
const digits = (v) => String(v ?? "").replace(/\D/g, "").slice(-10);
let cache = new WeakMap(); // allFacts array -> index, built once lazily

function countIndex(allFacts) {
  if (cache.has(allFacts)) return cache.get(allFacts);
  const idx = new Map();
  for (const f of allFacts) {
    if (!COUNT_SUBS.includes(f.SubArtifact)) continue;
    const k = digits(f.Fields?.counterpart);
    if (k.length < 5) continue;
    let e = idx.get(k); if (!e) idx.set(k, e = {});
    e[f.SubArtifact] = (e[f.SubArtifact] ?? 0) + 1;
  }
  cache.set(allFacts, idx);
  return idx;
}

function phoneNumbers(F) {
  const v = F.phone_numbers ?? F.phone ?? F.counterpart;
  return (Array.isArray(v) ? v : String(v ?? "").split(/[,;|]/)).map((s) => String(s).trim()).filter(Boolean);
}

function toCard(f, allFacts, lazyIdx) {
  const F = f.Fields ?? {};
  const name = String(pick(F, ["name", "counterpart_name", "username", "user", "user_account", "account_name", "account", "chat_name"]) || "(unnamed)");
  const kv = [];
  const add = (k, v) => { if (v !== "" && v != null) kv.push([k, String(v)]); };
  if (f.SubArtifact === "Contacts" || f.SubArtifact === "Contact Interactions") {
    const nums = phoneNumbers(F);
    add("Phone", nums.join(", ")); add("Email", Array.isArray(F.emails) ? F.emails.join(", ") : F.emails); add("Organisation", F.organisation);
    if (f.SubArtifact === "Contact Interactions") { add("App", F.app); add("Records", F.record_count); add("First", F.first_utc); add("Last", F.last_utc); }
    return { f, name, kv, nums, sub: f.SubArtifact };
  }
  add("Type", pick(F, ["account_type", "record", "type"])); add("App", pick(F, ["application", "owning_app", "app"]));
  add("UID", F.uid); add("Home", pick(F, ["home_dir", "home"])); add("Shell", F.shell); add("Status", F.status);
  add("Last logon", fmtT(tsOf(F, ["last_logon_utc", "last_login_utc", "timestamp_utc", "created_utc"])).replace("no time", ""));
  add("Groups", F.group_name ?? F.groups); add("Host", pick(F, ["host", "origin", "url"]));
  return { f, name, kv, nums: [], sub: f.SubArtifact };
}

export const view = {
  id: "person-card",
  label: "Person cards",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const cards = ctx.rows.map((f) => toCard(f, ctx.allFacts));
    const needIdx = cards.some((c) => c.nums.length);
    const q = h("input"); q.placeholder = "Search people"; q.setAttribute("aria-label", "Search people");
    r.appendChild(h("div", "bc-bar")).append(q, h("span", "bc-chip", `${cards.length} people`), h("span", "bc-chip", needIdx ? "message and call counts joined on the last 10 digits" : ""));
    const holder = h("div"); r.appendChild(holder);
    const draw = () => {
      holder.textContent = "";
      const needle = q.value.toLowerCase();
      const shown = cards.filter((c) => !needle || (c.name + " " + c.kv.map((x) => x[1]).join(" ")).toLowerCase().includes(needle));
      // rows of 3 cards per virtual item keeps the grid virtualised
      const rowsOf = []; for (let i = 0; i < shown.length; i += 3) rowsOf.push(shown.slice(i, i + 3));
      vlist(ctx, holder, rowsOf, (group) => {
        const g = h("div", "bc-grid"); g.style.gridTemplateColumns = "repeat(3, 1fr)"; g.style.padding = "5px";
        for (const c of group) {
          const el = h("div", "bc-card"); el.appendChild(h("h4", null, c.name));
          c.kv.forEach(([k, v]) => { const row = h("div", "bc-kv"); row.append(h("span", "bc-muted", k), h("span", null, v.slice(0, 60))); el.appendChild(row); });
          if (c.nums.length && ctx.allFacts) {
            const e = countIndex(ctx.allFacts).get(digits(c.nums[0]));
            if (e) { const row = h("div", "bc-kv"); row.append(h("span", "bc-muted", "Activity"), h("span", "bc-prompt", Object.entries(e).map(([k, v]) => `${v} ${k}`).join(" · "))); el.appendChild(row); }
          }
          g.appendChild(clickable(el, ctx, c.f));
        }
        return g;
      }, "", 150);
    };
    q.addEventListener("input", draw); draw();
    return () => r.remove();
  },
};
