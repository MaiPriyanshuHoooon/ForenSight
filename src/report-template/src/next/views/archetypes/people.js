// People and identities: contact cards with linked message and call counts, interaction strips, group cards and account identity cards.
import { el, icon, chip, pickChip, sevPill, isScored } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";
import { peerKey } from "../../../modules/alt-views/chat-model.js";
import { fx, msOf, monogram, searchBox, splitList, shortDay, sparkTicks, nice, trunc, modulesWith } from "./shared.js";

const PAGE = 90;
const LINKS = [["Messages", "message", "texts"], ["WhatsApp Messages", "message", "WhatsApp messages"], ["Call Log", "call", "calls"], ["WhatsApp Calls", "call", "WhatsApp calls"]];
const STORES = { "vnd.sec.contact.phone": "Phone", "vnd.sec.contact.sim": "SIM 1", "vnd.sec.contact.sim2": "SIM 2", "com.google": "Google", "com.whatsapp": "WhatsApp" };
/** Where a contact or account is kept, as plain names: "vnd.sec.contact.phone; com.whatsapp" -> ["Phone", "WhatsApp"]. */
export const storeNames = (v) => String(v ?? "").split(/\s*;\s*/).filter(Boolean).map((a) => STORES[a] ?? nice(a.replace(/^com\./, "")));
const cap = (v) => (v ? String(v)[0].toUpperCase() + String(v).slice(1) : v);
const digits = (v) => String(v ?? "").replace(/\D/g, "");
const NOLOGIN = /nologin|\/false$/;
export const viable = (facts) => facts.length >= 4;

// one model per card: { name, sub, chips, rows, section, f, facts, times, bar, phones }
const MODELS = {
  Contacts: (f) => {
    const phones = splitList(fx(f, "phone_numbers"), /\s*[;,|]\s*/);
    return { name: fx(f, "name") ?? phones[0] ?? fx(f, "emails") ?? "No name recorded", sub: fx(f, "organisation"), chips: [...phones, ...splitList(fx(f, "emails"), /\s*[;,|]\s*/)], tags: storeNames(fx(f, "account_type")), phones, starred: fx(f, "starred") === "true", accts: storeNames(fx(f, "account_type")) };
  },
  "Contact Interactions": (f) => {
    const times = splitList(fx(f, "times_utc")).map(msOf).filter(Boolean);
    return { name: fx(f, "counterpart_name", "chat_name", "counterpart") ?? "(unknown)", sub: [fx(f, "app"), /^other/.test(fx(f, "kind") ?? "") ? "Other" : cap(fx(f, "kind"))].filter(Boolean).join(" · "), tags: [cap(fx(f, "direction"))].filter(Boolean), times, rows: Number(fx(f, "record_count") ?? 1) > 1 ? [["Interactions", fmtN(fx(f, "record_count"))], ["First", msOf(fx(f, "first_utc")) ? shortDay(msOf(fx(f, "first_utc"))) : null], ["Last", msOf(fx(f, "last_utc")) ? shortDay(msOf(fx(f, "last_utc"))) : null]].filter((r) => r[1]) : [["Date", msOf(fx(f, "first_utc")) ? shortDay(msOf(fx(f, "first_utc"))) : null]].filter((r) => r[1]), accts: [fx(f, "app")].filter(Boolean), phones: [fx(f, "counterpart")].filter(Boolean) };
  },
  "WhatsApp Group Summary": (f) => {
    const cur = Number(fx(f, "current_members_count") ?? 0), old = Number(fx(f, "former_members_count") ?? 0), rm = Number(fx(f, "members_removed_count") ?? 0);
    return { name: fx(f, "chat_name") ?? "No name recorded", sub: fx(f, "group_created_utc") ? `Created ${shortDay(msOf(fx(f, "group_created_utc")))}${fx(f, "group_created_by") ? ` by ${fx(f, "group_created_by")}` : ""}` : "Creation date not recorded", bar: [["Current", cur], ["Former", old], ["Removed", rm]], rows: [["Admins", fx(f, "admins_count")], ["Notices", fx(f, "notice_count")], ["Joined or Added", fx(f, "members_joined_or_added_count")], ["Left", fx(f, "members_left_count")]].filter((r) => Number(r[1]) > 0).map(([k, v]) => [k, fmtN(v)]), tags: [] };
  },
  Accounts: (f) => ({ name: fx(f, "account_name") ?? "No name recorded", sub: fx(f, "application") ?? nice(String(fx(f, "account_type") ?? "").replace(/^com\./, "")), rows: [["Created", msOf(fx(f, "created_utc")) ? shortDay(msOf(fx(f, "created_utc"))) : null], ["Owning app", fx(f, "owning_app")], ["Services", fx(f, "services")]].filter((r) => r[1] != null), tags: [cap(fx(f, "status"))].filter(Boolean), accts: [fx(f, "application")].filter(Boolean) }),
  "User Accounts": (f) => {
    const name = fx(f, "username") ?? "No name recorded", type = fx(f, "account_type");
    const svc = type ? !/^user|local|domain|microsoft|azure/i.test(type) : /^_|^(daemon|nobody|root)$/.test(name);
    return { name, sub: type ?? "Account", rows: [["Security ID (SID)", fx(f, "sid")], ["Profile folder", fx(f, "profile_path")], ["Profile last used", msOf(fx(f, "profile_hive_last_write_utc") ?? fx(f, "profile_key_last_write_utc")) ? shortDay(msOf(fx(f, "profile_hive_last_write_utc") ?? fx(f, "profile_key_last_write_utc"))) : null]].filter((r) => r[1] != null), section: svc ? "Service Accounts" : "People on This Computer", tags: [] };
  },
  "Accounts (passwd/group)": (f) => {
    if (fx(f, "record") === "group") return { name: fx(f, "group_name") ?? "(group)", sub: `Group, gid ${fx(f, "gid")}`, rows: [["Members", fx(f, "members") ?? "none"]], section: "Groups", tags: [] };
    const uid = Number(fx(f, "uid")), sh = fx(f, "shell") ?? "";
    return { name: fx(f, "username") ?? "(user)", sub: fx(f, "gecos") ?? `uid ${uid}`, rows: [["User ID", fx(f, "uid")], ["Home folder", fx(f, "home_dir")], ["Login shell", sh]].filter((r) => r[1] != null), tags: [NOLOGIN.test(sh) || !sh ? null : "Can log in"].filter(Boolean), section: uid >= 1000 && uid < 60000 ? "People on This Computer" : "Service Accounts" };
  },
};
MODELS["Recently Logged-On Users"] = null; // grouped per user below

function modelFor(sub, f) {
  const m = MODELS[sub];
  if (m) return m(f);
  const x = f.Fields ?? {}, entries = Object.entries(x).filter(([, v]) => v != null && v !== "" && typeof v !== "object");
  const name = fx(f, "username", "user", "name", "registry", "server", "account") ?? entries[0]?.[1] ?? "(unknown)";
  return { name: String(name), sub: sub, rows: entries.filter(([k]) => !["username", "user", "name"].includes(k)).slice(0, 5).map(([k, v]) => [nice(k), trunc(v, 70)]), tags: [] };
}

/** Recently Logged-On Users: one card per account, with its session count and last sign-in. */
function groupLogons(facts) {
  const by = new Map();
  for (const f of facts) { const u = fx(f, "user") ?? "(unknown)"; (by.get(u) ?? by.set(u, []).get(u)).push(f); }
  return [...by].map(([u, fs]) => {
    const ts = fs.map((f) => msOf(fx(f, "login_time_utc", "key_last_write_utc", "last_login_utc"))).filter(Boolean);
    const srcs = [...new Set(fs.map((f) => fx(f, "source_meaning", "logon_provider")).filter(Boolean))];
    return { name: u, sub: srcs.slice(0, 2).join(", ") || "Sign-in record", rows: [["Sessions recorded", fmtN(fs.length)], ["Last sign-in", ts.length ? shortDay(Math.max(...ts)) : "not recorded"], ["Security ID (SID)", fx(fs[0], "sid")], ["Signed in from", [...new Set(fs.map((f) => fx(f, "remote_host")).filter(Boolean))].slice(0, 3).join(", ") || null]].filter((r) => r[1] != null), tags: [], f: fs[0], facts: fs, section: /^(_|daemon|nobody)/.test(u) ? "Service Accounts" : "People on This Computer" };
  });
}

export function mount(host, app, ctx) {
  const open = opener(app), sub = ctx.subArtifact;
  const cards = (sub === "Recently Logged-On Users" ? groupLogons(ctx.facts) : ctx.facts.map((f) => ({ ...modelFor(sub, f), f, facts: [f] })))
    .map((c) => ({ ...c, accts: c.accts ?? [], sev: c.facts.find(isScored), letter: (c.name.normalize("NFD").match(/\p{L}/u)?.[0] ?? "#").toUpperCase() }));
  const sections = [...new Set(cards.map((c) => c.section).filter(Boolean))];
  const acctN = new Map(); for (const c of cards) for (const a of c.accts) acctN.set(a, (acctN.get(a) ?? 0) + 1);
  const accts = [...acctN.keys()];
  const isContacts = sub === "Contacts";
  const st = { q: "", act: false, star: false, accts: new Set(), sections: new Set(), lim: PAGE };
  const counts = new Map(); // peer key -> { texts: n, ... }
  const linkMods = {};

  if (isContacts || sub === "Contact Interactions") {
    Promise.all(LINKS.map(async ([s, , label]) => {
      const mods = modulesWith(app, s); linkMods[s] = mods[0];
      const facts = (await Promise.all(mods.map((m) => app.subFacts(m, s).catch(() => [])))).flat();
      for (const f of facts) {
        if (f.Fields?.chat_type === "group") continue;
        const k = peerKey(f.Fields?.counterpart); if (!k) continue;
        const c = counts.get(k) ?? counts.set(k, {}).get(k); c[s] = (c[s] ?? 0) + 1;
      }
    })).then(() => { if (!dead) draw(); });
  }
  let dead = false;
  const linked = (c) => { const keys = (c.phones ?? []).map(peerKey).filter(Boolean); const out = {}; for (const k of keys) for (const [s, n] of Object.entries(counts.get(k) ?? {})) out[s] = (out[s] ?? 0) + n; return out; };
  const total = (c) => Object.values(linked(c)).reduce((a, b) => a + b, 0);

  const bar = [];
  if (sections.length > 1) for (const s of sections) bar.push(pickChip(s, st.sections, s, () => { redo(); }, cards.filter((c) => c.section === s).length));
  if (isContacts || sub === "Contact Interactions") bar.push(chip("Has Messages or Calls", false, (on) => { st.act = on; redo(); }));
  if (cards.some((c) => c.starred)) bar.push(chip("Starred", false, (on) => { st.star = on; redo(); }, cards.filter((c) => c.starred).length));
  if (accts.length > 1 && accts.length <= 8) for (const a of accts) bar.push(pickChip(a, st.accts, a, () => { redo(); }, acctN.get(a)));
  host.appendChild(el("div", { class: "av-bar" }, [...bar, el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search")]));
  const grid = el("div", { class: "pe-grid" }), idx = el("nav", { class: "pe-index", "aria-label": "Jump to letter" });
  host.appendChild(el("div", { class: "pe-wrap" }, [grid, idx]));
  const redo = () => { st.lim = PAGE; draw(); };

  let list = [];
  function card(c, terms) {
    const chips = (c.chips ?? []).filter((s) => s !== c.name && !(digits(s) && digits(s) === digits(c.name))), lk = linked(c), parts = Object.entries(lk).sort((a, b) => b[1] - a[1]);
    const el0 = el("div", { class: `pe-card ${c.section === "Service Accounts" ? "dim" : ""}`, role: "button", tabindex: "0" }, [
      el("div", { class: "pe-top" }, [monogram(c.name), el("div", { class: "pe-id" }, [el("b", { class: "pe-name" }, [...highlight(c.name, terms, [], []), c.starred ? el("span", { class: "pe-star", title: "Starred contact" }, "★") : null]), c.sub ? el("div", { class: "av-meta pe-sub" }, c.sub) : null]), c.sev ? sevPill(c.sev) : null]),
      chips.length ? el("div", { class: "pe-chips" }, chips.slice(0, 4).map((s) => el("span", { class: "sh-pill" }, highlight(s, terms, [], []))).concat(chips.length > 4 ? [el("span", { class: "av-meta" }, `+${chips.length - 4}`)] : [])) : null,
      c.bar ? el("div", { class: "pe-bar" }, [el("div", { class: "pe-bartrack" }, c.bar.filter((b) => b[1]).map(([k, n], i) => el("i", { style: `flex:${n};background:${["var(--tint)", "var(--data)", "var(--label-4)"][i]}`, title: `${k}: ${fmtN(n)}` }))), el("div", { class: "pe-barkey" }, c.bar.map(([k, n], i) => !n ? null : el("span", {}, [el("i", { style: `background:${["var(--tint)", "var(--data)", "var(--label-4)"][i]}` }), `${fmtN(n)} ${k.toLowerCase()}`])))]) : null,
      c.times?.length > 1 ? el("div", { class: "pe-strip" }, [sparkTicks(c.times.slice(-60), Math.min(...c.times), Math.max(...c.times), 160, 22)]) : null,
      c.rows?.length ? el("dl", { class: "pe-kv" }, c.rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])) : null,
      c.tags?.length ? el("div", { class: "pe-chips" }, c.tags.map((s) => el("span", { class: "sh-pill" }, s))) : null,
      parts.length ? el("div", { class: "pe-link" }, parts.map(([s, n]) => { const label = LINKS.find((l) => l[0] === s)[2]; const a = el("a", { href: `#/m/${encodeURIComponent(linkMods[s])}/${encodeURIComponent(s)}`, title: `Open ${s}` }, `${fmtN(n)} ${n === 1 ? label.replace(/s$/, "") : label}`); a.addEventListener("click", (e) => e.stopPropagation()); return a; })) : (isContacts && Object.keys(counts).length ? el("div", { class: "av-meta" }, "No messages or calls recorded") : null),
    ]);
    const go = () => open(c.f, c.facts.length > 1 ? c.facts : list.map((z) => z.f), { title: c.name, subtitle: c.sub ?? sub });
    el0.addEventListener("click", go); el0.addEventListener("keydown", (e) => e.key === "Enter" && go());
    return el0;
  }
  function draw() {
    const terms = st.q ? [st.q] : [];
    list = cards.filter((c) => (!st.q || `${c.name} ${(c.chips ?? []).join(" ")} ${c.sub ?? ""}`.toLowerCase().includes(st.q)) && (!st.act || total(c) > 0) && (!st.star || c.starred) && (!st.accts.size || c.accts.some((a) => st.accts.has(a))) && (!st.sections.size || st.sections.has(c.section)));
    const bySec = sections.length > 1;
    const lk = (c) => (c.letter === "#" ? "~" : c.letter);
    list.sort((a, b) => (bySec ? sections.indexOf(a.section) - sections.indexOf(b.section) : 0) || lk(a).localeCompare(lk(b)) || a.name.localeCompare(b.name, undefined, { sensitivity: "base", ignorePunctuation: true }));
    const nodes = []; let lastL = null, lastS = null; const firstIdx = new Map();
    list.slice(0, st.lim).forEach((c, i) => {
      if (bySec && c.section !== lastS) { lastS = c.section; lastL = null; nodes.push(el("h3", { class: "pe-sec" }, [c.section, el("span", { class: "av-meta" }, ` ${fmtN(list.filter((z) => z.section === c.section).length)}`)])); }
      if (list.length > 40 && c.letter !== lastL) { lastL = c.letter; nodes.push(el("div", { class: "pe-letter", id: `pe-l-${c.letter}` }, c.letter)); firstIdx.set(c.letter, i); }
      nodes.push(card(c, terms));
    });
    grid.replaceChildren(...nodes, ...(list.length ? [] : [el("div", { class: "av-empty", style: "grid-column:1/-1" }, `No ${{ Contacts: "contacts", "Contact Interactions": "contacts", Accounts: "accounts", "WhatsApp Group Summary": "groups" }[sub] ?? "entries"} match these filters.`)]),
      ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", style: "grid-column:1/-1", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`)] : []));
    const letters = list.length > 40 ? [...new Set(list.map((c) => c.letter))] : [];
    idx.replaceChildren(...letters.map((l) => { const b = el("button", { type: "button" }, l); b.addEventListener("click", () => { const i = list.findIndex((c) => c.letter === l); if (i >= st.lim) { st.lim = i + PAGE; draw(); } grid.querySelector(`#pe-l-${CSS.escape(l)}`)?.scrollIntoView({ block: "start", behavior: "smooth" }); }); return b; }));
  }
  draw();
  return { destroy() { dead = true; } };
}
