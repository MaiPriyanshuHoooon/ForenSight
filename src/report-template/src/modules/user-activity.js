// User Activity: what the person did, from the records only they leave (programs run, documents opened, sites, searches, USB, cloud).
// It does not repeat the Correlation or Network pages: the findings and endpoint map are one link away.
import { h, sv, svg, tip, Card, N } from "./phone-viz-kit.js";
import { buildActivity, hoursByDay } from "./correlation-activity.js";
import { weekdayOf, dayIndex, toLocal } from "./correlation-ui.js";
import { SER, ms, hm, dkey, dlabel, when, base, none, kv, dlab, drawer, pre, plural } from "./insight-kit.js";

const DAY = 864e5, WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], WD_ORDER = [1, 2, 3, 4, 5, 6, 0];
const KIND = { Ran: SER[0], Opened: SER[1], Web: SER[2], USB: SER[3], Search: SER[4], Login: SER[5], Deleted: "var(--color-glow-blue)" };
const RANGES = [["all", "All time", Infinity], ["d90", "Last 90 days", 90], ["d30", "Last 30 days", 30], ["d7", "Last 7 days", 7]];
const acctOfPath = (p) => /[\\/](?:Users|home)[\\/]([^\\/]+)/i.exec(p ?? "")?.[1] ?? "";
const DOC = /\.(docx?|xlsx?|pptx?|pdf|txt|rtf|zip|7z|rar|odt|csv|jpe?g|png|mp4|mpg|m4a|py|md)$/i;
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
const list = (v) => String(v ?? "").split(";").map((s) => s.trim()).filter(Boolean);

export function buildPerson(facts) {
  const by = (sub) => facts.filter((f) => f.SubArtifact === sub);
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  const events = [], progs = [], sites = new Map(), searches = [], docs = [], seenDoc = new Set();
  for (const f of by("Prefetch")) {
    const F = f.Fields ?? {};
    if (!F.executable_path || /^\\?WINDOWS\\/i.test(F.executable_path)) continue;
    const times = list(F.last_run_times_utc).map(ms).filter((t) => t != null);
    progs.push({ exe: F.executable, path: F.executable_path, runs: Number(F.run_count) || times.length, times });
    times.forEach((t) => events.push({ t, kind: "Ran", text: F.executable, acct: "" }));
  }
  // macOS App Usage and shell histories (macOS and Linux): a person ran something
  for (const f of by("App Usage")) { const F = f.Fields ?? {}, t = ms(F.start_utc); if (t && F.app) events.push({ t, kind: "Ran", text: F.app, acct: "" }); }
  for (const f of by("Shell Command History")) { const F = f.Fields ?? {}, t = ms(F.timestamp_utc); if (t && F.command) events.push({ t, kind: "Ran", text: String(F.command).slice(0, 90), acct: acctOfPath(F.source_file) }); }
  // logons and sudo (Linux): the account is the actor
  for (const f of by("Auth / Logons (wtmp/btmp/utmp)")) { const F = f.Fields ?? {}, t = ms(F.timestamp_utc); if (t && F.type === "USER_PROCESS" && F.user) events.push({ t, kind: "Login", text: `${F.user} signed in${F.remote_host_or_addr && F.remote_host_or_addr !== "local" ? ` from ${F.remote_host_or_addr}` : ""}`, acct: F.user }); }
  for (const f of by("Auth / Logons (journald)")) { const F = f.Fields ?? {}, t = ms(F.timestamp_utc); if (t && /login|sudo/i.test(F.event_type ?? "")) events.push({ t, kind: "Login", text: F.event_type === "sudo" ? `${F.user} ran sudo: ${String(F.detail ?? "").slice(0, 70)}` : `${F.user} signed in`, acct: F.user ?? "" }); }
  for (const f of by("Trash")) { const F = f.Fields ?? {}, t = ms(F.deletion_time_utc); if (t && F.original_path) events.push({ t, kind: "Deleted", text: base(F.original_path), acct: acctOfPath(F.user_home ?? F.original_path) }); }
  for (const f of by("Downloads")) { const F = f.Fields ?? {}, t = ms(F.start_utc); if (t && F.target_path) events.push({ t, kind: "Web", text: `Downloaded ${base(F.target_path)}`, acct: base(F.home_folder) }); }
  for (const f of by("Download Provenance (Quarantine)")) { const F = f.Fields ?? {}, t = ms(F.quarantined_utc); if (t && F.file_name) events.push({ t, kind: "Web", text: `Downloaded ${F.file_name}`, acct: "" }); }
  for (const f of by("Browsing History")) {
    const F = f.Fields ?? {}; let host = "";
    try { host = new URL(F.url).hostname.replace(/^www\./, ""); } catch { continue; }
    if (!host) continue;
    const a = base(F.home_folder), t = ms(F.visit_time_utc), s = sites.get(host) ?? sites.set(host, { host, pages: 0, last: null, browsers: new Set(), accts: new Set() }).get(host);
    s.pages++; if (F.browser) s.browsers.add(F.browser); if (a) s.accts.add(a); if (t && t > (s.last ?? 0)) s.last = t;
    if (t) events.push({ t, kind: "Web", text: String(F.title || host).slice(0, 90), acct: a });
  }
  for (const f of by("Search Terms")) {
    const F = f.Fields ?? {}, t = ms(F.searched_at_utc);
    if (!F.term) continue;
    searches.push({ term: F.term, t, acct: base(F.home_folder), browser: F.browser });
    if (t) events.push({ t, kind: "Search", text: `“${F.term}”`, acct: base(F.home_folder) });
  }
  for (const f of facts) {
    if (!/LNK|Jump ?List|^Recent Files \(XBEL\)$|^Recent Items \(MRU\)$/i.test(f.SubArtifact)) continue;
    const F = f.Fields ?? {}, p = F.target_path ?? F.path ?? (F.href ? safeDecode(String(F.href).replace(/^file:\/\//, "")) : null);
    if (!p || !DOC.test(p) || seenDoc.has(p.toLowerCase())) continue;
    seenDoc.add(p.toLowerCase());
    const t = ms(F.accessed_utc) ?? ms(F.visited_utc) ?? ms(F.modified_utc) ?? ms(F.created_utc), a = acctOfPath(F.source_file);
    docs.push({ path: p, t, acct: a, src: f.SubArtifact, vol: F.volume_label });
    if (t) events.push({ t, kind: "Opened", text: base(p), acct: a });
  }
  const usb = by("USB Device History").map((f) => { const F = f.Fields ?? {}; return { dev: String(F.physical_device || F.device_name || F.volume_name || "USB device").replace(/ \(serial.*/, ""), vendor: F.vendor, product: F.product, serial: F.serial_number, cap: F.capacity, mount: F.mount_point, vol: F.volume_name, first: ms(F.first_connected) ?? ms(F.last_connected), last: ms(F.last_connected), removed: ms(F.last_removed), count: Number(F.connection_count) || 0, times: list(F.connect_times).map(ms).filter((t) => t != null) }; });
  usb.forEach((u) => { u.times.forEach((t) => events.push({ t, kind: "USB", text: `${u.dev} connected`, acct: "" })); if (u.removed) events.push({ t: u.removed, kind: "USB", text: `${u.dev} removed`, acct: "" }); });
  const cloud = by("Cloud-Sync").map((f) => f.Fields ?? {});
  events.sort((a, b) => b.t - a.t);
  docs.sort((a, b) => (b.t ?? 0) - (a.t ?? 0)); progs.sort((a, b) => b.runs - a.runs);
  const model = buildActivity(by("Activity Day"));
  const ref = ms(cov?.Fields?.reference_time_utc) ?? events[0]?.t ?? Date.now();
  const accounts = [...new Set([...model.accounts, ...events.map((e) => e.acct), ...docs.map((d) => d.acct)].filter((a) => a && !/^(SYSTEM|NETWORK SERVICE|LOCAL SERVICE|localsystem|Unattributed)$/i.test(a)))].sort();
  return { events, progs, sites: [...sites.values()].sort((a, b) => b.pages - a.pages), searches: searches.sort((a, b) => (b.t ?? 0) - (a.t ?? 0)), docs, usb, cloud, model, ref, accounts, empty: !events.length && !usb.length && !cloud.length && !model.buckets.length };
}

export function renderUserActivity(host, facts) {
  host.classList.add("pv");
  const P = buildPerson(facts), S = { acct: "all" }, ENT = new Map(), cards = [];
  if (P.empty) { host.appendChild(none("No user activity records in this scan")); return { show() {} }; }
  const inR = (t, F) => { const d = RANGES.find((r) => r[0] === F.g.range)?.[2] ?? Infinity; return d === Infinity || (t != null && t <= P.ref && t >= P.ref - d * DAY); };
  const okA = (a) => S.acct === "all" || !a || a === S.acct;
  const entity = { open: (id) => ENT.get(id)?.open(), tip: (id) => ENT.get(id)?.tip ?? ["", []] };
  const reg = (id, title, rows, open) => { ENT.set(id, { tip: [title, rows], open }); return id; };
  const rangeFlt = { groups: [{ key: "range", label: "Show", opts: RANGES.map(([v, t]) => [v, t]) }] };
  const mk = (o) => { const c = Card(host, { mode: "dom", cls: "iv", entity, ...o }); cards.push(c); return c; };
  const bars = (rows, col) => { const mx = Math.max(1, ...rows.map((r) => r.v)); return h("div", { class: "iv-bars" }, rows.map((r) => h("button", { type: "button", class: "iv-bar", "data-ent": r.id }, [h("span", { class: "iv-bl" }, r.k), h("span", { class: "iv-bt" }, h("i", { style: `width:${(r.v / mx) * 100}%;background:${col}` })), h("span", { class: "mono" }, N(r.v))]))); };

  // account filter for the whole page
  const sel = h("select", { class: "cor-input", "aria-label": "Account", onChange: (e) => { S.acct = e.target.value; cards.forEach((c) => c.vis() && c.draw()); } }, [["all", "All accounts"], ...P.accounts.map((a) => [a, a])].map(([v, t]) => h("option", { value: v }, t)));
  const bar = h("div", { class: "iv-bar-top no-print" }, [h("label", {}, [h("span", { class: "mut" }, "Account "), sel])]);
  host.appendChild(bar);

  // last 7 days
  mk({ title: "Last 7 days", sub: `Up to ${dlabel(dkey(P.ref))}`, draw(zi) {
    const days = Array.from({ length: 7 }, (_, i) => dkey(P.ref - (6 - i) * DAY)), by = new Map(days.map((d) => [d, []]));
    P.events.filter((e) => okA(e.acct) && e.t <= P.ref).forEach((e) => by.get(dkey(e.t))?.push(e));
    const mx = Math.max(1, ...days.map((d) => by.get(d).length));
    zi.replaceChildren(h("div", { class: "iv-week" }, days.map((d) => { const ev = by.get(d), cnt = Object.keys(KIND).map((k) => [k, ev.filter((e) => e.kind === k).length]).filter(([, n]) => n);
      const id = reg(`day:${d}`, dlabel(d), [["Events", String(ev.length)], ...cnt.map(([k, n]) => [k, String(n)]), ["", "Click for the list"]], () => drawer("Day", dlabel(d), [ev.length ? h("div", { class: "iv-steps" }, ev.slice(0, 80).map((e) => h("div", { class: "iv-step" }, [h("span", { class: "mono" }, hm(e.t)), h("span", {}, [h("b", {}, e.kind), ` ${e.text}`])]))) : none("Nothing recorded this day")]));
      return h("button", { type: "button", class: "iv-day7", "data-ent": id }, [h("span", { class: "mut" }, dlabel(d).slice(0, 10)), h("b", { class: "mono" }, N(ev.length)), h("span", { class: "iv-mini", style: `width:${Math.max(10, (ev.length / mx) * 100)}%` }, cnt.map(([k, n]) => h("i", { style: `flex:${n};background:${KIND[k]}` })))]); })),
      h("div", { class: "leg", style: "margin-top:8px" }, Object.entries(KIND).map(([k, col]) => h("span", {}, [h("i", { class: "dot", style: `background:${col}` }), k]))));
  } });

  // timeline
  const kindsG = { key: "kind", label: "Kind", opts: [["all", "All"], ...Object.keys(KIND).map((k) => [k, k])] };
  mk({ title: "Timeline", sub: "Newest first.", flt: { groups: [kindsG, ...rangeFlt.groups] }, foot: null, draw(zi, F) {
    const ev = P.events.filter((e) => (F.g.kind === "all" || e.kind === F.g.kind) && okA(e.acct) && inR(e.t, F) && e.t <= P.ref);
    if (!ev.length) return zi.replaceChildren(none("No activity in this range"));
    const wrap = h("div", { class: "iv-rail" }); let last = "";
    ev.slice(0, 300).forEach((e, i) => {
      const d = dkey(e.t); if (d !== last) { last = d; wrap.appendChild(h("div", { class: "iv-dhead" }, dlabel(d))); }
      const id = reg(`ev:${i}`, e.kind, [["When", when(e.t)], ["Detail", e.text], ["Account", e.acct || "not recorded"]], () => drawer(e.kind, when(e.t), [kv([["When", when(e.t)], ["What", e.text], ["Account", e.acct || "not recorded"]])]));
      wrap.appendChild(h("button", { type: "button", class: "iv-line", "data-ent": id }, [h("span", { class: "mono iv-time" }, hm(e.t)), h("span", { class: "iv-stage", style: `color:${KIND[e.kind]}` }, e.kind), h("span", { class: "iv-text" }, e.text)]));
    });
    zi.replaceChildren(wrap, h("p", { class: "note" }, `${plural(ev.length, "event")}${ev.length > 300 ? "; the newest 300 are shown" : ""}. `), h("a", { class: "iv-link", href: "#correlation" }, "Linked findings: see in Correlation →"));
  } });

  // active hours (the engine's Activity Day counts)
  mk({ title: "Active hours", sub: "Recorded acts by weekday and hour.", draw(zi, F, c) {
    if (!P.model.buckets.length) return zi.replaceChildren(none("No dated acts were counted"));
    const g = Array.from({ length: 7 }, () => new Array(24).fill(0));
    for (const [d, row] of hoursByDay(P.model, S.acct)) row.forEach((n, hr) => { g[weekdayOf(d)][hr] += n; });
    const w = c.W(), L = 44, T = 20, cw = (w - L - 4) / 24, ch = 24, mx = Math.max(1, ...g.flat()), tot = g.flat().reduce((a, b) => a + b, 0), kids = [];
    [0, 3, 6, 9, 12, 15, 18, 21].forEach((hr) => kids.push(sv("text", { x: L + hr * cw + 2, y: 12 }, String(hr).padStart(2, "0"))));
    WD_ORDER.forEach((wd, r) => { kids.push(sv("text", { x: 0, y: T + r * ch + 16, class: "lab" }, WD[wd])); g[wd].forEach((n, hr) => {
      const id = reg(`hr:${wd}:${hr}`, `${WD[wd]} ${String(hr).padStart(2, "0")}:00`, [["Recorded acts", String(n)], ["Share", tot ? `${Math.round((100 * n) / tot)}%` : "0%"]], () => drawer("Hour", `${WD[wd]} ${String(hr).padStart(2, "0")}:00`, [kv([["Recorded acts", n], ["Account", S.acct === "all" ? "all accounts" : S.acct], ["Counted over", "every day in the scan"]])]));
      kids.push(sv("rect", { x: L + hr * cw + 1, y: T + r * ch + 1, width: cw - 2, height: ch - 2, rx: 3, fill: n ? "var(--color-glow-blue)" : "var(--color-bg-tertiary)", "fill-opacity": n ? 0.15 + (0.8 * n) / mx : 0.3, "data-ent": id, tabindex: "0", role: "button" })); }); });
    zi.replaceChildren(svg(w, T + 7 * ch + 6, kids), h("p", { class: "note" }, `${plural(tot, "recorded act")}. `), h("a", { class: "iv-link", href: "#correlation" }, "Calendar and quiet hours: see in Correlation →"));
  } });

  // sites and searches
  mk({ title: "Sites and searches", flt: rangeFlt, draw(zi, F) {
    const sites = P.sites.filter((s) => (S.acct === "all" || s.accts.has(S.acct) || !s.accts.size) && inR(s.last, F)).slice(0, 10), ss = P.searches.filter((x) => okA(x.acct) && inR(x.t, F)).slice(0, 12);
    if (!sites.length && !ss.length) return zi.replaceChildren(none("No browsing or searches in this range"));
    const rows = sites.map((s) => ({ k: s.host, v: s.pages, id: reg(`site:${s.host}`, s.host, [["History rows", String(s.pages)], ["Last visit", when(s.last)], ["Browser", [...s.browsers].join(", ")]], () => drawer("Site", s.host, [kv([["History rows", s.pages], ["Last visit", when(s.last)], ["Browser", [...s.browsers].join(", ")], ["Account", [...s.accts].join(", ")]])])) }));
    zi.replaceChildren(...[rows.length ? bars(rows, SER[1]) : none("No sites in this range"), ss.length ? h("div", {}, [h("p", { class: "cor-dlab" }, "Searches"), ...ss.map((x, i) => h("button", { type: "button", class: "iv-line", "data-ent": reg(`q:${i}`, `“${x.term}”`, [["When", when(x.t)], ["Browser", x.browser], ["Account", x.acct]], () => drawer("Search", when(x.t), [kv([["Term", x.term], ["When", when(x.t)], ["Browser", x.browser], ["Account", x.acct]])])) }, [h("span", { class: "iv-text" }, `“${x.term}”`), h("span", { class: "mut" }, x.t ? dkey(x.t) : "")]))]) : null,
      h("a", { class: "iv-link", href: "#machine-summary" }, "Network connections: see in Network →")].filter(Boolean));
  } });

  // documents opened
  mk({ title: "Documents opened", sub: "From shortcut and Jump List records; newest first.", flt: rangeFlt, draw(zi, F) {
    const ds = P.docs.filter((d) => okA(d.acct) && inR(d.t, F));
    if (!ds.length) return zi.replaceChildren(none("No documents opened in this range"));
    zi.replaceChildren(h("div", { class: "iv-bars" }, ds.slice(0, 12).map((d, i) => h("button", { type: "button", class: "iv-doc", "data-ent": reg(`doc:${i}`, base(d.path), [["Path", d.path], ["Last opened", when(d.t)], ["Source", d.src]], () => drawer("Document", base(d.path), [kv([["Path", d.path], ["Last opened", when(d.t)], ["Source", d.src], ["Account", d.acct], ["Volume", d.vol || "this computer"]])])) }, [h("span", { class: "iv-bl" }, base(d.path)), h("span", { class: "mut" }, d.t ? dkey(d.t) : "no time")]))), h("p", { class: "note" }, `${plural(ds.length, "document")}${ds.length > 12 ? "; the newest 12 are shown" : ""}.`));
  } });

  // USB sessions
  mk({ title: "USB sessions", flt: rangeFlt, draw(zi, F, c) {
    const timed = P.usb.filter((u) => u.first && inR(u.last ?? u.first, F)), untimed = P.usb.filter((u) => !u.first);
    if (!timed.length && !untimed.length) return zi.replaceChildren(none("No USB devices recorded"));
    const w = c.W(), L = Math.min(200, w * 0.28), R = w - 12, rh = 30, lo = Math.min(...timed.map((u) => u.first)) - 2 * DAY, hi = Math.max(...timed.map((u) => u.removed ?? u.last ?? u.first), lo + DAY) + 2 * DAY, X = (t) => L + ((t - lo) / (hi - lo)) * (R - L), kids = [];
    timed.forEach((u, i) => { const y = 24 + i * rh, a = u.first, b = Math.max(u.removed ?? 0, u.last ?? 0, a);
      const id = reg(`usb:${u.serial ?? u.dev}:${i}`, u.dev, [["Connections", String(u.count)], ["First connected", when(u.first)], ["Last removed", when(u.removed)], ["Capacity", u.cap]], () => drawer("USB device", u.dev, [kv([["Device", u.dev], ["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial], ["Capacity", u.cap], ["Drive letter", u.mount], ["Volume name", u.vol], ["Connections", u.count], ["First connected", when(u.first)], ["Last connected", when(u.last)], ["Last removed", when(u.removed)]]), dlab("Connection times"), pre(u.times.map(when))]));
      kids.push(sv("text", { x: 0, y: y + 13, class: "lab" }, u.dev.slice(0, Math.floor(L / 7))), sv("g", { "data-ent": id, tabindex: "0", role: "button", class: "iv-node" }, [sv("rect", { x: Math.max(L, X(a)), y: y + 2, width: Math.max(4, X(b) - Math.max(L, X(a))), height: 16, rx: 4, fill: SER[3], "fill-opacity": 0.4, stroke: SER[3] }), ...u.times.map((t) => sv("circle", { cx: X(t), cy: y + 10, r: 3, fill: "var(--color-text-primary)" }))])); });
    for (let i = 0; i <= 4; i++) { const t = lo + ((hi - lo) * i) / 4; kids.push(sv("text", { x: X(t), y: 10, "text-anchor": "middle", style: "font-size:10px" }, dkey(t))); }
    zi.replaceChildren(...[timed.length ? svg(w, 30 + timed.length * rh, kids) : null, untimed.length ? h("div", { class: "iv-chips" }, [h("span", { class: "mut" }, `${plural(untimed.length, "device")} with no connection times: `), ...untimed.map((u, i) => h("button", { type: "button", class: "chip sm", "data-ent": reg(`usbn:${i}`, u.dev, [["Serial", u.serial], ["", "No times in the record"]], () => drawer("USB device", u.dev, [kv([["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial]])])) }, u.dev))]) : null].filter(Boolean));
  } });

  // cloud accounts
  mk({ title: "Cloud accounts", draw(zi) {
    if (!P.cloud.length) return zi.replaceChildren(none("No cloud sync recorded"));
    zi.replaceChildren(h("div", { class: "iv-bars" }, P.cloud.map((x, i) => h("button", { type: "button", class: "iv-doc", "data-ent": reg(`cl:${i}`, x.app ?? x.provider ?? "Cloud", [["Record", x.record_type], ["Where", x.path ?? x.cloud_root]], () => drawer("Cloud sync", x.app ?? x.provider ?? "Cloud", [kv(Object.entries(x).slice(0, 14))])) }, [h("span", { class: "iv-bl" }, x.app ?? x.provider ?? "Cloud"), h("span", { class: "mut" }, x.record_type ?? "")]))));
  } });

  const show = () => cards.forEach((c) => c.layout());
  return { show };
}
