// App shelf: installed software as tiles in interest sections (category sub-artifacts merge onto the tile); package history becomes a dated ledger.
import { el, icon, chip, sevPill, isScored, fmtBytes } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";
import { specGroups, showValue, flagEl, CODE_LIKE } from "./spec-sheet.js";
import { fieldLabelFor } from "../../../modules/field-labels.js";
import { fx, msOf, monogram, searchBox, shortDay, dayKey, dayLabel, nice, trunc, modulesWith } from "./shared.js";

const PAGE = 80;
const SECTIONS = ["Stalkerware", "Dark-web", "Encryption and anti-forensics", "VPN", "Crypto wallets", "P2P", "Messaging", "Virtual machines", "Cloud sync", "Gaming", "Everything else"];
const CAT = { "Known Stalkerware Package": "Stalkerware", "Dark-Web Apps": "Dark-web", "Encryption & Anti-Forensics": "Encryption and anti-forensics", "VPN Apps": "VPN", "Crypto Wallet Apps": "Crypto wallets", "P2P Apps": "P2P", "Messaging Apps": "Messaging", "Virtual Machine Apps": "Virtual machines", "Cloud-Sync": "Cloud sync", "Gaming Apps": "Gaming" };
const norm = (s) => String(s ?? "").toLowerCase().replace(/\.app$/, "").replace(/[^a-z0-9]/g, "");
const same = (a, b) => a && b && (a === b || (Math.min(a.length, b.length) >= 4 && (a.includes(b) || b.includes(a))));
const dateOf = (f) => { const v = fx(f, "installed_on", "install_date", "last_modified", "last_update_utc"); if (!v) return null; const m = /^(\d{4})(\d\d)(\d\d)$/.exec(v); const t = m ? Date.UTC(+m[1], m[2] - 1, +m[3]) : msOf(v); return t && t > Date.UTC(1990, 0, 1) ? t : null; };
const SKIP = new Set(["category", "matched_name", "path", "app", "record_type", "finding_refs", "matchType", "signatureVerified", "onRemovableMedia", "sourceVolume", "size_bytes", "created_utc", "modified_utc", "accessed_utc", "config_source", "resume_source", "registry_source", "info_hash", "config_path", "timestamp_meaning", "tor_last_written_raw"]);
const isCat = (sub) => Object.hasOwn(CAT, sub); // file-type sub-artifacts (Gaming Apps, P2P Apps...) read as app cards at any count
export const viable = (facts) => (facts[0]?.SubArtifact === "Package History (dpkg/apt)" ? facts.some((f) => / (install|upgrade|remove|purge) /.test(f.Fields?.raw_line ?? "")) : isCat(facts[0]?.SubArtifact) || facts.length >= 6);

function facets(x) {
  const t = x.record_type, out = [];
  if (t === "vpn profile") out.push(x.vpn_type, x.protocol, x.endpoint_count ? `${x.endpoint_count} endpoint(s)` : null, x.provider_hint);
  else if (t === "tor configuration") out.push(String(x.uses_bridges) === "true" ? `Uses bridges (${x.bridge_count ?? "?"})` : "No bridges", x.tor_version, x.tor_last_written_utc ? `Config written ${shortDay(msOf(x.tor_last_written_utc))}` : null);
  else if (t === "torrent activity") out.push(x.torrent_name, x.bytes_downloaded ? `${fmtBytes(Number(x.bytes_downloaded))} downloaded` : null, x.share_ratio ? `ratio ${x.share_ratio}` : null);
  else if (t === "anti-forensic tool config") out.push(x.enabled_cleaner_count ? `${x.enabled_cleaner_count} cleaners enabled` : null, String(x.free_space_overwrite_enabled) === "True" ? "Free-space overwrite on" : null, String(x.secure_shred_enabled) === "True" ? "Secure shred on" : null);
  else if (t === "vm inventory") out.push(x.vm_name, x.state, String(x.is_clone).toLowerCase() === "true" ? "Clone" : null);
  else if (t === "gaming account") out.push(x.platform, x.persona_name ? `Persona ${x.persona_name}` : null, x.steam_id64);
  else for (const [k, v] of Object.entries(x)) { if (out.length >= 3) break; if (!SKIP.has(k) && v != null && v !== "" && typeof v !== "object" && String(v).length < 50) out.push(`${nice(k)}: ${v}`); }
  return out.filter(Boolean).map((s) => trunc(s, 48));
}
const PROV = { identified_developer: "Identified developer", app_store: "App Store", mac_app_store: "App Store", notarized: "Notarized developer", unidentified: "Unidentified developer" };
const provOf = (x) => x.obtained_from ? (PROV[x.obtained_from] ?? nice(x.obtained_from)) : x.install_type ? nice(x.install_type) : (x.installer ? String(x.installer) : null);

function baseTile(f, sub) {
  const x = f.Fields;
  if (isCat(sub)) {
    const nm = x.app ?? x.tool ?? x.client ?? x.profile_name ?? x.platform ?? x.vm_name ?? x.hypervisor ?? x.provider ?? x.matched_name ?? (x.tor_version ? "Tor Browser" : null) ?? nice(x.record_type ?? sub), item = x.record_type === "installed item";
    return { f, cat: true, facts: [f], name: String(nm), ver: null, pub: null, prov: item ? "Found on disk" : null, section: nice(x.record_type ?? CAT[sub]).replace(/^Vm\b/, "VM"), flags: x.finding_refs ? ["Linked to a finding"] : [], facets: [...(item ? [] : facets(x)), x.path ? trunc(x.path, 48) : null].filter(Boolean), t: msOf(x.modified_utc ?? x.config_last_written_utc), sev: isScored(f) ? f : null };
  }
  if (sub === "Extensions") return { f, facts: [f], name: fx(f, "name") ?? x.extension_id, ver: fx(f, "version"), pub: [x.profile, x.home_folder].filter(Boolean).join(" · "), prov: x.from_webstore === "False" ? "Not from the web store" : x.from_webstore === "True" ? "Web Store" : null, section: x.browser ?? "Extensions", flags: [x.state, x.installed_on_disk === "False" ? "Not on disk" : null].filter(Boolean), facets: x.description ? [trunc(x.description, 90)] : [], t: msOf(x.added_utc), sev: isScored(f) ? f : null };
  const perms = x.granted_permissions ? String(x.granted_permissions).split(/[;,|]/).filter(Boolean).length : 0;
  return { f, facts: [f], name: fx(f, "name", "application") ?? fx(f, "package") ?? "(unnamed)", ver: fx(f, "version"), pub: fx(f, "publisher"), prov: provOf(x), section: "Everything else", flags: [x.risk_indicator ? nice(x.risk_indicator) : null, perms ? `${perms} permissions` : null, x.finding_refs ? "Linked to a finding" : null].filter(Boolean), facets: [], t: dateOf(f), sev: isScored(f) ? f : null, id: fx(f, "package", "name") };
}

export function mount(host, app, ctx) {
  return ctx.subArtifact === "Package History (dpkg/apt)" ? history(host, app, ctx) : shelf(host, app, ctx);
}

function shelf(host, app, ctx) {
  const open = opener(app), sub = ctx.subArtifact, installed = sub === "Installed Applications";
  const tiles = ctx.facts.map((f) => baseTile(f, sub));
  for (const t of tiles) t.n = norm(t.name);
  const st = { sec: new Set(), prov: new Set(), flagged: false, q: "", lim: new Map(), more: false };
  let dead = false;
  const secs = () => (installed ? SECTIONS : [...new Set(tiles.map((t) => t.section))].sort());

  if (installed) {
    Promise.all(Object.entries(CAT).map(async ([s, label]) => ({ label, facts: (await Promise.all(modulesWith(app, s).map((m) => app.subFacts(m, s).catch(() => [])))).flat() }))).then((res) => {
      for (const { label, facts } of res) for (const f of facts) {
        const x = f.Fields, names = [x.app, x.matched_name, x.tool, x.client, x.platform, x.hypervisor, x.provider_hint, x.provider, x.tor_version ? "Tor Browser" : null].map(norm).filter(Boolean);
        const hit = tiles.find((t) => t.n && names.some((n) => same(n, t.n)));
        const isItem = x.record_type === "installed item" || (x.app && !x.record_type);
        if (hit) { hit.section = label; hit.facts.push(f); if (!isItem) hit.facets.push(...facets(x)); if (x.finding_refs && !hit.flags.includes("Linked to a finding")) hit.flags.push("Linked to a finding"); continue; }
        const nm = x.app ?? x.tool ?? x.client ?? x.profile_name ?? x.platform ?? x.vm_name ?? x.hypervisor ?? x.provider ?? (x.tor_version ? "Tor Browser" : null) ?? nice(x.record_type ?? label);
        tiles.push({ f, facts: [f], name: String(nm), n: norm(nm), ver: null, pub: null, prov: isItem ? "Found on disk, not in the package list" : nice(x.record_type ?? "Configuration"), section: label, flags: x.finding_refs ? ["Linked to a finding"] : [], facets: isItem ? [] : facets(x), t: msOf(x.modified_utc ?? x.config_last_written_utc), sev: isScored(f) ? f : null });
      }
      if (!dead) { rebuildBar(); draw(); }
    });
  }

  const barHost = el("div", { class: "av-bar" }), body = el("div", {});
  host.append(barHost, body);
  const redo = () => { st.lim.clear(); draw(); };
  function rebuildBar() {
    const secN = new Map(); tiles.forEach((t) => secN.set(t.section, (secN.get(t.section) ?? 0) + 1));
    const provN = new Map(); tiles.forEach((t) => t.prov && provN.set(t.prov, (provN.get(t.prov) ?? 0) + 1));
    barHost.hidden = !installed && tiles.length < 6; // a handful of apps needs no filters
    barHost.replaceChildren(...[
      ...(secN.size > 1 ? secs().filter((s) => secN.has(s)).map((s) => chip(s, st.sec.has(s), (on) => { on ? st.sec.add(s) : st.sec.delete(s); redo(); }, secN.get(s))) : []),
      ...[...provN].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([p, n]) => chip(p, st.prov.has(p), (on) => { on ? st.prov.add(p) : st.prov.delete(p); redo(); }, n)),
      chip("Flagged only", st.flagged, (on) => { st.flagged = on; redo(); }, tiles.filter((t) => t.flags.some((f) => /finding|sideload|risk/i.test(f)) || t.sev).length),
      el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search apps"),
    ]);
  }
  const isFlag = (t) => t.sev || t.flags.some((f) => /finding|sideload|risk/i.test(f));

  // every non-empty field of a file-type app record, grouped like the spec sheet (Details / Settings / Times / long values)
  function fieldsEl(f) {
    const g = specGroups(f), kv = (title, items, fmt) => items.length ? el("div", { class: "sf-grp" }, [el("h4", {}, title), el("dl", { class: "ss-kv" }, items.flatMap(([k, v]) => [el("dt", {}, fieldLabelFor(k)), el("dd", {}, fmt ? fmt(v) : showValue(k, v))]))]) : null;
    return el("div", { class: "sf-all" }, [kv("Details", g.rest), kv("Settings", g.flags, flagEl), kv("Times", g.dates), ...g.longs.map(([k, v]) => el("div", { class: "sf-grp" }, [el("h4", {}, fieldLabelFor(k)), CODE_LIKE.test(showValue(k, v)) ? el("pre", { class: "vw-pre" }, showValue(k, v)) : el("p", { class: "ss-prose" }, showValue(k, v))]))].filter(Boolean));
  }
  // provenance, flags and facts read as one bullet list (the blue-dot style), never as grey chips
  function bullets(t) {
    const items = [...new Set([t.prov, ...t.flags.slice(0, 3), ...(t.cat ? [] : t.facets.slice(0, 4))].filter(Boolean))];
    return items.length ? el("ul", { class: "sf-facets" }, items.map((x) => el("li", {}, x))) : null;
  }
  function tileEl(t, list, terms) {
    const b = el(t.cat ? "div" : "button", { ...(t.cat ? { role: "button", tabindex: "0" } : { type: "button" }), class: `sf-tile${t.cat ? " all" : ""}` }, [
      el("div", { class: "sf-top" }, [monogram(t.name), el("div", { class: "sf-id" }, [el("b", { class: "sf-name" }, highlight(trunc(t.name, 48), terms, [], [])), el("div", { class: "av-meta sf-line" }, [t.ver, t.pub].filter(Boolean).join(" · ") || " ")]), t.sev ? sevPill(t.sev) : null]),
      bullets(t),
      t.cat ? fieldsEl(t.f) : null,
      t.t && !t.cat ? el("div", { class: "av-meta" }, `${installed ? "Installed or changed" : "Added"} ${shortDay(t.t)}`) : null,
    ]);
    if (t.cat) b.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); b.click(); } });
    b.addEventListener("click", () => open(t.f, t.facts.length > 1 ? t.facts : list.map((z) => z.f), { title: t.name, subtitle: [t.section, t.prov].filter(Boolean).join(" · ") }));
    return b;
  }
  function draw() {
    const terms = st.q ? [st.q] : [];
    const list = tiles.filter((t) => (!st.sec.size || st.sec.has(t.section)) && (!st.prov.size || st.prov.has(t.prov)) && (!st.flagged || isFlag(t)) && (!st.q || `${t.name} ${t.pub ?? ""} ${t.prov ?? ""}`.toLowerCase().includes(st.q)));
    const order = secs(), bySec = new Map(); for (const t of list) (bySec.get(t.section) ?? bySec.set(t.section, []).get(t.section)).push(t);
    const only = bySec.size === 1, nodes = [];
    for (const s of order.filter((o) => bySec.has(o))) {
      const l = bySec.get(s).sort((a, b) => (isFlag(b) - isFlag(a)) || a.name.localeCompare(b.name)), lim = st.lim.get(s) ?? PAGE;
      const collapsed = s === "Everything else" && installed && !only && !st.more && !st.q && !st.sec.has(s);
      if (!(only && !installed)) nodes.push(el("div", { class: "sf-sec" }, [el("h3", {}, s), el("span", { class: "av-meta" }, `${fmtN(l.length)} app${l.length === 1 ? "" : "s"}`), collapsed ? el("button", { type: "button", class: "vw-btn", onClick: () => { st.more = true; draw(); } }, "Show") : null]));
      if (collapsed) continue;
      nodes.push(el("div", { class: `sf-grid${Math.min(l.length, lim) > 12 ? " sf-scroll" : ""}` }, l.slice(0, lim).map((t) => tileEl(t, l, terms))));
      if (l.length > lim) nodes.push(el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim.set(s, lim + PAGE); draw(); } }, `Show more (${fmtN(l.length - lim)})`));
    }
    body.replaceChildren(...(nodes.length ? nodes : [el("div", { class: "av-empty" }, "No app matches.")]));
  }
  rebuildBar(); draw();
  return { destroy() { dead = true; } };
}

function history(host, app, ctx) {
  const open = opener(app);
  const ev = ctx.facts.map((f) => { const m = /^(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s+(install|upgrade|remove|purge)\s+(\S+)\s+(\S+)\s+(\S+)/.exec(fx(f, "raw_line") ?? ""); return m ? { f, t: Date.parse(`${m[1]}T${m[2]}Z`), act: m[3], pkg: m[4].replace(/:[a-z0-9]+$/, ""), from: m[5], to: m[6] } : null; }).filter(Boolean).sort((a, b) => b.t - a.t);
  const acts = [...ev.reduce((m, e) => m.set(e.act, (m.get(e.act) ?? 0) + 1), new Map())];
  const st = { acts: new Set(), q: "" };
  host.appendChild(el("div", { class: "av-bar" }, [...acts.map(([a, n]) => chip(nice(a), false, (on) => { on ? st.acts.add(a) : st.acts.delete(a); draw(); }, n)), el("span", { class: "grow" }), searchBox((q) => { st.q = q; draw(); }, "Search packages")]));
  const stage = el("div", { class: "av-stage tl-stage" }); host.appendChild(stage);
  const removed = new Set(ev.filter((e) => /remove|purge/.test(e.act)).map((e) => e.pkg));
  function draw() {
    const list = ev.filter((e) => (!st.acts.size || st.acts.has(e.act)) && (!st.q || e.pkg.includes(st.q))), nodes = []; let day = null, wrap = null;
    for (const e of list) {
      const d = dayKey(e.t);
      if (d !== day) { day = d; nodes.push(el("div", { class: "tl-day" }, el("b", {}, dayLabel(d)))); wrap = el("div", { class: "tl-wrap" }); nodes.push(wrap); }
      const r = el("div", { class: "tl-row", role: "button", tabindex: "0", style: `--lane:${e.act === "install" ? "var(--sev-low)" : e.act === "upgrade" ? "var(--tint)" : "var(--label-4)"}` }, [
        el("div", { class: "tl-time" }, new Date(e.t).toISOString().slice(11, 16)), el("div", { class: "tl-ico" }, icon(e.act === "install" ? "plus" : e.act === "upgrade" ? "up" : "minus", 15)),
        el("div", { class: "tl-main" }, [el("div", { class: "tl-text" }, [el("b", {}, e.pkg), ` ${e.act === "install" ? "installed" : e.act === "upgrade" ? "upgraded" : e.act === "remove" ? "removed" : "purged"}`]), el("div", { class: "av-meta" }, e.act === "upgrade" ? `${e.from} to ${e.to}` : (e.to !== "<none>" ? e.to : e.from))]),
        el("div", { class: "tl-end" }, [removed.has(e.pkg) && e.act === "install" ? el("span", { class: "tl-out" }, "Later removed") : null])]);
      r.addEventListener("click", () => open(e.f, list.map((z) => z.f), { title: `${e.pkg} ${e.act}`, subtitle: "Package history" })); wrap.appendChild(r);
    }
    stage.replaceChildren(...(nodes.length ? nodes : [el("div", { class: "av-empty" }, "No package event matches.")]));
  }
  draw();
  return { destroy() {} };
}
