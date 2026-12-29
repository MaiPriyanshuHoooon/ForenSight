// System Summary: what this computer is, from static artifacts only (identity, volumes and encryption, accounts, security posture, coverage).
import { loading } from "../shell/motion.js";
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildConclusions } from "../../modules/machine-conclusions.js";
import { ABSENT } from "../../modules/correlation-ui.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../modules/field-labels.js";
import { cleanText } from "../shell/text.js";
import { sheet, sevPill, sectionNav, landOn } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { pageHead, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";
import { keyDetails } from "../../modules/key-details.js";
import { volumeLabel, foldFootprint, supportInfo } from "../../modules/mac-volumes.js";

const SYSTEM_NAME = /^(daemon|nobody|root|systemprofile|localservice|networkservice|_.*)$/i;
const chev = () => icon("chevron", "chev");
const kv = (k, v, sub) => el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v" }, [v, sub ? el("small", {}, sub) : null])]);
const kvb = (onClick, k, v, sub) => el("button", { type: "button", class: "kv", onClick }, [el("span", { class: "k" }, k), el("span", { class: "v rowpill" }, [el("span", {}, [v, sub ? el("small", {}, sub) : null]), chev()])]);
const sect = (title, rows) => el("section", { class: "sect kvs", "aria-label": title }, [el("div", {}, [el("h2", {}, title)]), el("div", {}, rows)]);
const day = (iso) => (iso ? fmtInstant(iso).slice(0, 10) : null);
const lastWord = (s) => String(s ?? "").split("\\").pop();

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("System Summary"), loading("Loading system summary…"));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.textContent = `Unable to load system summary. ${e?.message ?? e}`; return {}; }
  host.lastChild.remove();
  const subs = (name, mod) => facts.filter((f) => f.SubArtifact === name && (!mod || f.ModuleId === mod));
  const one = (name) => subs(name)[0]?.Fields ?? null;
  const toSub = (f) => { sheet.close(true); app.go(subRoute(f.ModuleId, f.SubArtifact)); };
  const openPage = (f) => (app.index.get(f.ModuleId)?.has(f.SubArtifact) ? el("button", { type: "button", class: "btn primary grow", onClick: () => toSub(f) }, `Open ${f.SubArtifact}`) : null);
  const fields = (F) => kvRows(Object.entries(F).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)]));
  const sections = [];

  // ---- identity ----
  const os = one("OS Install Info"), hw = one("Hardware Footprint"), meta = app.meta ?? {};
  const idRows = [];
  if (os?.computer_name) idRows.push(kv("Name", cleanText(os.computer_name)));
  if (os?.os_version) idRows.push(kv("System", cleanText(os.os_version), [os.display_version, os.build && !String(os.os_version).includes(os.build) ? `build ${os.build}` : null, os.edition].filter((x) => !ABSENT(x)).join(" · ") || null));
  if (os?.install_date_utc) idRows.push(kv("Installed", day(os.install_date_utc), /proxy/i.test(os.install_date_source ?? "") ? "Approximate: set-up file creation time" : null));
  if (os?.system_volume_formatted_utc) idRows.push(kv("System drive formatted", day(os.system_volume_formatted_utc), os.system_volume_formatted_note ?? "When the current system volume was created. An earlier format leaves no date."));
  if (os?.time_zone) idRows.push(kv("Time zone", os.time_zone, os.time_zone_utc_offset));
  if (hw) idRows.push(kv("Hardware", [hw.system_manufacturer, hw.model_name].filter((x) => !ABSENT(x)).join(" "), [hw.cpu_type, String(hw.physical_memory ?? "").replace(/\s*\(.*$/, "")].filter((x) => !ABSENT(x) && x).join(" · ") || null));
  const serial = hw?.serial_number ?? hw?.machine_guid ?? hw?.platform_uuid;
  if (serial) idRows.push(kv(hw?.serial_number ? "Serial number" : hw?.machine_guid ? "Machine GUID" : "Platform UUID", el("span", { class: "mono" }, serial)));
  if (meta.ScanStartUtc) idRows.push(kv("Examined", fmtInstant(new Date(meta.ScanStartUtc).toISOString()), meta.PrivilegeLevel));
  if (idRows.length) sections.push({ id: "identity", label: "Identity", el: sect("Identity", idRows) });

  // ---- first questions: cloud, remote access, USB, Bluetooth, AirDrop, applications, files ----
  const FIRST = 8;
  for (const g of keyDetails({ facts, meta, modules: app.shown, footprint: app.footprint })) {
    const line = (r) => (r.fact ? kvb(() => sheet.open({ title: r.k, sub: g.label, body: fields(r.fact.Fields), foot: openPage(r.fact) }), r.k, r.v, r.sub) : r.ex ? kvb(() => sheet.open({ title: r.k, sub: r.v, body: [h4("Examples"), preBox(r.ex)] }), r.k, r.v, r.sub) : kv(r.k, r.v, r.sub));
    const rows = g.state ? [kv(g.label, g.state)] : g.rows.slice(0, FIRST).map(line);
    if (g.rows.length > FIRST) { const more = el("button", { type: "button", class: "btn", style: "margin-top:12px", onClick: () => more.replaceWith(...g.rows.slice(FIRST).map(line)) }, `Show ${fmtN(g.rows.length - FIRST)} More`); rows.push(more); }
    sections.push({ id: g.id, label: g.label, el: sect(g.label, rows) });
  }

  // ---- volumes and encryption ----
  const volRows = [], seen = new Set();
  const critical = subs("Active Full-Disk Encryption", "analyzers.encryption");
  const hostOs = meta.HostOs;
  for (const f of subs("FDE Volume State")) {
    const F = f.Fields, key = `${F.os_provider}|${F.volume}`, name = volumeLabel(F.volume, hostOs);
    if (seen.has(key)) continue; seen.add(key);
    const on = F.fde_active === "true", hot = on && critical.some((c) => (c.Fields.volume ?? "") === (F.volume ?? ""));
    const dup = new RegExp(`^${String(F.os_provider ?? "").replace(/[^\\w]/g, ".")}\\s+is\\s+(on|off)\\.?$`, "i"), sub = !ABSENT(F.raw_status) && !dup.test(F.raw_status) ? F.raw_status : [F.conversion_status, F.protection_status, !ABSENT(F.encryption_method) && F.encryption_method !== "None" ? F.encryption_method : null].filter((x) => !ABSENT(x)).join(", ");
    volRows.push(kvb(() => sheet.open({ title: `${F.os_provider ?? "Disk encryption"} on ${name ?? "a volume"}`, sub: on ? "Full-Disk Encryption (FDE) active" : "Not encrypted", body: [critical[0] && hot ? el("div", { class: "sheet-meta" }, sevPill("critical", "fde")) : null, fields(F), hot && critical[0].Fields.note ? [h4("Note"), el("p", { class: "t-subhead c-2" }, critical[0].Fields.note)] : null].flat().filter(Boolean), foot: openPage(f) }),
      el("b", { class: "w6" }, name ?? "Volume"), el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [hot ? sevPill("critical", "fde") : null, `${F.os_provider ?? "Encryption"} ${on ? "on" : "off"}`]), sub || null));
  }
  // Apple support volumes: one folded line, every volume and recorded line still listed in its sheet
  const groups = foldFootprint(app.footprint ?? [], hostOs).filter((x) => x.group), mounts = [...new Set(groups.flatMap((g) => g.mounts))], lines = groups.flatMap((g) => g.group);
  if (mounts.length) {
    const line = (m) => `${supportInfo(m)[0]}  ${m}: ${supportInfo(m)[1]}`;
    volRows.push(kvb(() => sheet.open({ title: plural(mounts.length, "Apple system volume"), sub: "No user data", body: [preBox(mounts.map(line)), h4(`${plural(lines.length, "Scan Activity Log line")} about these volumes`), preBox(lines.map((e) => e.Detail))] }),
      `${mounts.length} Apple system volumes`, "No user data", "Boot, update, swap and Secure Enclave support. The swap volume can hold fragments of memory."));
  }
  const cont = facts.filter((f) => f.ModuleId === "analyzers.encryption" && /^(Potential )?Encrypted Container/.test(f.SubArtifact));
  if (cont.length) {
    const sure = cont.filter((f) => f.Severity === "High").length;
    volRows.push(kvb(() => sheet.open({ title: "Encrypted containers", sub: `${plural(cont.length, "file")} found`, body: [preBox(cont.map((f) => `${f.Fields.path ?? "Unknown path"}${f.Fields.entropy ? `  (entropy ${f.Fields.entropy})` : ""}`))], foot: openPage(cont[0]) }), "Encrypted containers", `${plural(cont.length, "file")} found`, sure ? `${sure} confirmed by history entries, the rest detected from file contents` : "Detected from file contents"));
  }
  if (volRows.length) sections.push({ id: "volumes", label: "Volumes and Encryption", el: sect("Volumes and Encryption", volRows) });

  // ---- accounts ----
  const logged = new Map(), last = new Map();
  for (const f of subs("Recently Logged-On Users")) { const u = lastWord(f.Fields.user).toLowerCase(); logged.set(u, (logged.get(u) ?? 0) + 1); if (f.Fields.key_last_write_utc) last.set(u, f.Fields.key_last_write_utc); }
  const accts = subs("User Accounts"), human = accts.filter((f) => !SYSTEM_NAME.test(f.Fields.username) && !/^system/.test(f.Fields.account_type ?? ""));
  const sys = accts.filter((f) => !human.includes(f));
  const acctRows = human.map((f) => { const F = f.Fields, u = String(F.username).toLowerCase(), n = logged.get(u);
    const generic = !F.account_type || /^(user account|local or domain user)$/i.test(F.account_type), act = [last.has(u) ? `Last signed in ${day(last.get(u))}` : F.profile_hive_last_write_utc ? `Profile last used ${day(F.profile_hive_last_write_utc)}` : null, n && !last.has(u) ? `${plural(n, "session")} recorded` : null].filter(Boolean).join(" · ");
    return kv(el("b", { class: "w6" }, cleanText(F.username)), act || (generic ? "No sign-in recorded" : F.account_type), act && !generic ? F.account_type : null); });
  if (sys.length) acctRows.push(kv("System Accounts", sys.map((f) => f.Fields.username).join(", ")));
  if (acctRows.length) sections.push({ id: "accounts", label: "Accounts", el: sect("Accounts", acctRows) });

  // ---- security posture ----
  const posRows = [], fw = subs("Firewall").filter((f) => f.Fields.record_type === "State"), allowed = subs("Firewall").filter((f) => f.Fields.record_type === "Allowed App").length;
  if (fw.length) {
    const st = (f) => String(f.Fields.state).toLowerCase(), isOn = (f) => st(f) === "on" || st(f) === "enabled";
    const off = fw.filter((f) => !isOn(f));
    posRows.push(kv("Firewall", !off.length ? "On" : off.length === fw.length ? "Off" : `Off for ${off.map((f) => f.Fields.profile).join(", ")}`, fw.length > 1 ? (off.length ? `On for ${fw.filter(isOn).map((f) => f.Fields.profile).join(", ")}` : "All profiles") : [fw[0].Fields.stealth_mode === "on" ? "Stealth mode on" : "Stealth mode off", allowed ? `${plural(allowed, "app")} allowed incoming` : null].filter(Boolean).join(" · ")));
  }
  const gk = one("Gatekeeper Configuration");
  if (gk && !ABSENT(gk.gatekeeper_enabled)) posRows.push(kv("Gatekeeper", /^(yes|true|on|enabled)$/i.test(gk.gatekeeper_enabled) ? "On" : "Off"));
  if (posRows.length) sections.push({ id: "posture", label: "Security Settings", el: sect("Security Settings", posRows) });

  // ---- coverage ----
  const names = (l) => l.title;
  const concl = buildConclusions({ facts, modules: app.shown, truncations: app.truncations });
  const quiet = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state !== "unassessed"), un = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state === "unassessed");
  const stopped = app.shown.filter((m) => !m.IsAnalyzer && (m.NotRun || m.IncompleteReason));
  const cut = (app.truncations ?? []).filter((t) => t.Total > t.Carried);
  const covRows = [];
  if (quiet.length) covRows.push(kv("Checked, Nothing Found", quiet.map(names).join(", ")));
  const nx = [...un.map((s) => kv(names(s), "Not assessed", "The module for this item did not run")),
    ...stopped.map((m) => kv(m.DisplayName ?? m.Id, m.NotRun ? "Not run" : "Completed with errors", cleanText(String(m.IncompleteReason ?? "").replace(/^Not run: /, "")))),
    ...(cut.length ? [kvb(() => sheet.open({ title: "Artifacts Trimmed from This File", body: preBox(cut.map((t) => `${t.SubArtifact}: ${fmtN(t.Carried)} of ${fmtN(t.Total)}${t.PerSource ? ` (${t.PerSource})` : ""}`)) }), "Trimmed from This File", plural(cut.length, "artifact type"), "All kept in facts.json")] : [])];
  covRows.push(...nx);
  if (covRows.length) sections.push({ id: "coverage", label: "Scan Coverage", el: sect("Scan Coverage", covRows) });

  const fdeOn = [...new Set(subs("FDE Volume State").filter((f) => f.Fields.fde_active === "true").map((f) => f.Fields.os_provider).filter(Boolean))];
  const lead = [subs("FDE Volume State").length ? (fdeOn.length ? `${fdeOn.join(", ")} on` : "No volume encrypted") : null, human.length ? plural(human.length, "user account") : null, fw.length && fw.every((f) => !/^(on|enabled)$/i.test(f.Fields.state)) ? "Firewall off" : null].filter(Boolean).join(" · ");
  if (lead) host.firstChild.replaceWith(pageHead("System Summary", lead));
  host.append(sectionNav(sections));
  if (args[0]) setTimeout(() => landOn(document.getElementById(args[0])), 60);
  return {};
}
