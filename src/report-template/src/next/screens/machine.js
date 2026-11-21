// System Summary: what this computer is, from static artefacts only (identity, volumes and encryption, accounts, security posture, coverage).
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildConclusions } from "../../modules/machine-conclusions.js";
import { ABSENT } from "../../modules/correlation-ui.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../modules/field-labels.js";
import { cleanText } from "../shell/text.js";
import { sheet, sevPill, sectionNav, landOn } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { pageHead, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";
import { volumeLabel, foldFootprint, supportInfo } from "../../modules/mac-volumes.js";

const SYSTEM_NAME = /^(daemon|nobody|root|systemprofile|localservice|networkservice|_.*)$/i;
const chev = () => icon("chevron", "chev");
const kv = (k, v, sub) => el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v" }, [v, sub ? el("small", {}, sub) : null])]);
const kvb = (onClick, k, v, sub) => el("button", { type: "button", class: "kv", onClick }, [el("span", { class: "k" }, k), el("span", { class: "v rowpill" }, [el("span", { style: "text-align:right" }, [v, sub ? el("small", {}, sub) : null]), chev()])]);
const sect = (title, lead, rows) => el("section", { class: "sect kvs", "aria-label": title }, [el("div", {}, [el("h2", {}, title), lead ? el("p", { class: "lead" }, lead) : null]), el("div", {}, rows)]);
const day = (iso) => (iso ? fmtInstant(iso).slice(0, 10) : null);
const lastWord = (s) => String(s ?? "").split("\\").pop();

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("System Summary", "Identity, encryption, accounts and security settings."), el("p", { class: "t-subhead c-3" }, "Loading system summary…"));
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
  if (os?.time_zone) idRows.push(kv("Time zone", os.time_zone, os.time_zone_utc_offset));
  if (hw) idRows.push(kv("Hardware", [hw.system_manufacturer, hw.model_name].filter((x) => !ABSENT(x)).join(" "), [hw.cpu_type, String(hw.physical_memory ?? "").replace(/\s*\(.*$/, "")].filter((x) => !ABSENT(x) && x).join(" · ") || null));
  const serial = hw?.serial_number ?? hw?.machine_guid ?? hw?.platform_uuid;
  if (serial) idRows.push(kv(hw?.serial_number ? "Serial number" : hw?.machine_guid ? "Machine GUID" : "Platform UUID", el("span", { class: "mono" }, serial)));
  if (meta.ScanStartUtc) idRows.push(kv("Examined", fmtInstant(new Date(meta.ScanStartUtc).toISOString()), meta.PrivilegeLevel));
  if (idRows.length) sections.push({ id: "identity", label: "Identity", el: sect("Identity", "Names and identifiers the machine reports.", idRows) });

  // ---- volumes and encryption ----
  const volRows = [], seen = new Set();
  const critical = subs("Active Full-Disk Encryption", "analyzers.encryption");
  const hostOs = meta.HostOs;
  for (const f of subs("FDE Volume State")) {
    const F = f.Fields, key = `${F.os_provider}|${F.volume}`, name = volumeLabel(F.volume, hostOs);
    if (seen.has(key)) continue; seen.add(key);
    const on = F.fde_active === "true", hot = on && critical.some((c) => (c.Fields.volume ?? "") === (F.volume ?? ""));
    const sub = !ABSENT(F.raw_status) ? F.raw_status : [F.conversion_status, F.protection_status, !ABSENT(F.encryption_method) && F.encryption_method !== "None" ? F.encryption_method : null].filter((x) => !ABSENT(x)).join(", ");
    volRows.push(kvb(() => sheet.open({ title: `${F.os_provider ?? "Disk encryption"} on ${name ?? "a volume"}`, sub: on ? "Full-Disk Encryption (FDE) active" : "Not encrypted", body: [critical[0] && hot ? el("div", { class: "sheet-meta" }, sevPill("critical", "fde")) : null, fields(F), hot && critical[0].Fields.note ? [h4("Note"), el("p", { class: "t-subhead c-2" }, critical[0].Fields.note)] : null].flat().filter(Boolean), foot: openPage(f) }),
      el("b", { class: "w6" }, name ?? "Volume"), el("span", { class: "rowpill" }, [hot ? sevPill("critical", "fde") : null, el("span", { class: "c-2" }, `${F.os_provider ?? "Encryption"} ${on ? "on" : "off"}`)]), sub));
  }
  // Apple support volumes: one folded line, every volume and recorded line still listed in its sheet
  const groups = foldFootprint(app.footprint ?? [], hostOs).filter((x) => x.group), mounts = [...new Set(groups.flatMap((g) => g.mounts))], lines = groups.flatMap((g) => g.group);
  if (mounts.length) {
    const line = (m) => `${supportInfo(m)[0]}  ${m}: ${supportInfo(m)[1]}`;
    volRows.push(kvb(() => sheet.open({ title: plural(mounts.length, "Apple system volume"), sub: "No user data", body: [preBox(mounts.map(line)), h4(`${plural(lines.length, "Scan Activity Log line")} about these volumes`), preBox(lines.map((e) => e.Detail))] }),
      `${mounts.length} Apple system volumes`, "no user data", "Boot, update, swap and Secure Enclave support. The swap volume can hold fragments of memory."));
  }
  const cont = facts.filter((f) => f.ModuleId === "analyzers.encryption" && /^(Potential )?Encrypted Container/.test(f.SubArtifact));
  if (cont.length) {
    const sure = cont.filter((f) => f.Severity === "High").length;
    volRows.push(kvb(() => sheet.open({ title: "Encrypted containers", sub: `${plural(cont.length, "file")} found`, body: [preBox(cont.map((f) => `${f.Fields.path ?? "Unknown path"}${f.Fields.entropy ? `  (entropy ${f.Fields.entropy})` : ""}`))], foot: openPage(cont[0]) }), "Encrypted containers", `${plural(cont.length, "file")} found`, sure ? `${sure} confirmed by history entries, the rest detected from file contents` : "Detected from file contents"));
  }
  if (volRows.length) sections.push({ id: "volumes", label: "Volumes and Encryption", el: sect("Volumes and Encryption", "Encrypted volumes and containers.", volRows) });

  // ---- accounts ----
  const logged = new Map(), last = new Map();
  for (const f of subs("Recently Logged-On Users")) { const u = lastWord(f.Fields.user).toLowerCase(); logged.set(u, (logged.get(u) ?? 0) + 1); if (f.Fields.key_last_write_utc) last.set(u, f.Fields.key_last_write_utc); }
  const accts = subs("User Accounts"), human = accts.filter((f) => !SYSTEM_NAME.test(f.Fields.username) && !/^system/.test(f.Fields.account_type ?? ""));
  const sys = accts.filter((f) => !human.includes(f));
  const acctRows = human.map((f) => { const F = f.Fields, u = String(F.username).toLowerCase(), n = logged.get(u);
    return kv(el("b", { class: "w6" }, cleanText(F.username)), F.account_type === "local or domain user" ? "Local or domain user" : F.account_type ?? "User account", [last.has(u) ? `Last signed in ${day(last.get(u))}` : F.profile_hive_last_write_utc ? `Profile last used ${day(F.profile_hive_last_write_utc)}` : null, n && !last.has(u) ? `${plural(n, "session")} recorded` : null].filter(Boolean).join(" · ") || null); });
  if (sys.length) acctRows.push(kv("System Accounts", `${sys.length}`, sys.map((f) => f.Fields.username).join(", ")));
  if (acctRows.length) sections.push({ id: "accounts", label: "Accounts", el: sect("Accounts", "Accounts that can sign in.", acctRows) });

  // ---- security posture ----
  const posRows = [], fw = subs("Firewall").filter((f) => f.Fields.record_type === "State"), allowed = subs("Firewall").filter((f) => f.Fields.record_type === "Allowed App").length;
  if (fw.length) {
    const st = (f) => String(f.Fields.state).toLowerCase(), isOn = (f) => st(f) === "on" || st(f) === "enabled";
    const off = fw.filter((f) => !isOn(f));
    posRows.push(kv("Firewall", !off.length ? "On" : off.length === fw.length ? "Off" : `Off for ${off.map((f) => f.Fields.profile).join(", ")}`, fw.length > 1 ? (off.length ? `On for ${fw.filter(isOn).map((f) => f.Fields.profile).join(", ")}` : "All profiles") : [fw[0].Fields.stealth_mode === "on" ? "Stealth mode on" : "Stealth mode off", allowed ? `${plural(allowed, "app")} allowed incoming` : null].filter(Boolean).join(" · ")));
  }
  const gk = one("Gatekeeper Configuration");
  if (gk && !ABSENT(gk.gatekeeper_enabled)) posRows.push(kv("Gatekeeper", /^(yes|true|on|enabled)$/i.test(gk.gatekeeper_enabled) ? "On" : "Off"));
  const cp = subs("Machine Posture", "analyzers.posture")[0];
  if (cp) { const F = cp.Fields; posRows.push(kvb(() => sheet.open({ title: "Concealment Indicators", sub: `${F.concealment_indicator_count} corroborating`, body: [h4("Indicators"), el("ol", { class: "t-subhead c-2", style: "padding-left:20px;margin:0" }, String(F.indicators ?? "").split(/;\s*/).filter(Boolean).map((x) => el("li", {}, x))), h4("Evidence"), preBox(String(F.evidence ?? "").split("\n")), F.scoring_note ? el("p", { class: "t-footnote c-3" }, F.scoring_note) : null].filter(Boolean) }), "Concealment Indicators", `${F.concealment_indicator_count} corroborating`, "Each is ordinary alone; together they limit examination.")); }
  if (posRows.length) sections.push({ id: "posture", label: "Security Settings", el: sect("Security Settings", "Protections configured on the machine.", posRows) });

  // ---- coverage ----
  const names = (l) => l.title;
  const concl = buildConclusions({ facts, modules: app.shown, truncations: app.truncations });
  const quiet = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state !== "unassessed"), un = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state === "unassessed");
  const stopped = app.shown.filter((m) => !m.IsAnalyzer && (m.NotRun || m.IncompleteReason));
  const cut = (app.truncations ?? []).filter((t) => t.Total > t.Carried);
  const covRows = [];
  if (quiet.length) covRows.push(el("h3", { class: "sub-h", style: "margin-top:0" }, "Checked, Nothing Found"), ...quiet.map((s) => kv(names(s), "Nothing found")));
  const nx = [...un.map((s) => kv(names(s), "Not assessed", "The module for this item did not run")),
    ...stopped.map((m) => { const why = cleanText(String(m.IncompleteReason ?? "").replace(/^Not run: /, "")); const n = kv(m.DisplayName ?? m.Id, m.NotRun ? "Not run" : "Completed with errors", why); const sm = n.querySelector("small"); if (sm) { sm.className = "one"; n.title = why; } return n; }),
    ...(cut.length ? [kvb(() => sheet.open({ title: "Artefacts Trimmed from This File", sub: "All are in facts.json", body: preBox(cut.map((t) => `${t.SubArtifact}: ${fmtN(t.Carried)} of ${fmtN(t.Total)}${t.PerSource ? ` (${t.PerSource})` : ""}`)) }), "Artefacts trimmed by the volume budget", plural(cut.length, "table"), "Not shown in this file; kept in facts.json")] : [])];
  if (nx.length) covRows.push(el("h3", { class: "sub-h", style: quiet.length ? "" : "margin-top:0" }, "Not Examined"), ...nx);
  covRows.forEach((n) => n.querySelectorAll?.(".kv small").forEach((sm) => { sm.classList.add("one"); n.title ||= sm.textContent; }));
  covRows.push(el("p", { class: "t-footnote c-3", style: "margin:var(--s4) 0 0" }, "Items under Not Examined produced no result."));
  sections.push({ id: "coverage", label: "Scan Coverage", el: sect("Scan Coverage", "Items checked and items not examined.", covRows) });

  host.append(sectionNav(sections));
  if (args[0]) setTimeout(() => landOn(document.getElementById(args[0])), 60);
  return {};
}
