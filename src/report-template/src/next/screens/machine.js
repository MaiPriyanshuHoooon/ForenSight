// Machine summary: the device itself in sections (identity, volumes, accounts, posture), then programs, network endpoints and coverage.
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildConclusions } from "../../modules/machine-conclusions.js";
import { buildPrograms, truncationsFor } from "../../modules/correlation-summary.js";
import { buildEndpoints, isListen, progOf, hostOf, placeOf } from "../../modules/correlation-endpoints.js";
import { CORRELATION_MODULE, parseFinding } from "../../modules/correlation.js";
import { ABSENT, shortWhen } from "../../modules/correlation-ui.js";
import { fieldLabelFor, fieldValueFor } from "../../modules/field-labels.js";
import { cleanText } from "../shell/text.js";
import { sheet, sevPill, tip, menu, sectionNav } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { pageHead, empty, miniTable, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";
import { networkMap } from "./machine-net.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const RISKY_DIR = /[\\/](downloads|temp|tmp|desktop|appdata[\\/]roaming|appdata[\\/]local[\\/]temp)([\\/]|$)/i;
const USER_DIR = /(^|[\\/])(downloads|desktop|temp|tmp|appdata|users[\\/][^\\/]+|home[\\/][^\\/]+)([\\/]|$)|^~[\\/]|[\\/]private[\\/]var[\\/]folders/i;
const SYSTEM_NAME = /^(daemon|nobody|root|systemprofile|localservice|networkservice|_.*)$/i;
const chev = () => icon("chevron", "chev");
const kv = (k, v, sub) => el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v" }, [v, sub ? el("small", {}, sub) : null])]);
const kvb = (onClick, k, v, sub) => el("button", { type: "button", class: "kv", onClick }, [el("span", { class: "k" }, k), el("span", { class: "v rowpill" }, [el("span", { style: "text-align:right" }, [v, sub ? el("small", {}, sub) : null]), chev()])]);
const sect = (title, lead, rows) => el("section", { class: "sect", "aria-label": title }, [el("div", {}, [el("h2", {}, title), lead ? el("p", { class: "lead" }, lead) : null]), el("div", {}, rows)]);
const day = (iso) => (iso ? fmtInstant(iso).slice(0, 10) : null);
const lastWord = (s) => String(s ?? "").split("\\").pop();

export async function mount(host, app) {
  host.append(pageHead("Machine summary", "The device itself, then what ran on it and where it connected."), el("p", { class: "t-subhead c-3" }, "Reading the records."));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.textContent = `The records could not be read: ${e?.message ?? e}`; return {}; }
  host.lastChild.remove();
  const findings = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding);
  const byId = new Map(findings.map((f) => [f.id, f]));
  const subs = (name, mod) => facts.filter((f) => f.SubArtifact === name && (!mod || f.ModuleId === mod));
  const one = (name) => subs(name)[0]?.Fields ?? null;
  const toSub = (f) => { sheet.close(true); app.go(subRoute(f.ModuleId, f.SubArtifact)); };
  const openPage = (f) => (app.index.get(f.ModuleId)?.has(f.SubArtifact) ? el("button", { type: "button", class: "btn primary grow", onClick: () => toSub(f) }, `Open ${f.SubArtifact}`) : null);
  const fields = (F) => kvRows(Object.entries(F).filter(([, v]) => !ABSENT(v)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)]));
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
  if (idRows.length) sections.push({ id: "identity", label: "Identity", el: sect("Identity", "Who this machine says it is.", idRows) });

  // ---- volumes and encryption ----
  const volRows = [], seen = new Set();
  const critical = subs("Active Full-Disk Encryption", "analyzers.encryption");
  for (const f of subs("FDE Volume State")) {
    const F = f.Fields, key = `${F.os_provider}|${F.volume}`;
    if (seen.has(key)) continue; seen.add(key);
    const on = F.fde_active === "true", hot = on && critical.some((c) => (c.Fields.volume ?? "") === (F.volume ?? ""));
    const sub = !ABSENT(F.raw_status) ? F.raw_status : [F.conversion_status, F.protection_status, !ABSENT(F.encryption_method) && F.encryption_method !== "None" ? F.encryption_method : null].filter((x) => !ABSENT(x)).join(", ");
    volRows.push(kvb(() => sheet.open({ title: `${F.os_provider ?? "Disk encryption"} on ${F.volume ?? "a volume"}`, sub: on ? "Full-disk encryption is active" : "Not encrypted", body: [critical[0] && hot ? el("div", { class: "sheet-meta" }, sevPill("critical", "fde")) : null, fields(F), hot && critical[0].Fields.note ? [h4("What this means"), el("p", { class: "t-subhead c-2" }, critical[0].Fields.note)] : null].flat().filter(Boolean), foot: openPage(f) }),
      el("b", { class: "w6" }, F.volume ?? "Volume"), el("span", { class: "rowpill" }, [hot ? sevPill("critical", "fde") : null, el("span", { class: "c-2" }, `${F.os_provider ?? "Encryption"} ${on ? "on" : "off"}`)]), sub));
  }
  const cont = facts.filter((f) => f.ModuleId === "analyzers.encryption" && /^(Potential )?Encrypted Container/.test(f.SubArtifact));
  if (cont.length) {
    const sure = cont.filter((f) => f.Severity === "High").length;
    volRows.push(kvb(() => sheet.open({ title: "Encrypted containers", sub: `${plural(cont.length, "file")} found`, body: [preBox(cont.map((f) => `${f.Fields.path ?? "unknown path"}${f.Fields.entropy ? `  (entropy ${f.Fields.entropy})` : ""}`))], foot: openPage(cont[0]) }), "Encrypted containers", `${plural(cont.length, "file")} found`, sure ? `${sure} confirmed by the tool's own history, the rest guessed from contents` : "Guessed from file contents"));
  }
  if (volRows.length) sections.push({ id: "volumes", label: "Volumes and encryption", el: sect("Volumes and encryption", "What is encrypted, and whether it is open.", volRows) });

  // ---- accounts ----
  const logged = new Map(), last = new Map();
  for (const f of subs("Recently Logged-On Users")) { const u = lastWord(f.Fields.user).toLowerCase(); logged.set(u, (logged.get(u) ?? 0) + 1); if (f.Fields.key_last_write_utc) last.set(u, f.Fields.key_last_write_utc); }
  const accts = subs("User Accounts"), human = accts.filter((f) => !SYSTEM_NAME.test(f.Fields.username) && !/^system/.test(f.Fields.account_type ?? ""));
  const sys = accts.filter((f) => !human.includes(f));
  const acctRows = human.map((f) => { const F = f.Fields, u = String(F.username).toLowerCase(), n = logged.get(u);
    return kv(el("b", { class: "w6" }, cleanText(F.username)), F.account_type === "local or domain user" ? "Local or domain user" : F.account_type ?? "User account", [last.has(u) ? `Last signed in ${day(last.get(u))}` : F.profile_hive_last_write_utc ? `Profile last used ${day(F.profile_hive_last_write_utc)}` : null, n && !last.has(u) ? `${plural(n, "session")} on record` : null].filter(Boolean).join(" · ") || null); });
  if (sys.length) acctRows.push(kv("System accounts", `${sys.length}`, sys.map((f) => f.Fields.username).join(", ")));
  if (acctRows.length) sections.push({ id: "accounts", label: "Accounts", el: sect("Accounts", "Who can sign in.", acctRows) });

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
  if (cp) { const F = cp.Fields; posRows.push(kvb(() => sheet.open({ title: "Concealment indicators", sub: `${F.concealment_indicator_count} corroborating`, body: [h4("Indicators"), el("ol", { class: "t-subhead c-2", style: "padding-left:20px;margin:0" }, String(F.indicators ?? "").split(/;\s*/).filter(Boolean).map((x) => el("li", {}, x))), h4("Evidence"), preBox(String(F.evidence ?? "").split("\n")), F.scoring_note ? el("p", { class: "t-footnote c-3" }, F.scoring_note) : null].filter(Boolean) }), "Concealment indicators", `${F.concealment_indicator_count} corroborating`, "Each is ordinary alone; together they resist examination")); }
  if (posRows.length) sections.push({ id: "posture", label: "Security posture", el: sect("Security posture", "What protects the machine.", posRows) });

  // ---- programs ----
  const P = buildPrograms(facts);
  const progHost = el("div", {});
  const accounts = [...new Set(P.rows.flatMap((p) => [...p.accounts]))].sort();
  const isBad = (p) => p.sig === "unsigned" || p.sig === "invalid signature";
  const linked = (p) => [...p.refs].map((r) => byId.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0];
  const latest = (p) => (p.times.length ? p.times.reduce((a, b) => (b > a ? b : a)) : null);
  const dirOf = (p) => [...p.folders][0] ?? p.path ?? "";
  const reasons = (p) => { const f = linked(p), r = []; if (f) r.push("in finding"); if (isBad(p)) r.push(p.sig === "unsigned" ? "unsigned" : "bad signature"); if (USER_DIR.test(dirOf(p))) r.push("user folder"); return r; };
  const rankOf = (p) => { const f = linked(p); return f && RANK[f.tier] >= 2 ? 0 : f ? 1 : isBad(p) ? 2 : USER_DIR.test(dirOf(p)) ? 3 : 4; };
  const openProgram = (p) => { const f = linked(p), t = latest(p); sheet.open({ title: p.label ?? p.name, sub: "Program the scan saw run or registered to run", body: [
    kvRows([["Records naming it", fmtN(p.seen)], ["Runs", p.runs == null ? null : fmtN(p.runs)], ["Signed", p.sig ?? "not checked"], ["Latest time", t ? fmtInstant(new Date(t).toISOString()) : null], ["Accounts", [...p.accounts].join(", ")]]),
    h4("Path"), preBox([p.path ?? "not recorded"]), h4("Seen in"), preBox([...p.sources]), ...(p.folders.size ? [h4("Ran from"), preBox([...p.folders])] : [])],
    foot: f ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, `Open the finding: ${f.title.slice(0, 48)}`) : null }); };
  const PS = { acct: "all", bad: false, all: false };
  function drawPrograms() {
    const rows = P.rows.filter((p) => (PS.acct === "all" || p.accounts.has(PS.acct)) && (!PS.bad || isBad(p))).sort((a, b) => rankOf(a) - rankOf(b) || (b.runs ?? b.seen) - (a.runs ?? a.seen) || b.seen - a.seen || a.name.localeCompare(b.name));
    const shown = PS.all ? rows : rows.slice(0, 10);
    const filt = el("div", { class: "filters", style: "margin:0 0 var(--s3)" }, [
      accounts.length > 1 ? el("button", { type: "button", class: "chip", "aria-haspopup": "menu", "aria-pressed": String(PS.acct !== "all"), onClick: (e) => menu(e.currentTarget, [["Any account", () => { PS.acct = "all"; drawPrograms(); }, PS.acct === "all"], ...accounts.map((a) => [a, () => { PS.acct = a; drawPrograms(); }, PS.acct === a])]) }, [icon("user"), `Account: ${PS.acct === "all" ? "any" : PS.acct}`, icon("chevron")]) : null,
      el("button", { type: "button", class: "chip", "aria-pressed": String(PS.bad), onClick: () => { PS.bad = !PS.bad; drawPrograms(); } }, ["Unsigned only", el("span", { class: "n c-3" }, String(P.rows.filter(isBad).length))])]);
    const list = PS.all ? miniTable([
      { label: "Program", get: (p) => (p.label ?? p.name).toLowerCase(), cell: (p) => el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [linked(p) ? el("i", { class: `sevdot ${linked(p).tier}`, title: `In finding: ${linked(p).title}` }) : null, el("b", { class: "w5" }, p.label ?? p.name), ...reasons(p).slice(0, 2).map((r) => el("span", { class: "chip chip-sm" }, r))]) },
      { label: "Records naming it", num: true, get: (p) => p.seen, cell: (p) => fmtN(p.seen) },
      { label: "Runs", num: true, get: (p) => p.runs, cell: (p) => (p.runs == null ? "—" : fmtN(p.runs)) },
      { label: "Signed", get: (p) => p.sig ?? "zz", cell: (p) => el("span", { style: isBad(p) ? "color:var(--sev-medium);font-weight:560" : "", class: p.sig ? "" : "c-3" }, p.sig ?? "not checked") },
      { label: "Latest time", get: (p) => latest(p), cell: (p) => (latest(p) ? shortWhen(latest(p)) : "—") },
      { label: "Ran from", get: (p) => [...p.folders][0] ?? "", cell: (p) => { const d = [...p.folders][0] ?? ""; return el("span", { class: "mono t-footnote", style: RISKY_DIR.test(d) ? "color:var(--sev-medium)" : "", title: d }, d.length > 40 ? `…${d.slice(-39)}` : d || "—"); } },
    ], rows, { onRow: openProgram, searchText: (p) => `${p.label} ${p.name} ${p.path} ${[...p.folders].join(" ")}` })
      : el("div", {}, shown.map((p) => { const f = linked(p), t = latest(p), d = [...p.folders][0] ?? p.path ?? "";
        return el("button", { type: "button", class: "kv", "data-path": d, onClick: () => openProgram(p) }, [
          el("span", { class: "k", style: "min-width:0" }, [el("b", { class: "w6", style: "color:var(--label-1)" }, [f ? el("i", { class: `sevdot ${f.tier}`, style: "margin-right:8px", title: `In finding: ${f.title}` }) : null, p.label ?? p.name, ...reasons(p).slice(0, 2).map((r) => el("span", { class: "chip chip-sm chip-reason" }, r))]), el("small", { class: "c-3", style: `display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;${RISKY_DIR.test(d) ? "color:var(--sev-medium)" : ""}` }, cleanText(d) || (isBad(p) ? p.sig : "path not recorded"))]),
          el("span", { class: "v rowpill" }, [el("span", { style: "text-align:right;white-space:nowrap" }, [p.runs != null ? `Run ${plural(p.runs, "time")}` : plural(p.seen, "record"), el("small", {}, t ? shortWhen(t) : "no time recorded")]), chev()])]); }));
    progHost.replaceChildren(...[P.rows.length ? filt : null, rows.length ? list : empty(P.rows.length ? "No program matches these filters." : "No execution records are in this report, so there is no program list. That is not proof nothing ran."),
      rows.length > 10 ? el("div", { style: "padding-top:var(--s2)" }, el("button", { type: "button", class: "btn ghost", onClick: () => { PS.all = !PS.all; drawPrograms(); } }, [PS.all ? "Show top 10" : `Show all ${fmtN(rows.length)}`, icon("chevD")])) : null,
      P.osShipped ? el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, `${fmtN(P.osShipped)} stock OS programs left out`) : null].filter(Boolean));
  }
  drawPrograms();
  tip.bind(progHost, "[data-path]", (t) => (t.dataset.path ? el("div", {}, [el("div", { class: "t-footnote c-3" }, "Path"), el("div", { class: "mono t-subhead" }, t.dataset.path)]) : null));
  if (P.rows.length) sections.push({ id: "programs", label: "Programs", el: sect("Programs", "Seen running, or set to run.", progHost) });

  // ---- network endpoints ----
  const E = buildEndpoints(facts);
  if (E.conns.length) {
    const flagOf = (f) => { const fl = E.flags.get(f.Fields.remote_address); const fd = String(f.Fields.finding_refs ?? "").split(",").map((r) => byId.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0]; return fl ? { tier: fl.tier, text: fl.what, fd } : fd ? { tier: fd.tier, text: `In finding: ${fd.title}`, fd } : null; };
    const openConn = (f) => { const F = f.Fields, m = flagOf(f); sheet.open({ title: `${progOf(F)} → ${isListen(F) ? `listening ${F.local_address ?? ""}` : F.remote_address}`, sub: "Connection record", body: [
      kvRows([["Program", progOf(F)], ["Remote", F.remote_address], ["Local", F.local_address], ["State", F.state], ["Protocol", F.protocol], ["Place", isListen(F) ? "This PC" : placeOf(hostOf(F.remote_address))], ["Flag", m?.text]]), h4("Record"), preBox(Object.entries(F).filter(([, v]) => !ABSENT(v)).map(([k, v]) => `${k}: ${v}`))],
      foot: m?.fd ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(m.fd.id)}`); } }, "Open the finding") : null }); };
    const table = el("div", { hidden: "", style: "margin-top:var(--s4)" });
    const flagged = E.conns.filter((f) => flagOf(f));
    const tbl = miniTable([
      { label: "Program", get: (f) => progOf(f.Fields) },
      { label: "Remote", get: (f) => (isListen(f.Fields) ? "listening" : f.Fields.remote_address), cell: (f) => (isListen(f.Fields) ? el("span", { class: "c-3" }, `listening ${f.Fields.local_address ?? ""}`) : el("span", { class: "mono" }, f.Fields.remote_address)) },
      { label: "Place", get: (f) => (isListen(f.Fields) ? "This PC" : placeOf(hostOf(f.Fields.remote_address))) },
      { label: "State", get: (f) => f.Fields.state ?? "", cell: (f) => el("span", { class: "chip chip-sm" }, f.Fields.state ?? "—") },
      { label: "Flag", get: (f) => { const m = flagOf(f); return m ? 4 - RANK[m.tier] : 9; }, cell: (f) => { const m = flagOf(f); return m ? el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [sevPill(m.tier), el("span", { class: "t-footnote c-3" }, m.text.slice(0, 44))]) : "—"; } },
    ], flagged, { onRow: openConn, searchText: (f) => `${progOf(f.Fields)} ${f.Fields.remote_address} ${f.Fields.local_address}`, empty: "No flagged connection." });
    const tb = el("button", { type: "button", class: "btn ghost", "aria-expanded": "false", onClick: () => { const o = table.hidden; table.hidden = !o; tb.setAttribute("aria-expanded", String(o)); tb.firstChild.textContent = o ? "Hide flagged connections" : `Flagged connections (${flagged.length})`; } }, [`Flagged connections (${flagged.length})`]);
    table.appendChild(tbl);
    const netEl = el("div", {}, [networkMap(E, flagOf, openConn), el("div", { style: "padding-top:var(--s3)" }, [tb, table])]);
    sections.push({ id: "network", label: "Network endpoints", el: sect("Network endpoints", "Who it was talking to.", netEl) });
  }

  // ---- coverage ----
  const names = (l) => l.title;
  const concl = buildConclusions({ facts, modules: app.shown, truncations: app.truncations });
  const quiet = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state !== "unassessed"), un = concl.filter((s) => s.id !== "notexamined" && !s.lines.length && s.state === "unassessed");
  const stopped = app.shown.filter((m) => !m.IsAnalyzer && (m.NotRun || m.IncompleteReason));
  const cut = (app.truncations ?? []).filter((t) => t.Total > t.Carried);
  const covRows = [];
  if (quiet.length) covRows.push(el("h3", { class: "sub-h", style: "margin-top:0" }, "Checked, nothing found"), ...quiet.map((s) => kv(names(s), "Nothing found")));
  const nx = [...un.map((s) => kv(names(s), "Not assessed", "The module that answers this did not run")),
    ...stopped.map((m) => { const why = cleanText(String(m.IncompleteReason ?? "").replace(/^Not run: /, "")); const n = kv(m.DisplayName ?? m.Id, m.NotRun ? "Did not run" : "Did not finish", why); const sm = n.querySelector("small"); if (sm) { sm.className = "one"; n.title = why; } return n; }),
    ...(cut.length ? [kvb(() => sheet.open({ title: "Rows trimmed from this file", sub: "All of them are in facts.json", body: preBox(cut.map((t) => `${t.SubArtifact}: ${fmtN(t.Carried)} of ${fmtN(t.Total)}${t.PerSource ? ` (${t.PerSource})` : ""}`)) }), "Rows trimmed by the volume budget", plural(cut.length, "table"), "Left out of this file, kept in facts.json")] : [])];
  if (nx.length) covRows.push(el("h3", { class: "sub-h", style: quiet.length ? "" : "margin-top:0" }, "Not examined"), ...nx);
  covRows.forEach((n) => n.querySelectorAll?.(".kv small").forEach((sm) => { sm.classList.add("one"); n.title ||= sm.textContent; }));
  covRows.push(el("p", { class: "t-footnote c-3", style: "margin:var(--s4) 0 0" }, "Not examined is not the same as clean."));
  sections.push({ id: "coverage", label: "Coverage", el: sect("Coverage", "What was looked at, and what was not.", covRows) });
  void truncationsFor;

  host.append(sectionNav(sections));
  return {};
}
