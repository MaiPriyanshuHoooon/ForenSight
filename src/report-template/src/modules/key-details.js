// The questions asked first about a computer: cloud accounts, remote access, USB drives, Bluetooth, AirDrop, applications, files by type.
// One model for the Dashboard card and System Summary. A group that was not checked never reads as empty.
import { fmtN, fmtInstant } from "./dom.js";
import { buildFlow } from "./data-movement.js";
import { TYPE_NAMES } from "./file-types.js";

const has = (v) => v != null && v !== "";
const day = (iso) => (has(iso) ? fmtInstant(iso).slice(0, 10) : null);
const join = (...xs) => xs.filter(has).join(" · ") || null;
const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
const latest = (key) => (a, b) => String(b.Fields[key] ?? "").localeCompare(String(a.Fields[key] ?? ""));
const NONE = "None recorded", UNCHECKED = "Not checked";

/** [{ id, label, icon, total, state, rows: [{ k, v, sub, fact }] }]; state is null when there are rows, else "None recorded" or "Not checked". */
export function keyDetails({ facts, meta = {}, modules = [], footprint = [] }) {
  const by = new Map();
  for (const f of facts) { const l = by.get(f.SubArtifact); if (l) l.push(f); else by.set(f.SubArtifact, [f]); }
  const subs = (n) => by.get(n) ?? [];
  const ran = (id) => modules.some((m) => m.Id === id && !m.NotRun);
  const noted = (re) => footprint.some((e) => re.test(e.Detail ?? ""));   // a scan from an older version never looked, so its silence proves nothing
  const out = [];
  const add = (id, label, icon, rows, checked, total = rows.length) => out.push({ id, label, icon, rows, total, state: rows.length ? null : checked ? NONE : UNCHECKED });
  const os = meta.HostOs;

  // ---- cloud ----
  const cloud = subs("Cloud-Sync"), accounts = cloud.filter((f) => f.Fields.record_type === "cloud account");
  const idOf = (F) => [F.account_id, F.account_cid, F.account_label, F.account_host_id].find(has);
  const cloudRows = accounts.map((f) => ({ k: f.Fields.provider ?? "Cloud account", v: idOf(f.Fields) ?? (f.Fields.account_bound === "False" ? "Not signed in" : "No account ID recorded"), sub: join(f.Fields.display_name, f.Fields.account_type), fact: f }));
  const named = new Set(accounts.map((f) => String(f.Fields.provider ?? "").toLowerCase().split(" ")[0]));
  for (const f of cloud) if (f.Fields.record_type === "installed item" && !named.has(String(f.Fields.app ?? "").toLowerCase().split(" ")[0]) && named.add(String(f.Fields.app ?? "").toLowerCase().split(" ")[0])) cloudRows.push({ k: f.Fields.app, v: "Folder or app present", sub: "No account ID recorded", fact: f });
  add("cloud", "Cloud Accounts", "cloud", cloudRows, ran("crossplatform.filecategory"));

  // ---- remote access, both directions ----
  const inbound = new Map();
  for (const f of [...subs("RDP Sessions")].sort(latest("time_created_utc"))) {
    const F = f.Fields, who = F.user_account ?? "Unknown account", from = F.data_Address, key = `${who}|${from}`;
    const r = inbound.get(key) ?? inbound.set(key, { n: 0, who, from, at: F.last_event_utc ?? F.time_created_utc, f }).get(key); r.n++;
  }
  // Linux sign-ins that name another computer, one row per person and address
  const linux = new Map();
  for (const f of facts) if (/^Auth/.test(f.SubArtifact) && !/BOOT|RUN_LVL/.test(f.Fields.type ?? "")) {
    const F = f.Fields, from = String(F.remote_ip ?? F.remote ?? F.remote_host_or_addr ?? "").replace(/^(\d+(?:\.\d+){3}):\d+$/, "$1"); if (!from || /^(local$|:|0\.0\.0\.0|::1?$|127\.|localhost)/.test(from)) continue;
    const failed = F.source === "btmp" || /fail|invalid/i.test(F.event_type ?? ""), at = F.timestamp_utc ?? F.login_utc ?? "", key = `${failed}|${F.user}|${from}`;
    const r = linux.get(key) ?? linux.set(key, { n: 0, failed, who: F.user, from, at, f }).get(key); r.n++; if (at > r.at) { r.at = at; r.f = f; }
  }
  const remote = [
    ...[...subs("Outgoing RDP Connections")].sort(latest("last_saved_utc")).map((f) => ({ k: "Outgoing RDP", v: f.Fields.remote_computer, sub: join(has(f.Fields.signed_in_as) ? `as ${f.Fields.signed_in_as}` : null, has(f.Fields.user) ? `by ${f.Fields.user}` : null, day(f.Fields.last_saved_utc)), fact: f })),
    ...[...inbound.values()].map((r) => ({ k: "Incoming RDP", v: r.from ?? "Address not recorded", sub: join(r.who, plural(r.n, "session"), day(r.at)), fact: r.f })),
    ...[...linux.values()].sort((a, b) => a.failed - b.failed || b.at.localeCompare(a.at)).map((r) => ({ k: r.failed ? "Failed remote sign-in" : "Remote sign-in", v: r.from, sub: join(r.who, plural(r.n, "record"), day(r.at)), fact: r.f })),
    ...facts.filter((f) => /^Unified Logs/.test(f.SubArtifact) && /^(SSH Login|Screen Sharing Authentication)$/.test(f.Fields.event ?? "")).map((f) => ({ k: f.Fields.event === "SSH Login" ? "Incoming SSH" : "Screen Sharing", v: f.Fields.user_account ?? "Account not recorded", sub: join(f.Fields.outcome, day(f.Fields.event_time)), fact: f })),
  ];
  add("remote", "Remote Access", "external", remote, os === "Windows" ? ran("windows.eventlogs") && noted(/^Outgoing RDP Connections:/) : os === "MacOS" ? subs("Unified Logs").length > 0 : ran("linux.artifacts"));

  // ---- USB drives, with format dates ----
  const usb = [...subs("USB Device History")].filter((f) => f.Fields.is_examiner_media !== "yes").sort(latest("last_connected"));
  add("usb", "USB Drives", "usb", usb.map((f) => { const F = f.Fields; return { k: [F.volume_name, F.physical_device, F.device_name, F.product].find(has) ?? "USB drive", v: day(F.last_connected) ?? "No date recorded",
    sub: join(F.capacity, has(F.volume_created) ? `Formatted ${day(F.volume_created)}` : null, has(F.reformatted_between) ? `Reformatted between ${F.reformatted_between}` : null, has(F.serial_number) ? `Serial ${F.serial_number}` : null), fact: f }; }), ran("crossplatform.osmetrics"));

  // ---- files on other drives: name-and-size matches first, then drives files were opened from ----
  const copies = subs("Correlated Finding").filter((f) => f.Fields.rule_id === "COR-USBOUT-01");
  const drives = buildFlow(facts).exits.sort((a, b) => b.files - a.files);
  add("usbfiles", "Files on Other Drives", "folder", [
    ...copies.map((f) => ({ k: "Same file on USB and PC", v: String(f.Fields.title ?? "").replace(/^[^:]*:\s*/, ""), sub: "Matched by name and size; which way it was copied is not recorded", fact: f })),
    ...drives.map((d) => ({ k: [...new Set([d.drive, d.vol])].filter(has).join(" "), v: `${plural(d.files, "file")} opened`, sub: join(has(d.ser) ? `Volume serial ${d.ser}` : null, d.last ? `Last ${day(new Date(d.last).toISOString())}` : null), ex: d.ex })),
  ], ran(os === "Windows" ? "windows.artifacts" : os === "MacOS" ? "macos.artifacts" : "linux.artifacts"));

  // ---- Bluetooth ----
  const logged = facts.filter((f) => /^Unified Logs/.test(f.SubArtifact) && f.Fields.event === "Bluetooth Device Activity");
  const bt = [...subs("Bluetooth Devices")].sort(latest("last_connected_utc"));
  const btRows = bt.map((f) => { const F = f.Fields, log = logged.find((l) => has(F.name) && l.Fields.device_name === F.name), at = F.last_connected_utc ?? log?.Fields.last_seen ?? log?.Fields.event_time;
    return { k: F.name ?? F.address ?? "Unnamed device", v: F.connected_now === "yes" ? "Connected now" : day(at) ?? "No date recorded", sub: join(F.device_type, F.paired === "yes" ? "Paired" : null, F.address), fact: f }; });
  const listed = new Set(bt.map((f) => f.Fields.name));
  for (const f of logged) if (!listed.has(f.Fields.device_name)) btRows.push({ k: f.Fields.device_name ?? f.Fields.device_id ?? "Unnamed device", v: day(f.Fields.last_seen ?? f.Fields.event_time) ?? "No date recorded", sub: "From the system log", fact: f });
  add("bluetooth", "Bluetooth", "wifi", btRows, noted(/^Bluetooth Devices:/));

  // ---- AirDrop, Mac only ----
  if (os === "MacOS") {
    const air = subs("AirDrop History").sort(latest("transfer_time_utc"));
    add("airdrop", "AirDrop", "pulse", air.map((f) => ({ k: f.Fields.direction, v: day(f.Fields.transfer_time_utc), sub: join(f.Fields.file_names, has(f.Fields.item_count) ? plural(Number(f.Fields.item_count), "item") : f.Fields.approx_size, f.Fields.result === "failure" ? "Failed" : null), fact: f })), noted(/^AirDrop History:/));
  }

  // ---- applications: removed first, then installed with a date ----
  const app = (f) => ({ k: f.Fields.application ?? "Application", v: `${f.Fields.action} ${day(f.Fields.time_created_utc) ?? ""}`.trim(), sub: join(has(f.Fields.last_used_utc) ? `Last used ${day(f.Fields.last_used_utc)}` : null, f.Fields.version, f.Fields.publisher, f.Fields.result === "Successful" ? null : f.Fields.result), fact: f });
  const events = [...subs("Application Installs and Removals"), ...subs("Removed Applications")].sort(latest("time_created_utc"));
  const pkgs = facts.filter((f) => /^Package History \(/.test(f.SubArtifact)).map((f) => [f, /\b(?:remove|purge|Erased?|Removed):?\s+([^\s:]+)/.exec(f.Fields.raw_line ?? "")]).filter(([, m]) => m)
    .map(([f, m]) => ({ k: m[1], v: `Removed ${/\d{4}-\d\d-\d\d/.exec(f.Fields.raw_line)?.[0] ?? ""}`.trim(), sub: null, fact: f })).reverse();
  const gone = (f) => f.Fields.action === "Removed" || f.Fields.action === "No longer found", removed = [...events.filter(gone).map(app), ...pkgs], installs = events.filter((f) => !gone(f)).map(app);
  const looked = os === "Linux" ? ran("linux.artifacts.lab") || facts.some((f) => /^Package History \(/.test(f.SubArtifact)) : noted(os === "MacOS" ? /^Application Installs and Removals:/ : /^Outgoing RDP Connections:/) && (os === "MacOS" || ran("windows.eventlogs"));
  const inst = subs("Installed Applications");
  add("apps", "Applications", "box", [
    ...(inst.length ? [{ k: "Installed now", v: plural(inst.length, "application"), sub: null, fact: inst[0] }] : []),
    ...(removed.length ? [] : [{ k: "Removed", v: looked ? NONE : UNCHECKED, sub: null }]),
    ...removed, ...installs], ran("crossplatform.osmetrics"), inst.length);

  // ---- files by type ----
  const tally = new Map();
  for (const f of subs("User File Counts")) { const t = tally.get(f.Fields.file_type) ?? tally.set(f.Fields.file_type, { n: 0, where: [], f }).get(f.Fields.file_type), n = Number(f.Fields.file_count) || 0; t.n += n; t.where.push([f.Fields.folder, n]); }
  const top = (w) => w.sort((a, b) => b[1] - a[1]).slice(0, 3).map(([n, c]) => `${n} ${fmtN(c)}`).join(", ");
  add("files", "Files by Type", "doc", TYPE_NAMES.filter((t) => tally.has(t)).map((t) => ({ k: t, v: fmtN(tally.get(t).n), sub: top(tally.get(t).where), fact: tally.get(t).f })), noted(/^User File Counts:/), [...tally.values()].reduce((n, t) => n + t.n, 0));
  return out;
}
