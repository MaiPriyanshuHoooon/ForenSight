// User Activity: what the person did, from the records only they leave (last 7 days, timeline, documents opened, USB, cloud).
// Programs, sites, searches and active hours live in Correlation and Machine Summary, so they are not repeated here.
import { buildActivity } from "./correlation-activity.js";
import { SYSTEM_ACCT, openedFiles, ms, base } from "./insight-kit.js";

const acctOfPath = (p) => /[\\/](?:Users|home)[\\/]([^\\/]+)/i.exec(p ?? "")?.[1] ?? "";
const DOC = /\.(docx?|xlsx?|pptx?|pdf|txt|rtf|zip|7z|rar|odt|csv|jpe?g|png|mp4|mpg|m4a|py|md)$/i;
const list = (v) => String(v ?? "").split(";").map((s) => s.trim()).filter(Boolean);

export function buildPerson(facts) {
  const by = (sub) => facts.filter((f) => f.SubArtifact === sub);
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  const events = [], docs = [], seenDoc = new Set();
  for (const f of by("Prefetch")) {
    const F = f.Fields ?? {};
    if (!F.executable_path || /^\\?WINDOWS\\/i.test(F.executable_path)) continue;
    const times = list(F.last_run_times_utc).map(ms).filter((t) => t != null);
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
    const t = ms(F.visit_time_utc);
    if (t) events.push({ t, kind: "Web", text: String(F.title || host).slice(0, 90), acct: base(F.home_folder) });
  }
  for (const f of by("Search Terms")) {
    const F = f.Fields ?? {}, t = ms(F.searched_at_utc);
    if (!F.term) continue;
    if (t) events.push({ t, kind: "Search", text: `“${F.term}”`, acct: base(F.home_folder) });
  }
  for (const { f, F, p } of openedFiles(facts)) {
    if (!DOC.test(p) || seenDoc.has(p.toLowerCase())) continue;
    seenDoc.add(p.toLowerCase());
    const t = ms(F.accessed_utc) ?? ms(F.visited_utc) ?? ms(F.modified_utc) ?? ms(F.created_utc), a = acctOfPath(F.source_file);
    docs.push({ path: p, t, acct: a, src: f.SubArtifact, vol: F.volume_label });
    if (t) events.push({ t, kind: "Opened", text: base(p), acct: a });
  }
  const usb = by("USB Device History").map((f) => { const F = f.Fields ?? {}; return { dev: String(F.physical_device || F.device_name || F.volume_name || "USB device").replace(/ \(serial.*/, ""), vendor: F.vendor, product: F.product, serial: F.serial_number, cap: F.capacity, mount: F.mount_point, vol: F.volume_name, first: ms(F.first_connected) ?? ms(F.last_connected), last: ms(F.last_connected), removed: ms(F.last_removed), count: Number(F.connection_count) || 0, times: list(F.connect_times).map(ms).filter((t) => t != null) }; });
  usb.forEach((u) => { u.times.forEach((t) => events.push({ t, kind: "USB", text: `${u.dev} connected`, acct: "" })); if (u.removed) events.push({ t: u.removed, kind: "USB", text: `${u.dev} removed`, acct: "" }); });
  const cloud = by("Cloud-Sync").map((f) => f.Fields ?? {});
  events.sort((a, b) => b.t - a.t);
  docs.sort((a, b) => (b.t ?? 0) - (a.t ?? 0));
  const model = buildActivity(by("Activity Day"));
  const ref = ms(cov?.Fields?.reference_time_utc) ?? events[0]?.t ?? Date.now();
  const accounts = [...new Set([...model.accounts, ...events.map((e) => e.acct), ...docs.map((d) => d.acct)].filter((a) => a && !SYSTEM_ACCT.test(a)))].sort();
  return { events, docs, usb, cloud, model, ref, accounts, empty: !events.length && !usb.length && !cloud.length && !model.buckets.length };
}

