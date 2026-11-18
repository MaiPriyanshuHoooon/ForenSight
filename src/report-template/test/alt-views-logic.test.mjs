// View-specific logic for the alternate views, over synthetic facts only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderView, viewById, byClass, all } from "./alt-harness.mjs";
import { settle } from "./alt-fake-dom.mjs";

const D = new URL("../src/modules/alt-views/", import.meta.url);
const fact = (SubArtifact, Fields = {}, ModuleId = "windows.artifacts", extra = {}) => ({ ModuleId, SubArtifact, Fields, ...extra });
const show = (id, rows, o = {}) => renderView(viewById(id), { rows, renderAll: true, ...o });
const tags = (c, t) => all(c, (n) => n.tagName === t);
const rowsText = (c, cls) => byClass(c, cls).map((n) => n.textContent);

// ---------- chat ----------
const { buildThreads, indexSiblings, buildConversation } = await import(new URL("chat-model.js", D));
const mfact = (F, extra = {}) => fact("WhatsApp Messages", F, "mobile.ios", extra);

test("chat: trim note appears only when the budget trimmed the sub-artifact", async () => {
  const rows = [mfact({ thread_id: "a", timestamp_utc: "2026-01-01T10:00:00Z", body: "hi", counterpart: "+15550001" })];
  const trimmed = show("chat", rows, { subArtifact: "WhatsApp Messages", moduleId: "mobile.ios", truncation: { Carried: 10, Total: 25, PerSource: "per chat 10" } });
  await settle();
  const banners = byClass(trimmed.container, "cv-trim-conv");
  assert.equal(banners.length, 1);
  assert.match(banners[0].textContent, /may have been trimmed/);
  assert.match(banners[0].textContent, /per chat 10/);
  trimmed.dispose();
  for (const truncation of [null]) { // the registry normalises an untrimmed budget to null
    const r = show("chat", rows, { subArtifact: "WhatsApp Messages", moduleId: "mobile.ios", truncation });
    await settle();
    assert.equal(byClass(r.container, "cv-trim-conv").length, 0);
    r.dispose();
  }
});

test("chat: renders one thread row per conversation and opens the newest first", async () => {
  const M = "mobile.android"; // fresh module id: the view remembers the last open chat per module
  const rows = [
    mfact({ thread_id: "a", timestamp_utc: "2026-01-01T10:00:00Z", body: "old", counterpart: "+15550001", counterpart_name: "Amy" }, { ModuleId: M }),
    mfact({ thread_id: "b", timestamp_utc: "2026-01-05T10:00:00Z", body: "newer", counterpart: "+15550002", counterpart_name: "Bo" }, { ModuleId: M }),
  ];
  const r = show("chat", rows, { subArtifact: "WhatsApp Messages", moduleId: M });
  await settle();
  assert.equal(byClass(r.container, "cv-th").length, 2);
  assert.equal(byClass(r.container, "cv-who")[0].textContent, "Bo+15550002 · 1 message(s)");
  r.dispose();
});

test("chat model: calls join 1:1 threads only; group events join their own thread; output is chronological", () => {
  const entry = (F, extra) => { const x = mfact(F, extra); return { fact: x, ts: Date.parse(F.timestamp_utc) }; };
  const [one] = buildThreads([entry({ thread_id: "a", timestamp_utc: "2026-01-01T10:00:00Z", body: "x", counterpart: "+1 555 000 1" })]);
  const [grp] = buildThreads([entry({ thread_id: "g", timestamp_utc: "2026-01-01T10:00:00Z", body: "x", chat_type: "group", chat_name: "Crew", counterpart: "+15550001" })]);
  const sib = indexSiblings(
    [fact("WhatsApp Group Events", { thread_id: "g", timestamp_utc: "2026-01-01T09:00:00Z" }, "mobile.ios")],
    [fact("WhatsApp Calls", { timestamp_utc: "2026-01-01T11:00:00Z", counterpart: "+15550001" }, "mobile.ios"),
      fact("WhatsApp Calls", { timestamp_utc: "2026-01-01T12:00:00Z", counterpart: "+15550001", group_call: "true" }, "mobile.ios")]);
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  assert.deepEqual(buildConversation(one, sib, day).map((i) => i.k), ["d", "m", "c"]);
  assert.deepEqual(buildConversation(grp, sib, day).map((i) => i.k), ["d", "e", "m"]);
  const undated = buildConversation(one, sib, day).filter((i) => i.k === "d");
  assert.equal(undated.length, 1);
});

test("chat model: messages without a timestamp land in an undated bucket instead of throwing", () => {
  const [t] = buildThreads([{ fact: mfact({ thread_id: "a", body: "no time" }), ts: null }]);
  const items = buildConversation(t, null, (ms) => String(ms));
  assert.equal(items[0].k, "d");
  assert.equal(items[0].day, "");
});

// ---------- recents ----------
const { collapse } = await import(new URL("recents.js", D));
const call = (t, who, F = {}) => fact("Call Log", { timestamp_utc: t, counterpart: who, direction: "outgoing", ...F }, "mobile.ios");

test("recents: consecutive same-counterpart calls collapse; missed breaks the run; newest first", () => {
  const out = collapse([
    call("2026-01-01T10:00:00Z", "+1"), call("2026-01-01T10:05:00Z", "+1"), call("2026-01-01T10:10:00Z", "+1", { direction: "missed" }),
    call("2026-01-01T10:15:00Z", "+2"), call("2026-01-01T10:20:00Z", "+1"),
  ]);
  assert.deepEqual(out.map((e) => [e.key.split("|")[0], e.count, e.missed]), [["+1", 1, false], ["+2", 1, false], ["+1", 1, true], ["+1", 2, false]]);
  assert.equal(out[0].fact.Fields.timestamp_utc, "2026-01-01T10:20:00Z");
});

test("recents: missed means direction missed or an unanswered incoming call; app splits runs; unknown counterpart grouped", () => {
  const [a, b, c, d] = collapse([
    call("2026-01-04T00:00:00Z", "", { direction: "incoming", answered: "false" }),
    call("2026-01-03T00:00:00Z", "", { direction: "incoming", answered: "true" }),
    call("2026-01-02T00:00:00Z", "+9", { app: "WhatsApp" }),
    call("2026-01-01T00:00:00Z", "+9", { app: "Phone" }),
  ]);
  assert.equal(a.missed, true);
  assert.equal(b.missed, false);
  assert.equal(a.key.startsWith("Unknown|"), true);
  assert.equal(c.count, 1); assert.equal(d.count, 1);
});

test("recents: 'Missed only' chip filters the list and empty result says so", () => {
  const rows = [call("2026-01-01T10:00:00Z", "+1"), call("2026-01-01T11:00:00Z", "+2", { direction: "missed" })];
  const r = renderView(viewById("recents"), { rows, subArtifact: "Call Log", moduleId: "mobile.ios", renderAll: true });
  assert.equal(byClass(r.container, "abb-rec-row").length, 2);
  const chip = byClass(r.container, "abb-chip")[0];
  chip.click();
  assert.equal(byClass(r.container, "abb-rec-row").length, 1);
  assert.equal(byClass(r.container, "abb-rec-row")[0].classList.contains("missed"), true);
  const none = renderView(viewById("recents"), { rows: [rows[0]], subArtifact: "Call Log", moduleId: "mobile.ios", renderAll: true });
  byClass(none.container, "abb-chip")[0].click();
  assert.match(none.container.textContent, /No calls\./);
});

// ---------- group roster ----------
const { buildRoster } = await import(new URL("group-roster.js", D));
const ev = (action, who, t) => fact("WhatsApp Group Events", { action, affected_members: who, timestamp_utc: t }, "mobile.ios");

test("group roster: membership state and period come from the events, summary lists set the baseline", () => {
  const summary = fact("WhatsApp Group Summary", { current_members: "Alice +15550001", members_removed: "Rob +15550002", members_left: "Lee +15550003" }, "mobile.ios");
  const m = buildRoster(summary, [
    ev("added", "+15550001", "2026-01-02T00:00:00Z"), ev("added", "+15550001", "2026-01-01T00:00:00Z"), ev("added", "+15550001", "2026-01-03T00:00:00Z"),
    ev("removed", "+15550002", "2026-01-04T00:00:00Z"), ev("removed", "+15550002", "2026-01-06T00:00:00Z"), ev("removed", "+15550002", "2026-01-05T00:00:00Z"),
    ev("left", "+15550003", "2026-01-07T00:00:00Z"),
  ]);
  assert.equal(m.get("+15550001").state, "active");
  assert.equal(m.get("+15550001").join, Date.parse("2026-01-01T00:00:00Z"));
  assert.equal(m.get("+15550002").state, "removed");
  assert.equal(m.get("+15550002").end, Date.parse("2026-01-06T00:00:00Z"));
  assert.equal(m.get("+15550003").state, "left");
});

test("group roster: a member only seen in events starts former; leave/remove events decide state; masked and real numbers merge", () => {
  const summary = fact("WhatsApp Group Summary", { current_members: "Dana (+15550009)", former_members: "+15550008 [admin]" }, "mobile.ios");
  const m = buildRoster(summary, [ev("joined", "+15550009", "2026-01-01T00:00:00Z"), ev("left", "+15550008", "2026-01-02T00:00:00Z"), ev("removed", "+15550007", "2026-01-03T00:00:00Z")]);
  assert.equal(m.size, 3);
  assert.equal(m.get("+15550009").state, "active");
  assert.equal(m.get("+15550008").state, "left");
  assert.equal(m.get("+15550008").label, "+15550008");
  assert.equal(m.get("+15550007").state, "removed");
  assert.equal(buildRoster(fact("WhatsApp Group Summary", {}, "mobile.ios"), []).size, 0);
});

// ---------- startup board ----------
const { columnOf } = await import(new URL("startup-board.js", D));

test("startup board: column derivation per sub-artifact", () => {
  const c = (sub, F) => columnOf(fact(sub, F));
  assert.equal(c("Run Keys", { key: "HKCU\\...\\Run" }), "login");
  assert.equal(c("Run Keys", { key: "HKLM\\...\\RunServices" }), "boot");
  assert.equal(c("Scheduled Tasks", { trigger_summary: "At system startup" }), "boot");
  assert.equal(c("Scheduled Tasks", { triggers: "At log on of user" }), "login");
  assert.equal(c("Scheduled Tasks", { trigger_summary: "Daily at 3am" }), "sched");
  assert.equal(c("Service Installs", {}), "boot");
  assert.equal(c("Persistence (cron)", { entry: "@reboot /x" }), "boot");
  assert.equal(c("Persistence (cron)", { entry: "*/5 * * * * /x" }), "sched");
  assert.equal(c("Persistence (systemd units)", { unit_name: "a.timer" }), "sched");
  assert.equal(c("Persistence (systemd units)", { unit_name: "a.service", scope: "user" }), "login");
  assert.equal(c("Persistence (systemd units)", { unit_name: "a.service", wanted_by: "multi-user.target" }), "boot");
  assert.equal(c("Persistence (systemd units)", { unit_name: "a.service", wanted_by: "custom.target" }), "other");
  assert.equal(c("Persistence (XDG autostart)", {}), "login");
  assert.equal(c("Persistence (rc.local)", {}), "boot");
  assert.equal(c("Persistence (On-Disk Catalog)", { start_interval_or_calendar: "300" }), "sched");
  assert.equal(c("Persistence (On-Disk Catalog)", { run_at_load: "true", type: "LaunchDaemon" }), "boot");
  assert.equal(c("Persistence (On-Disk Catalog)", { run_at_load: "true", scope: "user", type: "LaunchAgent" }), "login");
  assert.equal(c("Persistence (On-Disk Catalog)", { run_at_load: "false", type: "LaunchAgent" }), "other");
  assert.equal(c("Persistence (Live Snapshot)", { type: "cron job" }), "sched");
  assert.equal(c("Persistence (Live Snapshot)", { type: "Login item" }), "login");
  assert.equal(c("Persistence (Live Snapshot)", { type: "System daemon" }), "boot");
  assert.equal(c("Persistence (Live Snapshot)", { type: "mystery" }), "other");
  assert.equal(c("Persistence Path Evasion", {}), "other");
  assert.equal(c("Run Keys", undefined), "login");
});

test("startup board: columns count their entries and flagged entries sort first", () => {
  const rows = [fact("Run Keys", { name: "calm" }), fact("Run Keys", { name: "bad", risk_indicator: "Runs from Temp" }), fact("Service Installs", { name: "svc" })];
  const r = show("startup-board", rows.slice(0, 2), { allFacts: rows, subArtifact: "Run Keys" });
  assert.deepEqual(byClass(r.container, "abb-sb-col").map((c) => c.children[0].textContent), ["At boot1", "At login2", "Scheduled0", "Other0"]);
  const login = byClass(r.container, "abb-sb-col")[1];
  assert.match(byClass(login, "abb-sb-item")[0].textContent, /^bad/);
});

// ---------- calendar heatmap ----------
const { hoursOf } = await import(new URL("calendar-heatmap.js", D));
const act = (F, sub = "Activity Day") => fact(sub, F);

test("calendar heatmap: hour buckets from quarter-hour counts or the timestamp hour", () => {
  const q = Array.from({ length: 96 }, (_, i) => (i < 4 ? 1 : i === 95 ? 7 : 0)).join(",");
  const h = hoursOf(act({ quarter_hour_counts: q + ",99" })); // entries past 96 are ignored
  assert.equal(h[0], 4); assert.equal(h[23], 7); assert.equal(h.reduce((a, b) => a + b), 11);
  const t = hoursOf(act({ timestamp_utc: "2026-03-04T13:59:00Z" }));
  assert.equal(t[13], 1); assert.equal(t.reduce((a, b) => a + b), 1);
  assert.equal(hoursOf(act({})).reduce((a, b) => a + b), 0);
});

test("calendar heatmap: rows bucket by UTC day, busiest day selected, total_acts weights the day", () => {
  const rows = [act({ day_utc: "2026-03-01", total_acts: "2" }), act({ day_utc: "2026-03-02", total_acts: "9" }), act({ day_utc: "2026-03-02" }), act({ summary: "undated" })];
  const r = show("calendar-heatmap", rows, { subArtifact: "Activity Day" });
  const btns = byClass(r.container, "abb-cal-d");
  assert.equal(btns.length, 31);
  assert.equal(btns.find((b) => b.attributes["aria-label"].startsWith("2026-03-02")).attributes["aria-label"], "2026-03-02, 10 events");
  assert.equal(btns.find((b) => b.attributes["aria-label"].startsWith("2026-03-05")).attributes["aria-label"], "2026-03-05, 0 events");
  assert.equal(btns.filter((b) => b.attributes["aria-pressed"] === "true").length, 1);
  assert.equal(btns.find((b) => b.attributes["aria-pressed"] === "true").attributes["aria-label"].slice(0, 10), "2026-03-02");
  assert.match(byClass(r.container, "abb-bar")[0].textContent, /^2026-03-0210 events, 2 rows/);
  assert.match(r.container.textContent, /violet bars are 00:00 to 05:59/);
  assert.equal(byClass(r.container, "abb-hours")[0].children.filter((b) => b.className === "q").length, 6);
});

test("calendar heatmap: unusual-hours days get the odd outline, from sibling facts or the sub-artifact's own days", () => {
  const unusual = act({ first_session_utc: "2026-03-02T01:00:00Z", last_session_utc: "2026-03-03T02:00:00Z" }, "Unusual-Hours Activity");
  const rows = [act({ day_utc: "2026-03-01" }), act({ day_utc: "2026-03-02" })];
  const r = renderView(viewById("calendar-heatmap"), { rows, allFacts: [...rows, unusual], subArtifact: "Activity Day" });
  const odd = byClass(r.container, "abb-cal-d").filter((b) => b.className.includes("odd")).map((b) => b.attributes["aria-label"].slice(0, 10));
  assert.deepEqual(odd, ["2026-03-02", "2026-03-03"]);
  const own = renderView(viewById("calendar-heatmap"), { rows: [act({ first_session_utc: "2026-03-10T00:00:00Z", day_utc: "2026-03-10" }, "Unusual-Hours Activity")], subArtifact: "Unusual-Hours Activity" });
  assert.equal(byClass(own.container, "abb-cal-d").filter((b) => b.className.includes("odd")).length >= 1, true);
});

test("calendar heatmap: no dated rows says so; spans over 36 months keep only the latest 36 grids", () => {
  assert.match(show("calendar-heatmap", [act({ summary: "x" })], { subArtifact: "Activity Day" }).container.textContent, /No dated rows/);
  const r = show("calendar-heatmap", [act({ day_utc: "2022-01-15" }), act({ day_utc: "2026-02-15" })], { subArtifact: "Activity Day" });
  const heads = byClass(r.container, "abb-cal-m").map((m) => m.children[0].textContent);
  assert.equal(heads.length, 36);
  assert.equal(heads[0], "2023-03");
  assert.equal(heads[35], "2026-02");
});

// ---------- hits in context ----------
const { groupHits, valueOf } = await import(new URL("hits-in-context.js", D));
const hit = (sub, F) => fact(sub, F);

test("hits in context: grouped by sub-artifact and matched value, places sum each fact's pathCount (default 1)", () => {
  const g = groupHits([
    hit("Keyword Hit", { matchedValue: "alpha" }), hit("Keyword Hit", { matchedValue: "beta", occurrenceCount: "5" }), hit("Keyword Hit", { matchedValue: "alpha" }),
    hit("PII Hit", { matchedValue: "alpha", entityType: "Email" }), hit("YARA Hit", {}),
  ]);
  assert.deepEqual(g.map((x) => [x.key, x.places, x.occurrences]), [["Keyword Hit|alpha", 2, 2], ["Keyword Hit|beta", 1, 5], ["PII Hit|alpha", 1, 1], ["YARA Hit|(no value)", 1, 1]]);
  assert.equal(g[2].kind, "Email");
  assert.equal(g[1].kind, "Keyword Hit");
  assert.equal(valueOf(hit("Hash Match", { address: "a", sha256: "b" })), "a");
});

test("hits in context: places count distinct paths, pathless facts count via recordCount", () => {
  const g = groupHits([hit("Keyword Hit", { matchedValue: "a", path: "/u/x", alsoFoundAt: "/u/y" }), hit("Keyword Hit", { matchedValue: "a", path: "/u/x" }), hit("Keyword Hit", { matchedValue: "a", recordCount: "2" })]);
  assert.equal(g[0].places, 4);
});

test("hits in context: the selected head lists all its places, matched value plain", () => {
  const rows = [hit("Keyword Hit", { matchedValue: "secret", contextSnippet: "a SECRET b", path: "/x" }), hit("Keyword Hit", { matchedValue: "secret", contextSnippet: "c secret d", path: "/y" }), hit("Keyword Hit", { matchedValue: "other", contextSnippet: "o other", path: "/z" })];
  const r = show("hits-in-context", rows, { subArtifact: "Keyword Hit" });
  assert.equal(byClass(r.container, "abb-hc-head").length, 2);
  assert.equal(byClass(r.container, "abb-hc-occ").length, 2); // first head is selected: both of its places
  byClass(r.container, "abb-hc-head")[1].click();
  assert.equal(byClass(r.container, "abb-hc-occ").length, 1);
  assert.deepEqual(tags(r.container, "MARK").map((m) => m.textContent), ["other"]);
  assert.ok(tags(r.container, "MARK").every((m) => m.className === "abb-mark plain")); // bold + underline only, no fill
});

test("hits in context: a pathless fact's places are its recordCount", () => {
  const g = groupHits([hit("PII Hit", { matchedValue: "a", recordCount: "4" })]);
  assert.equal(g[0].places, 4);
});

test("hits in context: places count records, occurrences get their own pill", () => {
  const rows = [hit("PII Hit", { matchedValue: "a@b.c", contextSnippet: "x a@b.c y", occurrenceCount: "3" }), hit("PII Hit", { matchedValue: "a@b.c", contextSnippet: "z a@b.c", occurrenceCount: "2" })];
  const r = show("hits-in-context", rows, { subArtifact: "PII Hit" });
  assert.match(r.container.textContent, /2 places/);
  assert.doesNotMatch(r.container.textContent, /5 places/);
  assert.match(r.container.textContent, /5 occurrences/);
  assert.equal(byClass(r.container, "abb-hc-occ").length, 2);
  assert.match(r.container.textContent, /3 occurrences/);
});

// ---------- browser sessions ----------
const visit = (t, browser = "Chrome", F = {}) => fact("Browsing History", { visit_time_utc: t, browser, url: "https://a.example", ...F });
// as the report does it: the open sub-artifact's rows, with every other row only reachable as a sibling
const showSub = (id, all, sub) => show(id, all.filter((f) => f.SubArtifact === sub), { subArtifact: sub, allFacts: all });
const min = (n) => new Date(Date.UTC(2026, 0, 1, 10, 0) + n * 60000).toISOString();

test("browser sessions: a gap of more than 30 minutes starts a new session, per browser", () => {
  const r = show("browser-sessions", [visit(min(0)), visit(min(10)), visit(min(40)), visit(min(71)), visit(min(5), "Firefox")], { subArtifact: "Browsing History" });
  assert.match(r.container.textContent, /5 events/);
  assert.match(r.container.textContent, /3 sessions/);
  const headers = byClass(r.container, "bs-ses").map((n) => n.textContent);
  assert.deepEqual(headers.sort(), ["Chrome11:11:00 to 11:11:00  ·  1 item(s): 1 visits", "Chrome10:00:00 to 10:40:00  ·  3 item(s): 3 visits", "Firefox10:05:00 to 10:05:00  ·  1 item(s): 1 visits"].sort());
});

test("browser sessions: executable downloads are counted, undated events get their own group", () => {
  const rows = [fact("Downloads", { download_time_utc: min(1), file_name: "setup.exe", browser: "Chrome" }), fact("Downloads", { download_time_utc: min(2), file_name: "a.txt", browser: "Chrome" }), fact("Executable Download", { download_time_utc: min(3), file_name: "run.exe", browser: "Chrome" }), fact("Search Terms", { term: "q" })];
  const r = showSub("browser-sessions", rows, "Executable Download");
  assert.match(r.container.textContent, /1 executable downloads/); // only the Executable Download sub-artifact is tagged; setup.exe in Downloads is not
  assert.equal(byClass(r.container, "bc-tag").filter((t) => t.textContent === "executable").length, 1);
  const u = show("browser-sessions", [fact("Search Terms", { term: "q" }), fact("Search Terms", { term: "r", searched_at_utc: min(1) })], { subArtifact: "Search Terms" });
  assert.match(u.container.textContent, /No timestamp/);
});

test("browser sessions: on Downloads it shows only downloads, never searches, visits or tabs", () => {
  const rows = [fact("Downloads", { download_time_utc: min(1), file_name: "a.txt", browser: "Chrome" }), fact("Search Terms", { searched_at_utc: min(2), term: "q", browser: "Chrome" }), visit(min(3)), fact("Open Tabs / Sessions", { last_accessed_utc: min(4), url: "https://t.example", browser: "Chrome" })];
  const r = showSub("browser-sessions", rows, "Downloads");
  assert.match(r.container.textContent, /1 events/);
  assert.deepEqual(byClass(r.container, "bs-ses").map((n) => n.textContent), ["Chrome10:01:00 to 10:01:00  ·  1 item(s): 1 downloads"]);
  assert.doesNotMatch(r.container.textContent, /t\.example|Search|Open tab/);
});

// ---------- terminal replay ----------
const cmd = (t, user, sess, command, extra = {}) => fact("Shell Command History", { timestamp_utc: t, user, session_id: sess, command, ...extra });

test("terminal replay: lines group under a header per user and session", () => {
  const rows = [cmd(min(1), "alice", "s1", "ls"), cmd(min(2), "alice", "s1", "pwd"), cmd(min(3), "alice", "s2", "id"), cmd(min(4), "bob", "s1", "whoami"), fact("Shell Command History", { timestamp_utc: min(5), command: "x", source_file: "/home/carol/.bash_history" })];
  const r = show("terminal-replay", rows, { subArtifact: "Shell Command History" });
  assert.deepEqual(byClass(r.container, "bc-hd").map((n) => n.textContent), ["alice · s1", "alice · s2", "bob · s1", "carol"]);
  assert.equal(byClass(r.container, "bc-item").length, 5);
  assert.match(r.container.textContent, /All users \(3\)/);
});

test("terminal replay: the time gutter is dropped for a block with no times and kept ('no time') on undated lines of a dated block", () => {
  const rows = [cmd(undefined, "zed", "z1", "ls"), cmd(undefined, "zed", "z1", "pwd"), cmd(min(1), "amy", "a1", "id"), cmd(undefined, "amy", "a1", "whoami")];
  const r = show("terminal-replay", rows, { subArtifact: "Shell Command History" });
  const items = byClass(r.container, "bc-item").map((n) => n.textContent);
  assert.equal(items.filter((t) => t.includes("no time")).length, 1);
  assert.ok(items.some((t) => t.includes("ls") && !t.includes("no time")));
  assert.ok(items.some((t) => t.includes("whoami") && t.includes("no time")));
});

test("terminal replay: user selector filters, sudo and audit lines get their own prompt, warnings follow their line", () => {
  const rows = [cmd(min(1), "alice", "s1", "ls"), cmd(min(2), "bob", "s1", "rm -rf /x", { risk_indicator: "Destructive" }), fact("Auth/Sudo Log", { timestamp_utc: min(3), user: "bob", session_id: "s1", event_type: "sudo", elevated_to: "root", command: "cat /etc/shadow" }), fact("Audit Log (auditd)", { timestamp_utc: min(4), user: "bob", session_id: "s1", command: "execve" })];
  const r = show("terminal-replay", rows, { subArtifact: "Shell Command History" });
  const sel = tags(r.container, "SELECT")[0];
  sel.value = "bob"; sel.dispatch("change");
  const lines = byClass(r.container, "bc-item").map((n) => n.textContent);
  assert.ok(lines.some((l) => /# sudo→root cat \/etc\/shadow/.test(l)));
  assert.ok(lines.some((l) => /audit> execve/.test(l)));
  assert.ok(!r.container.textContent.includes("$ ls"), "alice's line is filtered out");
});

test("terminal replay: a flagged command is still shown with its warning after it", () => {
  const r = show("terminal-replay", [cmd(min(2), "bob", "s1", "rm -rf /x", { risk_indicator: "Destructive" })], { subArtifact: "Shell Command History" });
  assert.match(byClass(r.container, "bc-item")[0].textContent, /\$ rm -rf \/x/);
  assert.equal(byClass(r.container, "bc-warn").length, 1);
});

// ---------- process tree ----------
const proc = (pid, ppid, image = "app", F = {}) => fact("Process Snapshot", { pid, ppid, image, ...F });
const nodes = (c) => byClass(c, "bc-node");
const pad = (n) => n.attributes.style ?? n.style.paddingLeft;

test("process tree: parent/child nesting with depth indent after Expand all", () => {
  const r = show("process-tree", [proc("1", "0", "init"), proc("2", "1", "sh"), proc("3", "2", "ls")], { subArtifact: "Process Snapshot" });
  assert.equal(nodes(r.container).length, 2); // roots start open, children collapsed
  byClass(r.container, "bc-chip").find((b) => b.textContent === "Expand all").click();
  assert.deepEqual(nodes(r.container).map((n) => n.style.paddingLeft), ["4px", "20px", "36px"]);
  byClass(r.container, "bc-chip").find((b) => b.textContent === "Collapse all").click();
  assert.equal(nodes(r.container).length, 1);
});

test("process tree: orphans, self-parents and unknown parents become roots", () => {
  const r = show("process-tree", [proc("10", "999", "orphan"), proc("11", "11", "self"), proc("12", "", "noparent")], { subArtifact: "Process Snapshot" });
  assert.deepEqual(nodes(r.container).map((n) => n.style.paddingLeft), ["4px", "4px", "4px"]);
  assert.match(r.container.textContent, /3 processes/);
});

test("process tree: cycles terminate and every process in them is still shown", () => {
  const rows = [proc("1", "2", "a"), proc("2", "1", "b"), proc("3", "4", "c"), proc("4", "5", "d"), proc("5", "3", "e"), proc("6", "6", "f")];
  const r = show("process-tree", rows, { subArtifact: "Process Snapshot" });
  byClass(r.container, "bc-chip").find((b) => b.textContent === "Expand all").click();
  assert.ok(nodes(r.container).length >= 6);
});

test("process tree: each process in a cycle is listed once", () => {
  const rows = [proc("1", "2", "a"), proc("2", "1", "b"), proc("3", "4", "c"), proc("4", "5", "d"), proc("5", "3", "e"), proc("6", "6", "f")];
  const r = show("process-tree", rows, { subArtifact: "Process Snapshot" });
  byClass(r.container, "bc-chip").find((b) => b.textContent === "Expand all").click();
  assert.equal(nodes(r.container).length, 6);
});

test("process tree: risk indicator and known-bad (no parent heuristic) count as flagged", () => {
  const rows = [proc("1", "0", "/usr/bin/firefox"), proc("2", "1", "/bin/bash"), proc("3", "0", "calm"), proc("4", "0", "x", { risk_indicator: "Temp path" }), fact("Known-Bad Process Image", { pid: "5", image: "evil" })];
  const r = show("process-tree", rows, { subArtifact: "Process Snapshot" });
  byClass(r.container, "bc-chip").find((b) => b.textContent === "Expand all").click();
  assert.deepEqual(byClass(r.container, "bc-tag").map((t) => t.textContent).sort(), ["Known-Bad Process Image", "Temp path"].sort());
  assert.match(r.container.textContent, /2 flagged/);
});

test("process tree: a very deep parent chain does not overflow the stack", () => {
  const rows = Array.from({ length: 5000 }, (_, i) => proc(String(i), String(i - 1), "p"));
  show("process-tree", rows, { subArtifact: "Process Snapshot" });
});

// ---------- connection map ----------
const conn = (addr, F = {}) => fact("Network Connections", { remote_address: addr, ...F });
const lines = (c) => tags(c, "LINE").map((l) => l.attributes.stroke);

test("connection map: C2 matches colour red and sort first, others blue, ambient hosts dropped", () => {
  const rows = [conn("5.6.7.8:80"), conn("5.6.7.8:81"), conn("1.2.3.4:443", { owner_command: "curl" }), conn("127.0.0.1:1"), conn("0.0.0.0:0"), conn("[::1]:80"), conn("[2001:db8::1]:443"), fact("C2 Endpoint Match", { remote_address: "1.2.3.4:443" }), fact("C2 Endpoint Match", { remote_address: "9.9.9.9:1" })];
  const r = show("connection-map", rows, { subArtifact: "Network Connections" });
  assert.match(r.container.textContent, /4 remote endpoints/);
  assert.match(r.container.textContent, /2 known-bad/);
  const stroke = lines(r.container);
  assert.deepEqual(stroke, ["var(--color-critical-red)", "var(--color-critical-red)", "var(--color-glow-blue-light)", "var(--color-glow-blue-light)"]);
  const titles = tags(r.container, "TITLE").map((t) => t.textContent);
  assert.ok(titles.some((t) => t.startsWith("9.9.9.9: 0 connection(s)") && t.endsWith("(known-bad)")), "C2 endpoint with no live connection is still plotted");
  assert.ok(titles.some((t) => t.startsWith("1.2.3.4: 1 connection(s), curl")));
  assert.ok(titles.some((t) => t.startsWith("2001:db8::1: 1")));
});

test("connection map: only Network Connections and C2 Endpoint Match offer the map (Wi-Fi lists are not endpoints)", () => {
  assert.equal(viewById("connection-map").subArtifacts.includes("Saved Wi-Fi Networks"), false);
  assert.deepEqual([...viewById("connection-map").subArtifacts].sort(), ["C2 Endpoint Match", "Network Connections"]);
});

// ---------- day timeline ----------
const when = (day, hhmmss) => `${day}T${hhmmss}Z`;
const tl = (t, sub = "Process Execution") => fact(sub, { time_created_utc: t });
const evs = (c) => byClass(c, "vt-ev");

test("day timeline: defaults to the busiest day, rows sorted by time under hour headings, undated rows ignored", () => {
  const rows = [tl(when("2026-01-01", "10:00:00")), tl(when("2026-01-02", "10:00:00")), tl(when("2026-01-02", "11:00:00")), fact("Prefetch", { last_run_times_utc: when("2026-01-02", "11:30:00") }), fact("Prefetch", { note: "no time" })];
  const r = renderView(viewById("day-timeline"), { rows, subArtifact: "Process Execution", renderAll: true });
  const sel = tags(r.container, "SELECT")[0];
  assert.equal(sel.value, "2026-01-02");
  assert.deepEqual(sel.children.map((o) => o.textContent), ["2026-01-02 (3)", "2026-01-01 (1)"]); // newest day first, count per day
  assert.equal(evs(r.container).length, 3);
  assert.deepEqual(byClass(r.container, "vt-hour").map((n) => n.children[0].textContent), ["10:00", "11:00"]);
  sel.value = "2026-01-01"; sel.dispatch("change");
  assert.equal(evs(r.container).length, 1);
});

test("day timeline: a prefetch row with several run times yields one event per run; clicking an event opens its fact", () => {
  const a = tl(when("2026-01-02", "10:10:05")), b = tl(when("2026-01-02", "10:11:00"));
  const pf = fact("Prefetch", { last_run_times_utc: `${when("2026-01-02", "10:20:00")};${when("2026-01-02", "10:21:00")}` });
  const r = renderView(viewById("day-timeline"), { rows: [b, a], allFacts: [a, b, pf], subArtifact: "Process Execution", renderAll: true });
  const items = evs(r.container);
  assert.equal(items.length, 4);
  items[0].click();
  assert.deepEqual(r.opened, [a]); // oldest first within the day
  items[3].click();
  assert.equal(r.opened[1], pf);
});

test("day timeline: nothing timestamped says so", () => {
  const r = renderView(viewById("day-timeline"), { rows: [fact("Prefetch", {})], subArtifact: "Prefetch" });
  assert.match(r.container.textContent, /No timestamped events/);
});

// ---------- file explorer ----------
const fx = (path, extra = {}, sub = "LNK Files") => fact(sub, { full_path: path, ...extra });
const files = (c) => byClass(c, "bc-node").map((n) => n.textContent);

test("file explorer: backslash and slash paths share one tree, file:// and percent-encoding are decoded", () => {
  const r = show("file-explorer", [fx("C:\\Users\\bob\\a.txt"), fx("C:/Users/bob/b.txt"), fx("file:///C:/Users/bob/my%20file.txt"), fx("C:/Users/bob/%E0%A4%A.txt")], { subArtifact: "LNK Files" });
  const rows = files(r.container);
  assert.ok(rows.includes("▾bob/ 4"), JSON.stringify(rows));
  assert.ok(rows.includes("my file.txt"));
  assert.ok(rows.includes("a.txt") && rows.includes("b.txt"));
  assert.ok(rows.includes("%E0%A4%A.txt"), "malformed escape is kept raw, not thrown");
  assert.match(r.container.textContent, /4 paths/);
});

test("file explorer: empty and odd paths are skipped or kept literally without throwing", () => {
  const r = show("file-explorer", [fx(""), fx("/"), fx("///"), fx("\\\\"), fx("C:"), fx("..\\..\\etc\\passwd"), fact("LNK Files", { note: "no path field" }), fact("LNK Files", undefined)], { subArtifact: "LNK Files" });
  assert.match(r.container.textContent, /2 paths/);
  assert.ok(files(r.container).includes("C:"));
});

test("file explorer: deleted marking from sub-artifact name or the deleted field", () => {
  const rows = [fx("/d/a.txt", {}, "Recycle Bin"), fx("/d/b.txt", {}, "NTFS $MFT (Deleted)"), fx("/d/c.txt", { deleted: "true" }), fx("/d/d.txt", { deleted: true }), fx("/d/e.txt", { deleted: "false" }), fx("/d/f.txt")];
  const r = show("file-explorer", rows, { subArtifact: "LNK Files" });
  assert.match(r.container.textContent, /4 deleted/);
  assert.equal(byClass(r.container, "bc-tag").filter((t) => t.textContent === "deleted").length, 4);
  assert.deepEqual(byClass(r.container, "bc-del").map((n) => n.textContent).sort(), ["a.txt", "b.txt", "c.txt", "d.txt"]);
  const dirOnly = show("file-explorer", [fx("/z/x.txt", {}, "Trash")], { subArtifact: "Trash" });
  assert.ok(byClass(dirOnly.container, "bc-del").some((n) => n.textContent === "z/"), "a directory holding only deleted items is marked deleted");
});

// ---------- the smaller views ----------
const { groupOf, nameIndex, groupEvents } = await import(new URL("app-shelf.js", D));
const { facets } = await import(new URL("util.js", D));
const { toItem } = await import(new URL("reader.js", D));

test("app shelf: only a category sub-artifact pins a group; names are never matched against patterns", () => {
  assert.equal(groupOf(fact("VPN Apps", { name: "x" }), new Map()), "vpn");
  assert.equal(groupOf(fact("Installed Applications", { name: "Mullvad VPN" }), new Map()), "other");
  assert.equal(groupOf(fact("Installed Applications", { name: "Tool X" }), new Map([["tool x", "darkweb"]])), "darkweb");
  assert.equal(groupOf(fact("Installed Applications", { name: "Calculator" }), new Map()), "other");
});

const instEv = (package_, action, t, version = "1") => fact("App Install History", { package: package_, action, timestamp_utc: t, version }, "mobile.ios.sysdiagnose");
test("app shelf: install history is one tile per app, events oldest first, name from Installed Applications", async () => {
  const ia = fact("Installed Applications", { application: "Bumble", package: "com.moxco.bumble" }, "mobile.ios");
  const rows = [instEv("com.moxco.bumble", "removed", "2026-10-20T10:00:00Z"), instEv("com.moxco.bumble", "installed", "2026-09-01T10:00:00Z"), instEv("com.x.y", "updated", "2026-10-25T10:00:00Z")];
  const names = nameIndex([ia, ...rows]);
  assert.equal(names.get("com.moxco.bumble"), "Bumble");
  const units = groupEvents(rows, names);
  assert.deepEqual(units.map((u) => [u.name, u.facts.length]), [["com.x.y", 1], ["Bumble", 2]]);
  assert.deepEqual(units[1].facts.map((f) => f.Fields.action), ["installed", "removed"]);
  const r = show("app-shelf", rows, { subArtifact: "App Install History", allFacts: [ia, ...rows] });
  assert.equal(byClass(r.container, "abb-tile").length, 2);
  assert.equal(byClass(r.container, "abb-ev-row").length, 3);
  assert.match(byClass(r.container, "abb-n")[1].textContent, /Bumble/);
  assert.match(r.container.textContent, /3 events . 2 apps/);
  r.dispose();
});

test("facets: a literal (null) value reads 'not recorded'", () => {
  const items = [{ v: "(null)" }, { v: "(null)" }, { v: "x" }];
  const f = facets(items, [["Installer", (i) => i.v]], () => {});
  assert.match(f.node.textContent, /not recorded/);
  assert.doesNotMatch(f.node.textContent, /\(null\)/);
});

test("reader: item title, folder and deleted derivation, key/value fallback body", () => {
  const i = toItem(fact("Recovered Documents", { path: "C:\\docs\\a.txt", modified_utc: "t" }));
  assert.deepEqual([i.title, i.folder, i.deleted, i.when], ["a.txt", "C:\\docs", true, "t"]);
  assert.match(i.body, /File Path: C:\\docs\\a.txt/);
  assert.equal(toItem(fact("Notes", { title: "T", body: "B", locked: "true" })).locked, true);
  assert.equal(toItem(fact("Notes", {})).title, "(untitled)");
});

test("person card: message and call counts join on the last 10 digits of the number", () => {
  const person = fact("Contacts", { name: "Amy", phone_numbers: ["+1 (555) 000-0001"] }, "mobile.ios");
  const allFacts = [person, fact("WhatsApp Messages", { counterpart: "+15550000001" }, "mobile.ios"), fact("WhatsApp Messages", { counterpart: "0015550000001" }, "mobile.ios"), fact("Call Log", { counterpart: "5550000001" }, "mobile.ios")];
  const r = renderView(viewById("person-card"), { rows: [person], allFacts, subArtifact: "Contacts", moduleId: "mobile.ios", renderAll: true });
  assert.match(r.container.textContent, /2 WhatsApp message\(s\)/);
  assert.match(r.container.textContent, /1 call\(s\)/);
  const btn = byClass(r.container, "bc-act").find((b) => /WhatsApp/.test(b.textContent));
  btn.click();
  assert.deepEqual([r.navigated[0][0], r.navigated[0][1]], ["WhatsApp Messages", "chat"]);
});

test("silent skips: rows a view cannot place say so (no name / no date / no path / no time)", () => {
  const shelf = show("app-shelf", [fact("Installed Applications", { name: "A" }), fact("Installed Applications", {}), fact("Installed Applications", {})], { subArtifact: "Installed Applications" });
  assert.match(shelf.container.textContent, /2 rows not shown \(no name\) — see Table/);
  const cal = show("calendar-heatmap", [act({ day_utc: "2026-03-01" }), act({ summary: "x" })], { subArtifact: "Activity Day" });
  assert.match(cal.container.textContent, /1 row not shown \(no date\)/);
  const tl = show("day-timeline", [fact("Prefetch", { executable: "a.exe" })], { subArtifact: "Prefetch" });
  assert.match(tl.container.textContent, /1 row not shown \(no time\)/);
});

test("calendar heatmap: the unusual-hours ring uses the same day basis as the buckets (UTC for Activity Day)", async () => {
  const { dayOfInstant } = await import(new URL("calendar-heatmap.js", D));
  assert.equal(dayOfInstant("2026-03-02T23:30:00Z", true), "2026-03-02");
  const r = renderView(viewById("calendar-heatmap"), { rows: [act({ day_utc: "2026-03-02" })], allFacts: [act({ day_utc: "2026-03-02" }), act({ first_session_utc: "2026-03-02T23:30:00Z" }, "Unusual-Hours Activity")], subArtifact: "Activity Day" });
  assert.deepEqual(byClass(r.container, "abb-cal-d").filter((b) => b.className.includes("odd")).map((b) => b.attributes["aria-label"].slice(0, 10)), ["2026-03-02"]);
});
