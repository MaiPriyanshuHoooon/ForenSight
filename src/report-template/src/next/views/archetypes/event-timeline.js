// Event timeline: day sections of plain-language sentences, repeats stacked, a quiet colour lane per category.
import { el, icon, seg, chip, pickChip, sevPill, isScored } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, fmtInstant, highlight } from "../../../modules/dom.js";
import { headline } from "../drawer.js";
import { fx, msOf, hhmm, dayKey, dayLabel, shortDay, searchBox, hueOf, trunc, nice } from "./shared.js";

const PAGE = 300, GAP = 10 * 60e3;
const base = (p) => String(p ?? "").split(/[\\/]/).pop();
const ltype = (s) => /^\d+\s*-\s*([^(]+)/.exec(s ?? "")?.[1]?.trim();
export const viable = (facts) => facts.length >= 5;

const WIN = {
  4624: ["Sign-ins", (x) => `${x.tu} signed in${ltype(x.logon_type) ? ` (${ltype(x.logon_type).toLowerCase()})` : ""}`], 4625: ["Sign-ins", (x) => `Failed sign-in for ${x.tu}`, "Failure"],
  4634: ["Sign-ins", (x) => `${x.tu} signed out`], 4647: ["Sign-ins", (x) => `${x.tu} signed out`], 4648: ["Sign-ins", (x) => `${x.su} used explicit credentials to act as ${x.tu}`], 4672: ["Sign-ins", (x) => `Special privileges assigned to ${x.su}`],
  4720: ["Accounts", (x) => `Account ${x.tn} created by ${x.su}`], 4722: ["Accounts", (x) => `Account ${x.tn} enabled by ${x.su}`], 4724: ["Accounts", (x) => `Password of ${x.tn} reset by ${x.su}`], 4726: ["Accounts", (x) => `Account ${x.tn} deleted by ${x.su}`],
  4732: ["Accounts", (x) => `${x.member ?? x.tn} added to a local group by ${x.su}`], 4738: ["Accounts", (x) => `Account ${x.tn} changed by ${x.su}`], 4740: ["Accounts", (x) => `Account ${x.tn} locked out`, "Failure"],
  1102: ["Logs", (x) => `Security log cleared by ${x.su}`], 104: ["Logs", (x) => `${x.channel} log cleared by ${x.su}`],
  4698: ["Tasks", (x) => `Scheduled task created: ${base(x.task)}`], 106: ["Tasks", (x) => `Scheduled task registered: ${base(x.task)}`], 140: ["Tasks", (x) => `Scheduled task updated: ${base(x.task)}`], 141: ["Tasks", (x) => `Scheduled task deleted: ${base(x.task)}`],
  100: ["Tasks", (x) => `Task started: ${base(x.task)}`], 102: ["Tasks", (x) => `Task finished: ${base(x.task)}`], 200: ["Tasks", (x) => `Task action started: ${base(x.task)}`], 201: ["Tasks", (x) => `Task action completed: ${base(x.task)}`],
  4776: ["Sign-ins", (x) => `Password checked for ${x.tu}`], 5140: ["Network shares", () => "Network share accessed"], 4768: ["Sign-ins", (x) => `Kerberos ticket requested for ${x.tu}`], 4769: ["Sign-ins", (x) => `Kerberos service ticket requested by ${x.tu}`],
  4688: ["Programs", (x) => `Program started: ${base(x.proc)}`], 4104: ["Programs", () => "PowerShell script block recorded"], 800: ["Programs", (x) => `PowerShell ran: ${trunc(String(x.data ?? "").split("\n")[0], 110)}`],
};

function model(f) {
  const x = f.Fields, id = x.event_id;
  const w = { tu: x.data_TargetUserName ?? x.data_UserName ?? "an account", su: x.data_SubjectUserName ?? "an account", tn: x.data_TargetUserName ?? x.data_SamAccountName ?? "an account", member: x.data_MemberName, task: x.data_TaskName, proc: x.data_NewProcessName, data: x.data_Data, logon_type: x.logon_type, channel: x.channel };
  const win = WIN[id];
  const t = msOf(fx(f, "event_time", "time_created_utc", "timestamp_utc", "first_seen_utc", "first_event_utc", "woke_at"));
  const crash = x.crash_kind ?? x.crash_type;
  const cat = x.record_type ?? win?.[0] ?? (crash ? "Crashes" : null) ?? x.log_buffer ?? (x.channel ? base(x.channel) : null) ?? f.SubArtifact;
  const gen = (x.event_id != null ? `Event ${x.event_id}${x.provider ? ` from ${String(x.provider).replace(/^Microsoft-Windows-/, "")}` : ""}` : null);
  const text = (x.summary ? String(x.summary).replace(/\s*\(x\d+\)(?=\.?$)/, "") : null) ?? (win ? win[1](w) : null) ?? x.event ?? (x.message ? String(x.message).split("\n")[0] : null) ?? (crash ? `${x.process ?? x.process_name ?? "A process"} crashed (${crash})` : null) ?? gen ?? headline(f);
  const raw = x.outcome ?? x.audit_result ?? win?.[2] ?? null;
  const outcome = raw ? (/fail|denied|reject|refus|block/i.test(raw) ? "Failure" : /success/i.test(raw) ? "Success" : nice(raw)) : null;
  const n = Number(x.occurrence_count ?? x.record_count ?? 1) || 1;
  const user = x.user_account ?? x.data_TargetUserName ?? x.data_SubjectUserName ?? x.user ?? null;
  return { f, x, t, end: msOf(fx(f, "last_event_utc", "last_seen", "last_seen_utc")) ?? t, start: msOf(fx(f, "first_event_utc", "first_seen_utc")) ?? t, cat: String(cat), text: String(text), outcome, n, user: user && !/\$$|^-$/.test(user) ? String(user) : null, who: x.logging_process ?? x.provider ?? x.process ?? null };
}
const glyph = (c) => /unlock|login|logon|sign|passw/i.test(c) ? "lock" : /crash|tamper|fail|log$/i.test(c) ? "warn" : /download|malware|file/i.test(c) ? "download" : "target";

export function mount(host, app, ctx) {
  const open = opener(app);
  const rows = ctx.facts.map(model).sort((a, b) => (a.t ?? Infinity) - (b.t ?? Infinity));
  // stack repeats: same category and sentence, each within ten minutes of the last
  const groups = []; const open1 = new Map();
  for (const r of rows) {
    const k = `${r.cat}|${r.text}`, g = open1.get(k);
    if (g && r.t != null && g.last != null && r.start - g.last <= GAP) { g.rows.push(r); g.n += r.n; g.last = Math.max(g.last, r.end); g.first = Math.min(g.first, r.start); g.hit ||= isScored(r.f) ? r.f : null; }
    else { const ng = { ...r, rows: [r], first: r.start, last: r.end, hit: isScored(r.f) ? r.f : null }; groups.push(ng); open1.set(k, ng); }
  }
  const cats = [...groups.reduce((m, g) => m.set(g.cat, (m.get(g.cat) ?? 0) + g.n), new Map())].sort((a, b) => b[1] - a[1]);
  const spell = new Map(); // lower-case account -> spelling counts, so "Priyanshu" and "priyanshu" share one chip
  const users = [...groups.reduce((m, g) => { if (!g.user) return m; const k = g.user.toLowerCase(), sp = spell.get(k) ?? spell.set(k, new Map()).get(k); sp.set(g.user, (sp.get(g.user) ?? 0) + g.n); return m.set(k, (m.get(k) ?? 0) + g.n); }, new Map())].sort((a, b) => b[1] - a[1]);
  const spelled = (k) => [...spell.get(k)].sort((a, b) => b[1] - a[1])[0][0];
  const st = { cats: new Set(), fail: false, users: new Set(), q: "", lim: PAGE };
  const redo = () => { st.lim = PAGE; draw(); };
  const bar = [];
  if (cats.length > 1) for (const [c, n] of cats.slice(0, 8)) bar.push(pickChip(c, st.cats, c, () => { redo(); }, n));
  const nf = groups.filter((g) => g.outcome === "Failure").reduce((a, g) => a + g.n, 0);
  if (nf) bar.push(chip("Failures Only", false, (on) => { st.fail = on; redo(); }, nf));
  if (users.length > 1) for (const [u, n] of users.slice(0, 5)) bar.push(pickChip(spelled(u), st.users, u, () => { redo(); }, n));
  host.appendChild(el("div", { class: "av-bar" }, [...bar, el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search")]));
  const stage = el("div", { class: "av-stage tl-stage" });
  host.appendChild(stage);

  function draw() {
    const terms = st.q ? [st.q] : [];
    const list = groups.filter((g) => (!st.cats.size || st.cats.has(g.cat)) && (!st.fail || g.outcome === "Failure") && (!st.users.size || st.users.has(g.user?.toLowerCase())) && (!st.q || `${g.text} ${g.who ?? ""} ${g.user ?? ""}`.toLowerCase().includes(st.q))).sort((a, b) => (b.first ?? -1) - (a.first ?? -1));
    const shown = list.slice(0, st.lim), nodes = []; let day = null, wrap = null;
    const dayCount = new Map(); for (const g of list) { const d = g.first != null ? dayKey(g.first) : "none"; dayCount.set(d, (dayCount.get(d) ?? 0) + g.n); }
    for (const g of shown) {
      const d = g.first != null ? dayKey(g.first) : "none";
      if (d !== day) { day = d; nodes.push(el("div", { class: "tl-day" }, [el("b", {}, d === "none" ? "No time recorded" : dayLabel(d)), el("span", { class: "av-meta" }, `${fmtN(dayCount.get(d))} event${dayCount.get(d) === 1 ? "" : "s"}`)])); wrap = el("div", { class: "tl-wrap" }); nodes.push(wrap); }
      const spanned = g.n > 1 && g.last > g.first;
      const r = el("div", { class: "tl-row", role: "button", tabindex: "0", style: `--lane:${hueOf(g.cat)}` }, [
        el("div", { class: "tl-time" }, g.first != null ? hhmm(g.first) : "—"),
        el("div", { class: "tl-ico" }, icon(glyph(g.cat), 15)),
        el("div", { class: "tl-main" }, [
          el("div", { class: "tl-text" }, [...highlight(g.text, terms, [], []), g.n > 1 ? el("span", { class: "tl-x" }, `×${fmtN(g.n)}`) : null]),
          el("div", { class: "av-meta" }, [g.cat, g.who ? String(g.who).replace(/^Microsoft-Windows-/, "") : null, g.user && !g.text.includes(g.user) ? g.user : null, spanned ? `${hhmm(g.first)} to ${hhmm(g.last)}${dayKey(g.first) !== dayKey(g.last) ? ` on ${shortDay(g.last)}` : ""}` : null].filter(Boolean).join(" · ")),
        ]),
        el("div", { class: "tl-end" }, [g.hit ? sevPill(g.hit) : null, g.outcome ? el("span", { class: `tl-out ${g.outcome === "Failure" ? "bad" : ""}` }, g.outcome) : null]),
      ]);
      const go = () => open(g.f, g.rows.map((z) => z.f), { title: trunc(g.text, 110), subtitle: `${g.cat}${g.first != null ? ` · ${fmtInstant(new Date(g.first).toISOString())}` : ""}` });
      r.addEventListener("click", go); r.addEventListener("keydown", (e) => e.key === "Enter" && go());
      wrap.appendChild(r);
    }
    stage.replaceChildren(...nodes, ...(list.length ? [] : [el("div", { class: "av-empty" }, "No events match these filters.")]), ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`)] : []));
  }
  draw();
  return { destroy() {} };
}
