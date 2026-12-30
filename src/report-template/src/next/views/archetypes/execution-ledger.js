// Execution ledger: one row per program (not per record), with a run strip, run count, source corroboration dots and neutral flags; out-of-place programs pinned first.
import { el, icon, seg, chip, pickChip, sevPill, isScored, tipBind, tipLine } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, fmtInstant, highlight, minOf, maxOf } from "../../../modules/dom.js";
import { fx, msOf, splitList, searchBox, sparkTicks, shortDay, trunc, nice } from "./shared.js";

const PAGE = 70, DAY = 86400e3;
const base = (p) => String(p).split(/[\\/]/).pop();
const devPath = (p) => String(p).replace(/^\\Device\\HarddiskVolume\d+/i, "");
const times = (...v) => v.flat().map(msOf).filter(Boolean);

// per-sub extractor: program name, path, run times, run count, and what the times mean
const EX = {
  Prefetch: (f) => ({ name: fx(f, "executable"), path: fx(f, "executable_path"), t: times(splitList(fx(f, "last_run_times_utc"))), runs: Number(fx(f, "run_count")) || null, unit: "runs", when: "Last Run" }),
  Amcache: (f) => { const p = fx(f, "path"); return { name: p ? base(p) : (fx(f, "product_name") ?? String(fx(f, "key") ?? "").split("|")[0]), path: p, t: times(fx(f, "key_last_write_utc")), unit: "seen", when: "Last recorded" }; },
  Shimcache: (f) => ({ name: fx(f, "path") ? base(fx(f, "path")) : (fx(f, "package_name") ?? null), path: fx(f, "path"), t: times(fx(f, "last_modified_utc")), unit: "seen", when: "File modified" }),
  "BAM/DAM": (f) => { const p = devPath(fx(f, "image_path") ?? ""); return { name: p ? base(p) : null, path: p, t: times(fx(f, "last_execution_utc")), user: fx(f, "user_sid"), unit: "runs", when: "Last Run" }; },
  UserAssist: (f) => ({ name: fx(f, "name_rot13_decoded"), path: null, t: times(fx(f, "last_executed_utc")), runs: Number(fx(f, "run_count")) || null, user: fx(f, "user"), unit: "runs", when: "Last Run" }),
  "Process Execution": (f) => { const p = fx(f, "data_NewProcessName"); return { name: p ? base(p) : (fx(f, "script_text") ? "PowerShell script block" : null), path: p, t: times(fx(f, "time_created_utc")), user: fx(f, "data_SubjectUserName"), unit: "starts", when: "Last Start" }; },
  "Logged Process Starts": (f) => ({ name: fx(f, "process_name", "package"), path: fx(f, "package"), t: times(fx(f, "first_started_utc"), fx(f, "last_started_utc")), runs: Number(fx(f, "start_count")) || null, unit: "starts", when: "Last Start" }),
  "Binary Integrity": (f) => ({ name: fx(f, "path") ? base(fx(f, "path")) : null, path: fx(f, "path"), t: [], runs: Number(fx(f, "times_seen_in_scan")) || null, unit: "seen", when: "" }),
};
const OS_PATH = /(^|[\\/])(windows|system32|syswow64|winsxs)([\\/]|$)|^\/(System|usr|sbin|bin)\/|\/Library\/Apple\//i;
const USER_DIR = /(^|[\\/])(users|home|temp|tmp|downloads|appdata|desktop)([\\/]|$)/i;
const FLAGGED = /(^|[\\/])(users|home|temp|tmp|downloads|appdata)([\\/]|$)/i;
export const viable = (facts) => facts.length >= 6;

function flagsOf(f, path) {
  const out = [], risk = fx(f, "risk_indicator");
  if (risk) out.push(nice(risk));
  if (/unsigned/i.test(fx(f, "signature_status") ?? "")) out.push("Unsigned");
  if (String(fx(f, "double_extension")) === "true") out.push("Double Extension");
  if (path && FLAGGED.test(path)) out.push("Runs from User Folder");
  else if (path && /^([a-z]:)?\\/i.test(path) && !/\\(program files|windows|programdata)/i.test(path)) out.push("Outside Program Files");
  if (fx(f, "finding_refs")) out.push("Linked to a Finding");
  return out;
}

export function mount(host, app, ctx) {
  const open = opener(app), ex = EX[ctx.subArtifact] ?? EX.Amcache;
  const by = new Map();
  for (const f of ctx.facts) {
    const m = ex(f); if (!m.name) continue;
    const key = `${m.name.toLowerCase()}|${(m.path ?? "").toLowerCase()}`;
    let g = by.get(key);
    if (!g) by.set(key, g = { name: m.name, path: m.path, t: [], runs: 0, hasRuns: false, srcs: new Set(), flags: new Set(), users: new Set(), facts: [], unit: m.unit, when: m.when });
    g.facts.push(f); g.t.push(...m.t);
    if (m.runs != null) { g.runs += m.runs; g.hasRuns = true; } else g.runs += 1;
    for (const s of splitList(fx(f, "execution_sources"), /\s*,\s*/)) g.srcs.add(s);
    for (const fl of flagsOf(f, m.path)) g.flags.add(fl);
    if (m.user) g.users.add(m.user);
  }
  const rows = [...by.values()].map((g) => {
    g.t = [...new Set(g.t)].sort((a, b) => a - b); g.last = g.t[g.t.length - 1] ?? 0;
    g.sev = g.facts.find(isScored);
    g.zone = g.flags.size || g.sev ? "out" : (g.path && OS_PATH.test(g.path)) ? "os" : "third";
    return g;
  });
  const universe = [...rows.reduce((m, g) => { g.srcs.forEach((s) => m.set(s, (m.get(s) ?? 0) + 1)); return m; }, new Map())].sort((a, b) => b[1] - a[1]);
  const dots = universe.slice(0, 6).map(([s]) => s);
  const all = rows.flatMap((g) => g.t), hi = Math.max(maxOf(all), 0), lo = all.length ? Math.max(minOf(all), hi - 30 * DAY) : 0;
  const users = [...new Set(rows.flatMap((g) => [...g.users]))];
  const st = { q: "", src: new Set(), flagged: false, win: 0, user: new Set(), lim: { out: PAGE, third: PAGE, os: PAGE }, osOpen: false };

  const bar = [];
  if (universe.length > 1) for (const [s, n] of universe.slice(0, 7)) bar.push(pickChip(`In ${s}`, st.src, s, () => { redo(); }, n));
  if (rows.some((g) => g.zone === "out")) bar.push(chip("Flagged Only", false, (on) => { st.flagged = on; redo(); }, rows.filter((g) => g.zone === "out").length));
  if (hi) bar.push(seg([{ key: "0", label: "Any Time" }, { key: "7", label: "Last 7 Days" }, { key: "30", label: "Last 30 Days" }], "0", (k) => { st.win = Number(k); redo(); }, "Time range, counted back from the newest artifact").node);
  if (users.length > 1 && users.length <= 6) for (const u of users) bar.push(pickChip(u, st.user, u, () => { redo(); }));
  host.appendChild(el("div", { class: "av-bar" }, [...bar, el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search")]));
  const list = el("div", { class: "av-stage ex-list" });
  host.appendChild(list);
  const hasT = all.length > 0;
  list.style.setProperty("--cols", ["minmax(0,1fr)", hasT && "140px", "72px", dots.length && "130px", hasT && "112px"].filter(Boolean).join(" "));
  const redo = () => { st.lim = { out: PAGE, third: PAGE, os: PAGE }; draw(); };
  const ZONES = [["out", "Out of Place", "Flagged, or running from a user folder"], ["third", "Third-Party and Other", ""], ["os", "Windows and System", "Standard operating-system locations"]];

  function rowEl(g, terms) {
    const dotNodes = dots.length ? el("div", { class: "ex-dots" }, dots.map((s) => { const d = el("i", { class: g.srcs.has(s) ? "on" : "" }); tipBind(d, () => [el("div", { class: "tt" }, s), tipLine("Recorded", g.srcs.has(s) ? "Yes" : "No")]); return d; })) : null;
    const r = el("div", { class: "ex-row", role: "button", tabindex: "0" }, [
      el("div", { class: "ex-id" }, [el("div", { class: "ex-nm" }, [el("b", {}, highlight(g.name, terms, [], [])), g.sev ? sevPill(g.sev) : null, ...[...g.flags].slice(0, 3).map((x) => el("span", { class: "vw-flag" }, x)), g.flags.size > 3 ? el("span", { class: "av-meta" }, `+${g.flags.size - 3}`) : null]), g.path ? el("div", { class: "av-mono ex-path", title: g.path }, highlight(g.path, terms, [], [])) : g.users.size ? el("div", { class: "av-meta" }, [...g.users].slice(0, 2).join(", ")) : null]),
      hasT ? el("div", { class: "ex-strip" }, [g.t.length ? sparkTicks(g.t.filter((t) => t >= lo), lo, hi, 130, 22) : el("span", { class: "av-meta" }, "no run times")]) : null,
      el("div", { class: "ex-runs" }, el("b", {}, fmtN(g.runs))),
      dotNodes ? el("div", { class: "ex-src" }, [dotNodes, el("span", { class: "av-meta" }, `${g.srcs.size} source${g.srcs.size === 1 ? "" : "s"}`)]) : null,
      hasT ? el("div", { class: "ex-last" }, el("div", {}, g.last ? shortDay(g.last) : "—")) : null,
    ]);
    tipBind(r, () => [el("div", { class: "tt" }, g.name), tipLine("Artifacts", g.facts.length), tipLine(g.when || "Time", g.last ? fmtInstant(new Date(g.last).toISOString()) : "—"), tipLine("Seen in", [...g.srcs].join(", ") || ctx.subArtifact)]);
    const extra = el("div", {}, [el("h4", {}, `All artifacts for this program (${g.facts.length})`), el("p", { class: "av-meta" }, g.t.length ? `${g.when || "Times"}: ${g.t.slice(-12).reverse().map((t) => fmtInstant(new Date(t).toISOString())).join("; ")}${g.t.length > 12 ? `; and ${g.t.length - 12} earlier` : ""}` : "No time recorded."), g.srcs.size ? el("p", { class: "av-meta" }, `Corroborated by: ${[...g.srcs].join(", ")}`) : null]);
    const go = () => open(g.facts[0], g.facts, { title: g.name, subtitle: g.path ?? ctx.subArtifact, extra });
    r.addEventListener("click", go); r.addEventListener("keydown", (e) => e.key === "Enter" && go());
    return r;
  }
  function draw() {
    const terms = st.q ? [st.q] : [], cut = st.win ? hi - st.win * DAY : 0;
    const keep = rows.filter((g) => (!st.q || `${g.name} ${g.path ?? ""}`.toLowerCase().includes(st.q)) && (!st.flagged || g.zone === "out") && (!st.src.size || [...st.src].every((s) => g.srcs.has(s))) && (!st.user.size || [...g.users].some((u) => st.user.has(u))) && (!cut || g.last >= cut));
    const nodes = [];
    if (keep.length) nodes.push(el("div", { class: "ex-head" }, [["Program"], hasT && ["Last 30 Days", "x"], [rows[0].unit === "seen" ? "Times Seen" : nice(rows[0].unit), "r"], dots.length && ["Recorded In", "x"], hasT && [rows[0].when || "Last Seen", "r x"]].filter(Boolean).map(([t, c]) => el("span", { class: c ?? "" }, t))));
    for (const [z, title, note] of ZONES) {
      const zr = keep.filter((g) => g.zone === z).sort((a, b) => (b.flags.size - a.flags.size) || (b.last - a.last) || (b.runs - a.runs));
      if (!zr.length) continue;
      const collapsed = z === "os" && !st.osOpen && !st.q;
      nodes.push(el("div", { class: "ex-zone" }, [el("h3", {}, title), el("span", { class: "av-meta" }, `${fmtN(zr.length)} program${zr.length === 1 ? "" : "s"}${note ? ` · ${note}` : ""}`), z === "os" ? el("button", { type: "button", class: "vw-btn", onClick: () => { st.osOpen = !st.osOpen; draw(); } }, st.osOpen ? "Collapse" : "Show") : null]));
      if (!collapsed) { zr.slice(0, st.lim[z]).forEach((g) => nodes.push(rowEl(g, terms))); if (zr.length > st.lim[z]) nodes.push(el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim[z] += PAGE; draw(); } }, `Show more (${fmtN(zr.length - st.lim[z])})`)); }
    }
    list.replaceChildren(...(nodes.length ? nodes : [el("div", { class: "av-empty" }, "No programs match these filters.")]));
  }
  draw();
  return { destroy() {} };
}
