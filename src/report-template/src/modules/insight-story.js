// The Story: one short plain-verb line per event, folded by day and stage, details only in the drawer (operator: the user should not have to read much).
// Built from the correlation engine's findings. The swimlane is the other structure behind the three-dot menu.
import { h, sv, svg, tip, Card } from "./phone-viz-kit.js";
import { parseFinding, GROUP_NAME } from "./correlation.js";
import { goToFinding, closeDrawer } from "./correlation-drawer.js";
import { toLocal, dayIndex } from "./correlation-ui.js";
import { SER, SEV, SEV_NAME, ms, hm, dkey, dlabel, when, base, none, kv, dlab, drawer, btn, structTool, plural } from "./insight-kit.js";
import { severityBadge } from "./theme.js";

const STAGES = { Arrived: ["↓", 0, "files arrived"], Ran: ["▶", 1, "programs ran"], Persisted: ["↻", 2, "programs set to start by themselves"], Connected: ["⇄", 3, "network connections"], Account: ["◉", 4, "account events"], Hid: ["◌", 5, "things hidden or cleared"], Opened: ["▤", 0, "flagged files opened"], Moved: ["⇢", 1, "data moves"] };
const RULE_STAGE = [["COR-DROPPER", "Arrived"], ["COR-FLAGIN", "Arrived"], ["COR-GATEKEEPER", "Arrived"], ["COR-SHELLDLRUN", "Ran"], ["COR-DOCPROG", "Ran"], ["COR-RAT", "Ran"], ["COR-FLAGOPEN", "Opened"], ["COR-CLOUDHIT", "Opened"], ["COR-WALLET", "Opened"], ["COR-DLDEL", "Hid"], ["COR-COVER", "Hid"], ["COR-VSSDEL", "Hid"], ["COR-BROWSERWIPE", "Hid"], ["COR-ANON", "Hid"], ["COR-ENCHIDE", "Hid"], ["COR-HIDDENVM", "Hid"],
  ["COR-PWGUESS", "Account"], ["COR-ACCTABUSE", "Account"], ["COR-ACCTREVIVE", "Account"], ["COR-EXPLICITCRED", "Account"], ["COR-SSHKEY", "Account"], ["COR-REMOTERUN", "Connected"], ["COR-C2ORIGIN", "Connected"],
  ["COR-SVCUSER", "Persisted"], ["COR-TASKUSER", "Persisted"], ["COR-ROOTCRON", "Persisted"], ["COR-USBOUT", "Moved"], ["COR-USBRUN", "Moved"], ["COR-ARCHIVESTAGE", "Moved"], ["COR-P2PSHARE", "Moved"]];
const GROUP_STAGE = { Hiding: "Hid", Accounts: "Account", Internet: "Connected", Removable: "Moved", Execution: "Ran", Matches: "Opened", Crypto: "Opened" };
const stageOf = (f) => RULE_STAGE.find(([p]) => f.rule.startsWith(p))?.[1] ?? GROUP_STAGE[f.group] ?? "Ran";
const nameOf = (f) => { const m = /:\s*(.+?)(?:\s\(|\s—|$)/.exec(f.title); return base(m ? m[1] : f.title) || f.title; };
const short = (t) => t.split(/\s+/).slice(0, 8).join(" ");
/** A chain joined by program name only: many different names means the link is weak. */
const lowConf = (f) => f.rule === "COR-CHAIN-01" && new Set(f.steps.filter((s) => s.item).map((s) => base(s.item).toUpperCase())).size > 3;

function headline(f) {
  const n = nameOf(f), r = f.rule, is = (p) => r.startsWith(p);
  if (is("COR-DROPPER")) return `Downloaded ${n}`;
  if (is("COR-FLAGIN")) return `Flagged file arrived: ${n}`;
  if (is("COR-FLAGOPEN")) return `Opened flagged file ${n}`;
  if (is("COR-DLRUN")) return `Downloaded and ran ${n}`;
  if (is("COR-DLDEL")) return `Downloaded, then deleted ${n}`;
  if (is("COR-CHAIN")) return lowConf(f) ? `${n}: activity joined by name only` : /→ ran$/.test(f.title) ? `${n} set to start, then ran` : `${n} ran, starts by itself`;
  if (is("COR-COVER")) return `${n} log cleared`;
  if (is("COR-VSSDEL")) return "Restore points deleted";
  if (is("COR-BROWSERWIPE")) return "Browser history wiped";
  if (is("COR-ENCHIDE")) return `${n.replace(/\.exe$/i, "")} used to hide data`;
  if (is("COR-ANON")) return "Anonymity browser ran";
  if (is("COR-PWGUESS")) return `Failed sign-ins, then ${n} got in`;
  if (is("COR-ACCTABUSE")) return `Account ${n} created, made admin`;
  if (is("COR-REMOTERUN")) return "Remote session ran new programs";
  if (is("COR-C2ORIGIN")) return `Connected to listed address ${n}`;
  if (is("COR-SVCUSER")) return `Service starts from a user folder: ${n}`;
  if (is("COR-TASKUSER")) return `Scheduled task runs ${n}`;
  if (is("COR-USBOUT")) return "Files copied to a USB drive";
  if (is("COR-USBRUN")) return `Ran ${n} from a USB drive`;
  if (is("COR-ARCHIVESTAGE")) return "Archive placed in a cloud folder";
  if (is("COR-GATEKEEPER")) return `Downloaded and opened ${n}`;
  if (is("COR-SHELLDLRUN")) return `Shell fetched and ran ${n}`;
  if (is("COR-DOCPROG")) return `Document launched ${n}`;
  if (is("COR-RAT")) return `Remote-access tool ${n} ran`;
  if (is("COR-ROOTCRON")) return `Root scheduled job runs ${n}`;
  if (is("COR-SSHKEY")) return "SSH key added or used";
  if (is("COR-WALLET")) return "Crypto wallet in use";
  if (is("COR-SIGNALS")) return `Several warnings on ${f.title.replace(/^Several signals on /, "")}`;
  return f.title;
}

export function buildStory(facts) {
  const list = facts.filter((f) => f.ModuleId === "analyzers.correlation" && f.SubArtifact === "Correlated Finding").map(parseFinding)
    .filter((f) => !f.rule.startsWith("COR-UNLINKED") && !f.rule.startsWith("COR-POSTURE"));
  list.forEach((f) => { f.t0 = ms(f.first); f.t1 = ms(f.last); f.stage = stageOf(f); f.line = short(headline(f)); f.low = lowConf(f); });
  list.sort((a, b) => (a.t0 ?? Infinity) - (b.t0 ?? Infinity));
  return list;
}

function findingDrawer(f) {
  drawer(f.tier ? SEV_NAME[f.tier] : "Finding", f.rule, [
    h("h3", { class: "text-[17px] font-semibold text-text-primary mt-3" }, f.title),
    kv([["When", f.t0 == null ? "no time recorded" : `${when(f.t0)}${f.t1 && f.t1 !== f.t0 ? ` to ${when(f.t1)}` : ""}`], ["Accounts", f.accounts.join(", ") || "not recorded"], ["How complete", f.completeness], ["Kind", GROUP_NAME[f.group] ?? f.group]]),
    dlab("Steps"),
    h("div", { class: "iv-steps" }, f.steps.map((s) => h("div", { class: "iv-step" }, [h("span", { class: "mono" }, s.ms == null ? "no time" : hm(s.ms)), h("span", {}, [h("b", {}, s.step), s.record_count > 1 ? ` ×${s.record_count}` : "", s.item ? h("span", { class: "iv-item" }, s.item) : null, s.sub_artifact ? h("span", { class: "mut" }, ` ${s.sub_artifact}`) : null])]))),
    ...(f.evidence.length ? [dlab("Evidence"), h("pre", { class: "iv-pre" }, f.evidence.join("\n"))] : []),
    ...(f.others.length ? [dlab("Other explanations"), h("pre", { class: "iv-pre" }, f.others.join("\n"))] : []),
    btn("Open on the Correlation page ›", () => { closeDrawer(); goToFinding(f.id); }),
  ]);
}
const findingTip = (f) => tip(f.line, [["Severity", SEV_NAME[f.tier]], ["When", f.t0 == null ? "no time recorded" : when(f.t0)], ["Accounts", f.accounts.join(", ") || "not recorded"], ["Steps", plural(f.steps.length, "step")], ["", "Click for the details"]]);
const chip = (stage) => h("span", { class: "iv-stage", style: `color:${SER[STAGES[stage][1] % SER.length]}` }, [h("i", {}, STAGES[stage][0]), stage]);

function line(f) {
  return h("button", { type: "button", class: `iv-line${f.low ? " dim" : ""}`, ...findingTip(f), onClick: () => findingDrawer(f) }, [
    h("span", { class: "mono iv-time" }, f.t0 == null ? "--:--" : hm(f.t0)), chip(f.stage), h("span", { class: "iv-text" }, f.line), severityBadge(f.tier),
  ]);
}

function narrative(zi, list, st, lowAll) {
  if (!list.length) return zi.replaceChildren(none("No linked activity found"));
  const days = new Map();
  list.forEach((f) => { const k = f.t0 == null ? "none" : dkey(f.t0); (days.get(k) ?? days.set(k, []).get(k)).push(f); });
  const keys = [...days.keys()].sort((a, b) => (a === "none" ? 1 : b === "none" ? -1 : a.localeCompare(b)));
  const rail = h("div", { class: "iv-rail" });
  keys.forEach((k) => {
    const sec = h("div", { class: "iv-day" }, [h("div", { class: "iv-dlab", ...tip(k === "none" ? "No time recorded" : dlabel(k), []) }, k === "none" ? "No time" : dlabel(k).slice(4, 10)), h("i", { class: "iv-pin" })]);
    const byStage = new Map();
    days.get(k).forEach((f) => (byStage.get(f.stage) ?? byStage.set(f.stage, []).get(f.stage)).push(f));
    for (const [stage, items] of byStage) {
      if (items.length === 1) { sec.appendChild(line(items[0])); continue; }
      const worst = items.reduce((t, x) => (["low", "medium", "high", "critical"].indexOf(x.tier) > ["low", "medium", "high", "critical"].indexOf(t) ? x.tier : t), "low");
      sec.appendChild(h("details", { class: "iv-fold" }, [
        h("summary", { class: "iv-line", ...tip(`${items.length} ${STAGES[stage][2]}`, [["", "Click to open the list"]]) }, [h("span", { class: "mono iv-time" }, "▸"), chip(stage), h("span", { class: "iv-text" }, `${items.length} ${STAGES[stage][2]}`), severityBadge(worst)]),
        h("div", { class: "iv-inner" }, items.map(line)),
      ]));
    }
    rail.appendChild(sec);
  });
  zi.replaceChildren(rail);
  const low = lowAll;
  if (low.length) zi.appendChild(h("button", { type: "button", class: `chip sm iv-lowbtn${st.showLow ? " on" : ""}`, "aria-pressed": String(st.showLow), onClick: () => { st.showLow = !st.showLow; st.redraw(); } }, `${st.showLow ? "Hide" : "Show"} ${plural(low.length, "weak link")} (joined by program name only)`));
}

function swimlane(zi, list, c) {
  if (!list.length) return zi.replaceChildren(none("No linked activity found"));
  const stages = Object.keys(STAGES).filter((s) => list.some((f) => f.stage === s)), W = c.W(), LH = 54, L = 96, T = 30, R = W - 24;
  const dated = list.filter((f) => f.t0 != null), noT = list.filter((f) => f.t0 == null);
  const lo = dated.length ? Math.min(...dated.map((f) => f.t0)) : 0, hi = dated.length ? Math.max(...dated.map((f) => f.t1 ?? f.t0)) : 1, pad = (hi - lo) * 0.04 || 6e4;
  const NT = noT.length ? 90 : 0, X = (t) => L + ((t - (lo - pad)) / (hi - lo + 2 * pad)) * (R - L - NT);
  const kids = [];
  stages.forEach((s, i) => kids.push(sv("rect", { x: 0, y: T + i * LH, width: W, height: LH, fill: i % 2 ? "var(--color-border-rest)" : "transparent", opacity: 0.35 }), sv("text", { x: 8, y: T + i * LH + LH / 2 + 4, class: "lab" }, s)));
  if (dated.length) for (let i = 0; i <= 5; i++) { const t = lo - pad + ((hi - lo + 2 * pad) * i) / 5, x = X(t); kids.push(sv("line", { x1: x, y1: T, x2: x, y2: T + stages.length * LH, class: "grd" }), sv("text", { x, y: T - 10, "text-anchor": "middle", style: "font-size:10px" }, `${dkey(t).slice(5)} ${hm(t)}`)); }
  if (noT.length) kids.push(sv("line", { x1: R - NT + 10, y1: T, x2: R - NT + 10, y2: T + stages.length * LH, class: "ax", "stroke-dasharray": "3 3" }), sv("text", { x: R - 30, y: T - 10, "text-anchor": "middle", style: "font-size:10px" }, "no time"));
  const slots = new Map(); let nt = 0;
  list.forEach((f) => {
    const li = stages.indexOf(f.stage); let x, y;
    if (f.t0 != null) {
      x = X(f.t0); const used = slots.get(li) ?? slots.set(li, []).get(li); const slot = used.filter((q) => Math.abs(q - x) < 16).length; used.push(x); y = T + li * LH + 15 + (slot % 3) * 14;
      if (f.t1 && f.t1 !== f.t0) kids.push(sv("line", { x1: x, y1: y, x2: Math.max(x + 2, X(f.t1)), y2: y, stroke: SEV[f.tier], "stroke-width": 3, opacity: 0.45 }));
    } else { x = R - 30 + ((nt % 3) - 1) * 18; y = T + li * LH + 15 + (Math.floor(nt / 3) % 3) * 14; nt++; }
    kids.push(sv("g", { ...findingTip(f), tabindex: "0", role: "button", class: "iv-hit", onClick: () => findingDrawer(f), onKeydown: (e) => { if (e.key === "Enter") findingDrawer(f); } }, [sv("circle", { cx: x, cy: y, r: 13, fill: "transparent" }), sv("rect", { x: x - 6, y: y - 6, width: 12, height: 12, transform: `rotate(45 ${x} ${y})`, fill: SEV[f.tier], stroke: SER[STAGES[f.stage][1] % SER.length], "stroke-width": 1.5 })]));
  });
  zi.replaceChildren(svg(W, T + stages.length * LH + 10, kids), h("p", { class: "note" }, "Diamond fill is the severity (Critical red, High rose, Medium amber, Low slate); the outline is the stage."));
}

// a folded group prints open so the exhibit lists every event
window.addEventListener("beforeprint", () => document.querySelectorAll(".iv-fold").forEach((d) => { d.open = true; }));

/** The Story card: narrative by default, swimlane behind the three-dot menu. */
export function renderStory(host, facts) {
  const all = buildStory(facts), st = { all, showLow: false, redraw: () => {} };
  const accts = [...new Set(all.flatMap((f) => f.accounts))].filter((a) => !/^(SYSTEM|NETWORK SERVICE|LOCAL SERVICE|localsystem)$/i.test(a)).sort().slice(0, 5);
  const days = all.filter((f) => f.t0 != null).map((f) => dayIndex(toLocal(f.t0)));
  const sw = structTool([["narr", "Narrative"], ["lane", "Swimlane"]], "narr", () => c.draw());
  const groups = [{ key: "sev", label: "Severity", opts: [["all", "All"], ["high", "High and above"], ["medium", "Medium"], ["low", "Low"]] }, ...(accts.length > 1 ? [{ key: "acct", label: "Account", opts: [["all", "All"], ...accts.map((a) => [a, a])] }] : [])];
  const c = Card(host, { title: "Story", sub: "What happened on this machine, in order. Click a line for the details.", mode: "dom", cls: "iv iv-wide", tools: [sw.node], flt: { date: days.length ? 1 : 0, d0: days.length ? Math.min(...days) : 0, d1: days.length ? Math.max(...days) : 0, groups },
    onReset: () => { st.showLow = false; c.draw(); },
    draw(zi, F) {
      const rank = { low: 0, medium: 1, high: 2, critical: 3 };
      let list = all.filter((f) => (F.g.sev === "all" || (F.g.sev === "high" ? rank[f.tier] >= 2 : f.tier === F.g.sev)) && (F.g.acct == null || F.g.acct === "all" || f.accounts.includes(F.g.acct)) && (f.t0 == null || F.day(dayIndex(toLocal(f.t0)))));
      if (sw.get() === "lane") return swimlane(zi, list, c);
      const lowAll = list.filter((f) => f.low);
      st.redraw = () => c.draw();
      narrative(zi, list.filter((f) => !f.low || st.showLow), st, lowAll);
    } });
  return c;
}
