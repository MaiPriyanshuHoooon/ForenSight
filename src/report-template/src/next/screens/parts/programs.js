// Programs seen running or set to run: ranked list (top 10 / show all), reason chips, account and unsigned filters. Shown on User Activity.
import { el, fmtN, fmtInstant } from "../../../modules/dom.js";
import { buildPrograms, programLabel } from "../../../modules/correlation-summary.js";
import { shortWhen } from "../../../modules/correlation-ui.js";
import { cleanText } from "../../shell/text.js";
import { sheet, menu, tip } from "../../shell/kit.js";
import { icon } from "../../shell/icons.js";
import { empty, seg, miniTable, plural, h4, kvRows, preBox } from "../../shell/ui.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const RISKY_DIR = /[\\/](downloads|temp|tmp|desktop|appdata[\\/]roaming|appdata[\\/]local[\\/]temp)([\\/]|$)/i;
const USER_DIR = /(^|[\\/])(downloads|desktop|temp|tmp|appdata|users[\\/][^\\/]+|home[\\/][^\\/]+)([\\/]|$)|^~[\\/]|[\\/]private[\\/]var[\\/]folders/i;
const chev = () => icon("chevron", "chev");

/** Returns { node, count } for the programs section; byId maps correlation finding ids to findings. */
export function buildProgramsPart({ facts, app, byId }) {
  const P = buildPrograms(facts);
  const progHost = el("div", {});
  const accounts = [...new Set(P.rows.flatMap((p) => [...p.accounts]))].sort();
  const isBad = (p) => p.sig === "unsigned" || p.sig === "invalid signature";
  const linked = (p) => [...p.refs].map((r) => byId.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0];
  const latest = (p) => (p.times.length ? p.times.reduce((a, b) => (b > a ? b : a)) : null);
  const dirOf = (p) => [...p.folders][0] ?? p.path ?? "";
  const reasons = (p) => { const f = linked(p), r = []; if (f) r.push("in correlated finding"); if (isBad(p)) r.push(p.sig === "unsigned" ? "unsigned" : "invalid signature"); if (USER_DIR.test(dirOf(p))) r.push("user folder"); return r; };
  const rankOf = (p) => { const f = linked(p); return f && RANK[f.tier] >= 2 ? 0 : f ? 1 : isBad(p) ? 2 : USER_DIR.test(dirOf(p)) ? 3 : 4; };
  const openProgram = (p) => { const f = linked(p), t = latest(p); sheet.open({ title: p.label ?? p.name, sub: "Program recorded as run or set to run", body: [
    kvRows([["Artefacts naming it", fmtN(p.seen)], ["Executions", basisText(p)], ["Signed", p.sig ?? "Not checked"], ["Latest time", t ? fmtInstant(new Date(t).toISOString()) : null], ["Accounts", [...p.accounts].join(", ")]]),
    h4("Path"), preBox([p.path ?? "Not recorded"]), h4("Seen in"), preBox([...p.sources]), ...(p.folders.size ? [h4("Ran from"), preBox([...p.folders])] : [])],
    foot: f ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, `Open Correlated Finding: ${f.title.slice(0, 48)}`) : null }); };
  const PS = { acct: "all", bad: false, all: false, order: "most" };
  // distinct dated executions per program, from the fields that hold a run time (not registry key or file times)
  const EXEC_TIME = { "Process Execution": ["time_created_utc"], Prefetch: ["last_run_times_utc"], UserAssist: ["last_executed_utc"], "Process Snapshot": ["start_time_utc"], "App Usage": ["start_utc"], "Audit Log (auditd)": ["first_run_utc", "last_run_utc"], "System Journal (journald)": ["first_run_utc", "last_run_utc"] };
  const dated = new Map();
  for (const f of facts) {
    const keys = EXEC_TIME[f.SubArtifact], F = f.Fields; if (!keys || !F) continue;
    const path = f.SubArtifact === "App Usage" ? F.app : ["path", "executable_path", "image", "data_NewProcessName", "executable"].map((k) => F[k]).find((v) => v && v !== "N/A");
    if (!path) continue;
    const name = programLabel(String(path)).toLowerCase().replace(/\.app$/, ""); let set = dated.get(name);
    for (const k of keys) for (const part of String(F[k] ?? "").split(/[,;]\s*/)) { const t = Date.parse(part); if (!Number.isNaN(t)) (set ??= dated.set(name, new Set()).get(name)).add(Math.floor(t / 1000)); }
  }
  // run count from the artefact when it holds one, else distinct dated executions, else artefacts naming the program
  const basis = (p) => { const d = dated.get(p.name)?.size ?? 0; return p.runs != null && p.runs >= d ? { n: p.runs, kind: "runs" } : d ? { n: d, kind: "dated" } : { n: p.seen, kind: "seen" }; };
  const countOf = (p) => basis(p).n;
  const basisText = (p) => { const b = basis(p); return b.kind === "seen" ? `Seen ${plural(b.n, "time")}` : b.kind === "dated" ? plural(b.n, "dated execution") : `Executed ${plural(b.n, "time")}`; };
  function drawPrograms() {
    const rows = P.rows.filter((p) => (PS.acct === "all" || p.accounts.has(PS.acct)) && (!PS.bad || isBad(p))).sort((a, b) => rankOf(a) - rankOf(b) || (PS.order === "most" ? countOf(b) - countOf(a) || b.seen - a.seen : countOf(a) - countOf(b) || a.seen - b.seen) || a.name.localeCompare(b.name)); // risk first, count breaks ties
    const shown = PS.all ? rows : rows.slice(0, 10);
    const filt = el("div", { class: "filters", style: "margin:0 0 var(--s3)" }, [
      accounts.length > 1 ? el("button", { type: "button", class: "chip", "aria-haspopup": "menu", "aria-pressed": String(PS.acct !== "all"), onClick: (e) => menu(e.currentTarget, [["Any account", () => { PS.acct = "all"; drawPrograms(); }, PS.acct === "all"], ...accounts.map((a) => [a, () => { PS.acct = a; drawPrograms(); }, PS.acct === a])]) }, [icon("user"), `Account: ${PS.acct === "all" ? "any" : PS.acct}`, icon("chevron")]) : null,
      seg([["most", "Most Executed"], ["rare", "Least Executed"]], () => PS.order, (v) => { PS.order = v; drawPrograms(); }),
      el("button", { type: "button", class: "chip", "aria-pressed": String(PS.bad), onClick: () => { PS.bad = !PS.bad; drawPrograms(); } }, ["Unsigned Only", el("span", { class: "n c-3" }, String(P.rows.filter(isBad).length))])]);
    const list = PS.all ? miniTable([
      { label: "Program", get: (p) => (p.label ?? p.name).toLowerCase(), cell: (p) => el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [linked(p) ? el("i", { class: `sevdot ${linked(p).tier}`, title: `Correlated finding: ${linked(p).title}` }) : null, el("b", { class: "w5" }, p.label ?? p.name), ...reasons(p).slice(0, 2).map((r) => el("span", { class: "chip chip-sm" }, r))]) },
      { label: "Artefacts Naming It", num: true, get: (p) => p.seen, cell: (p) => fmtN(p.seen) },
      { label: "Executions", num: true, get: (p) => countOf(p), cell: (p) => basisText(p) },
      { label: "Signed", get: (p) => p.sig ?? "zz", cell: (p) => el("span", { style: isBad(p) ? "color:var(--sev-medium);font-weight:560" : "", class: p.sig ? "" : "c-3" }, p.sig ?? "Not checked") },
      { label: "Latest time", get: (p) => latest(p), cell: (p) => (latest(p) ? shortWhen(latest(p)) : "—") },
      { label: "Ran from", get: (p) => [...p.folders][0] ?? "", cell: (p) => { const d = [...p.folders][0] ?? ""; return el("span", { class: "mono t-footnote", style: RISKY_DIR.test(d) ? "color:var(--sev-medium)" : "", title: d }, d.length > 40 ? `…${d.slice(-39)}` : d || "—"); } },
    ], rows, { onRow: openProgram, searchText: (p) => `${p.label} ${p.name} ${p.path} ${[...p.folders].join(" ")}` })
      : el("div", {}, shown.map((p) => { const f = linked(p), t = latest(p), d = [...p.folders][0] ?? p.path ?? "";
        return el("button", { type: "button", class: "kv prog", "data-path": d, onClick: () => openProgram(p) }, [
          el("span", { class: "k", style: "min-width:0" }, [el("b", { class: "w6", style: "color:var(--label-1)" }, [f ? el("i", { class: `sevdot ${f.tier}`, style: "margin-right:8px", title: `Correlated finding: ${f.title}` }) : null, p.label ?? p.name, ...reasons(p).slice(0, 2).map((r) => el("span", { class: "chip chip-sm chip-reason" }, r))]), el("small", { class: "c-3", style: `display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;${RISKY_DIR.test(d) ? "color:var(--sev-medium)" : ""}` }, cleanText(d) || (isBad(p) ? p.sig : "path not recorded"))]),
          el("span", { class: "v rowpill" }, [el("span", { style: "text-align:right;white-space:nowrap" }, [basisText(p), el("small", {}, t ? shortWhen(t) : "No time recorded")]), chev()])]); }));
    const keep = progHost.querySelector(".rows-scroll")?.scrollTop ?? 0, y = scrollY;
    progHost.replaceChildren(...[P.rows.length ? filt : null, rows.length ? el("div", { class: "rows-scroll prog-scroll", tabindex: "0", "aria-label": "Programs, scrollable" }, list) : empty(P.rows.length ? "No programs match these filters." : "No program execution recorded."),
      rows.length > 10 ? el("div", { style: "padding-top:var(--s2)" }, el("button", { type: "button", class: "btn ghost", onClick: () => { PS.all = !PS.all; drawPrograms(); } }, [PS.all ? "Show Top 10" : `Show All ${fmtN(rows.length)}`, icon("chevD")])) : null,
      P.osShipped ? el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, `${fmtN(P.osShipped)} stock OS programs excluded as system activity`) : null].filter(Boolean));
    const sc = progHost.querySelector(".rows-scroll"); if (sc) sc.scrollTop = keep; if (scrollY !== y) scrollTo(0, y);
  }
  drawPrograms();
  tip.bind(progHost, "[data-path]", (t) => (t.dataset.path ? el("div", {}, [el("div", { class: "t-footnote c-3" }, "Path"), el("div", { class: "mono t-subhead" }, t.dataset.path)]) : null));
  return { node: progHost, count: P.rows.length };
}
