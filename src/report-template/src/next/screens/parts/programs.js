// Programs seen running or set to run: ranked list (top 10 / show all), reason chips, account and unsigned filters. Moved from Machine summary to Activity unchanged.
import { el, fmtN, fmtInstant } from "../../../modules/dom.js";
import { buildPrograms } from "../../../modules/correlation-summary.js";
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
  const reasons = (p) => { const f = linked(p), r = []; if (f) r.push("in finding"); if (isBad(p)) r.push(p.sig === "unsigned" ? "unsigned" : "bad signature"); if (USER_DIR.test(dirOf(p))) r.push("user folder"); return r; };
  const rankOf = (p) => { const f = linked(p); return f && RANK[f.tier] >= 2 ? 0 : f ? 1 : isBad(p) ? 2 : USER_DIR.test(dirOf(p)) ? 3 : 4; };
  const openProgram = (p) => { const f = linked(p), t = latest(p); sheet.open({ title: p.label ?? p.name, sub: "Program the scan saw run or registered to run", body: [
    kvRows([["Records naming it", fmtN(p.seen)], ["Runs", p.runs == null ? null : fmtN(p.runs)], ["Signed", p.sig ?? "not checked"], ["Latest time", t ? fmtInstant(new Date(t).toISOString()) : null], ["Accounts", [...p.accounts].join(", ")]]),
    h4("Path"), preBox([p.path ?? "not recorded"]), h4("Seen in"), preBox([...p.sources]), ...(p.folders.size ? [h4("Ran from"), preBox([...p.folders])] : [])],
    foot: f ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, `Open the finding: ${f.title.slice(0, 48)}`) : null }); };
  const PS = { acct: "all", bad: false, all: false, order: "most" };
  const countOf = (p) => p.runs ?? p.seen;
  function drawPrograms() {
    const rows = P.rows.filter((p) => (PS.acct === "all" || p.accounts.has(PS.acct)) && (!PS.bad || isBad(p))).sort((a, b) => rankOf(a) - rankOf(b) || (PS.order === "most" ? countOf(b) - countOf(a) || b.seen - a.seen : countOf(a) - countOf(b) || a.seen - b.seen) || a.name.localeCompare(b.name)); // risk first, count breaks ties
    const shown = PS.all ? rows : rows.slice(0, 10);
    const filt = el("div", { class: "filters", style: "margin:0 0 var(--s3)" }, [
      accounts.length > 1 ? el("button", { type: "button", class: "chip", "aria-haspopup": "menu", "aria-pressed": String(PS.acct !== "all"), onClick: (e) => menu(e.currentTarget, [["Any account", () => { PS.acct = "all"; drawPrograms(); }, PS.acct === "all"], ...accounts.map((a) => [a, () => { PS.acct = a; drawPrograms(); }, PS.acct === a])]) }, [icon("user"), `Account: ${PS.acct === "all" ? "any" : PS.acct}`, icon("chevron")]) : null,
      seg([["most", "Most seen"], ["rare", "Rarely seen"]], () => PS.order, (v) => { PS.order = v; drawPrograms(); }),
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
        return el("button", { type: "button", class: "kv prog", "data-path": d, onClick: () => openProgram(p) }, [
          el("span", { class: "k", style: "min-width:0" }, [el("b", { class: "w6", style: "color:var(--label-1)" }, [f ? el("i", { class: `sevdot ${f.tier}`, style: "margin-right:8px", title: `In finding: ${f.title}` }) : null, p.label ?? p.name, ...reasons(p).slice(0, 2).map((r) => el("span", { class: "chip chip-sm chip-reason" }, r))]), el("small", { class: "c-3", style: `display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;${RISKY_DIR.test(d) ? "color:var(--sev-medium)" : ""}` }, cleanText(d) || (isBad(p) ? p.sig : "path not recorded"))]),
          el("span", { class: "v rowpill" }, [el("span", { style: "text-align:right;white-space:nowrap" }, [p.runs != null ? `Run ${plural(p.runs, "time")}` : plural(p.seen, "record"), el("small", {}, t ? shortWhen(t) : "no time recorded")]), chev()])]); }));
    const keep = progHost.querySelector(".rows-scroll")?.scrollTop ?? 0, y = scrollY;
    progHost.replaceChildren(...[P.rows.length ? filt : null, rows.length ? el("div", { class: "rows-scroll prog-scroll", tabindex: "0", "aria-label": "Programs, scrollable" }, list) : empty(P.rows.length ? "No program matches these filters." : "No execution records are in this report, so there is no program list. That is not proof nothing ran."),
      rows.length > 10 ? el("div", { style: "padding-top:var(--s2)" }, el("button", { type: "button", class: "btn ghost", onClick: () => { PS.all = !PS.all; drawPrograms(); } }, [PS.all ? "Show top 10" : `Show all ${fmtN(rows.length)}`, icon("chevD")])) : null,
      P.osShipped ? el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, `${fmtN(P.osShipped)} stock OS programs left out`) : null].filter(Boolean));
    const sc = progHost.querySelector(".rows-scroll"); if (sc) sc.scrollTop = keep; if (scrollY !== y) scrollTo(0, y);
  }
  drawPrograms();
  tip.bind(progHost, "[data-path]", (t) => (t.dataset.path ? el("div", {}, [el("div", { class: "t-footnote c-3" }, "Path"), el("div", { class: "mono t-subhead" }, t.dataset.path)]) : null));
  return { node: progHost, count: P.rows.length };
}
