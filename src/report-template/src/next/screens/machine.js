// Machine summary: what we concluded about the machine, every program the scan saw, and every network endpoint (map plus table).
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildConclusions } from "../../modules/machine-conclusions.js";
import { buildPrograms, truncationsFor, parseRules, NOT_EVALUABLE } from "../../modules/correlation-summary.js";
import { buildEndpoints, mapNodes, isListen, progOf, hostOf, placeOf } from "../../modules/correlation-endpoints.js";
import { CORRELATION_MODULE, parseFinding } from "../../modules/correlation.js";
import { ABSENT, toLocal, dayIndex, dayLabelY, shortWhen } from "../../modules/correlation-ui.js";
import { slug } from "../../modules/dom.js";
import { sheet, sevPill, tip, vizTools } from "../shell/kit.js";
import { icon, sv } from "../shell/icons.js";
import { pageHead, sectionH, empty, card, chipRow, miniTable, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const RISKY_DIR = /[\\/](downloads|temp|tmp|desktop|appdata[\\/]roaming|appdata[\\/]local[\\/]temp)([\\/]|$)/i;

// old hash targets from machine-conclusions become next routes
function routeFor(app, href) {
  if (!href) return null;
  if (href === "#correlation") return "#/correlation";
  const mod = /^#module-(.+)$/.exec(href);
  if (mod) return `#/m/${encodeURIComponent(app.shown.find((m) => slug(m.Id) === mod[1])?.Id ?? mod[1])}`;
  for (const m of app.shown) for (const sub of app.index.get(m.Id)?.keys() ?? []) if (href === `#sub-${slug(m.Id)}-${slug(sub)}`) return subRoute(m.Id, sub);
  return null;
}
const trimNote = (list) => list.length ? el("p", { class: "t-subhead", style: "color:var(--sev-medium);margin:0 0 12px" }, `Built from the rows in this report, which the volume budget trimmed: ${list.map((t) => `${t.SubArtifact} ${fmtN(t.Carried)} of ${fmtN(t.Total)}`).join("; ")}. The rest are in facts.json, so an item can be missing here and still be on the machine.`) : null;

function conclusions(app, list) {
  const full = list.filter((s) => s.lines.length), quiet = list.filter((s) => !s.lines.length && s.state !== "unassessed"), un = list.filter((s) => !s.lines.length && s.state === "unassessed");
  const names = (l) => l.map((s) => s.title).join(", ");
  const isWide = (s) => s.id === "notexamined" || s.lines.length > 5;
  const secs = [...full.filter((s) => !isWide(s)), ...full.filter(isWide)].map((s, i) => {
    const shown = s.lines.slice(0, 12), more = s.lines.length - shown.length;
    const wide = isWide(s);
    return el("section", { class: `card ${wide ? "span-12" : "span-6"}`, "aria-labelledby": `mc-${s.id}` }, [
      el("div", { class: "card-head" }, [el("div", {}, [el("h3", { id: `mc-${s.id}` }, `${i + 1}. ${s.title}`), s.note ? el("p", { class: "sub" }, s.note) : null])]),
      el("div", { class: "rows" }, [...shown.map((l) => {
        const route = l.finding ? `#/correlation/${encodeURIComponent(l.finding)}` : l.term ? `#/search/${encodeURIComponent(l.term)}` : routeFor(app, l.href);
        const kind = /Full-disk|encryptor/i.test(l.tag) ? "fde" : /Live indicator/i.test(l.tag) ? "ioc" : null;
        return el(route ? "button" : "div", { class: "row", style: `text-align:left;width:100%;align-items:flex-start;${l.sub ? "padding-left:36px" : ""}`, ...(route ? { type: "button", onClick: () => app.go(route) } : {}) }, [
          el("span", { style: "min-width:92px;flex:none" }, l.tier ? sevPill(l.tier, kind) : el("span", { class: "tag" }, "No score")), el("span", { class: "grow" }, [el("span", { class: "tag", style: "display:block" }, l.tag), el("span", { class: "title", style: "white-space:normal;display:block;font-weight:500" }, l.text)]), route ? icon("chevron", "chev") : null]);
      }), more > 0 ? el("p", { class: "t-subhead c-3", style: "padding:8px 16px" }, `and ${fmtN(more)} more (see the records).`) : null])]);
  });
  return [el("div", { class: "grid" }, secs),
    quiet.length ? el("p", { class: "t-subhead c-2", style: "margin:16px 0 0" }, `Nothing found in: ${names(quiet)}.`) : null,
    un.length ? el("p", { class: "t-subhead", style: "margin:8px 0 0;color:var(--sev-medium)" }, `Not assessed: ${names(un)}. The module that answers ${un.length === 1 ? "this" : "these"} did not run; that is not a clean result.`) : null];
}

function programsCard(app, facts, findingById) {
  const P = buildPrograms(facts), trunc = app.truncations;
  const days = P.rows.flatMap((p) => p.times.map((t) => dayIndex(toLocal(t))));
  const minDay = days.length ? Math.min(...days.slice(0, 5e4)) : 0, maxDay = days.length ? days.reduce((a, b) => (b > a ? b : a), -Infinity) : 0;
  const S = { r0: minDay, r1: maxDay, acct: "all", bad: false, order: "most" };
  const accounts = [...new Set(P.rows.flatMap((p) => [...p.accounts]))].sort();
  const isBad = (p) => p.sig === "unsigned" || p.sig === "invalid signature";
  const host = el("div", {});
  const linked = (p) => [...p.refs].map((r) => findingById.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0];
  const open = (p) => { const f = linked(p), last = p.times.length ? p.times.reduce((a, b) => (b > a ? b : a)) : null; sheet.open({ title: p.label ?? p.name, sub: "Program the scan saw run or registered to run", body: [
    kvRows([["Records naming it", fmtN(p.seen)], ["Runs", p.runs == null ? null : fmtN(p.runs)], ["Signed", p.sig ?? "not checked"], ["Latest time", last ? fmtInstant(new Date(last).toISOString()) : null], ["Accounts", [...p.accounts].join(", ")]]),
    h4("Path"), preBox([p.path ?? "not recorded"]), h4("Seen in"), preBox([...p.sources]), ...(p.folders.size ? [h4("Ran from"), preBox([...p.folders])] : [])],
    foot: f ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(f.id)}`); } }, `Open the finding: ${f.title.slice(0, 48)}`) : null }); };
  function draw() {
    const inRange = (p) => (p.times.length === 0 ? S.r0 <= minDay && S.r1 >= maxDay : p.times.some((t) => { const d = dayIndex(toLocal(t)); return d >= S.r0 && d <= S.r1; }));
    const filtered = P.rows.filter((p) => inRange(p) && (S.acct === "all" || p.accounts.has(S.acct)));
    const shown = filtered.filter((p) => !S.bad || isBad(p)).sort((a, b) => (S.order === "most" ? b.seen - a.seen : a.seen - b.seen) || a.name.localeCompare(b.name));
    const unsignedN = filtered.filter(isBad).length, hidden = P.rows.length - filtered.length;
    const mx = Math.log10(Math.max(1, ...filtered.map((p) => p.seen)) + 1);
    host.replaceChildren(...[
      trimNote(truncationsFor(trunc, P.pairs)),
      el("div", { class: "filters", style: "margin:0 0 12px" }, [
        chipRow([["most", "Most seen"], ["rare", "Rarest"]], () => S.order, (v) => { S.order = v; draw(); }),
        el("button", { class: "chip", type: "button", "aria-pressed": String(S.bad), onClick: () => { S.bad = !S.bad; draw(); } }, ["Only unsigned or invalid", el("span", { class: "num", style: "color:var(--sev-medium)" }, String(unsignedN))]),
        accounts.length > 1 ? el("select", { class: "theme-pick", "aria-label": "Account", onChange: (e) => { S.acct = e.target.value; draw(); } }, [["all", "All accounts"], ...accounts.map((a) => [a, a])].map(([v, t]) => el("option", { value: v, selected: S.acct === v ? "" : null }, t))) : null,
        days.length ? el("span", { class: "t-footnote c-3" }, `Programs with a record time between ${dayLabelY(S.r0)} and ${dayLabelY(S.r1)}`) : null,
        days.length && (S.r0 > minDay || S.r1 < maxDay) ? el("button", { class: "chip", onClick: () => { S.r0 = minDay; S.r1 = maxDay; draw(); } }, "All dates") : null,
        days.length ? el("label", { class: "t-footnote c-3" }, ["From ", el("input", { type: "date", value: new Date(S.r0 * 864e5).toISOString().slice(0, 10), min: new Date(minDay * 864e5).toISOString().slice(0, 10), max: new Date(maxDay * 864e5).toISOString().slice(0, 10), onChange: (e) => { const d = Math.floor(Date.parse(e.target.value) / 864e5); if (d === d) S.r0 = Math.max(minDay, Math.min(d, S.r1)); draw(); } })]) : null,
        days.length ? el("label", { class: "t-footnote c-3" }, ["To ", el("input", { type: "date", value: new Date(S.r1 * 864e5).toISOString().slice(0, 10), min: new Date(minDay * 864e5).toISOString().slice(0, 10), max: new Date(maxDay * 864e5).toISOString().slice(0, 10), onChange: (e) => { const d = Math.floor(Date.parse(e.target.value) / 864e5); if (d === d) S.r1 = Math.min(maxDay, Math.max(d, S.r0)); draw(); } })]) : null]),
      P.rows.length === 0 ? empty("No execution records are in this report, so there is no program list. An empty list is not proof nothing ran: the execution collectors may not have run or found anything.") : miniTable([
        { label: "Program", get: (p) => (p.label ?? p.name).toLowerCase(), cell: (p) => el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [linked(p) ? el("i", { class: `sevdot ${linked(p).tier}`, title: `In finding: ${linked(p).title}` }) : null, el("b", { class: "w5" }, p.label ?? p.name)]) },
        { label: "Records naming it", num: true, get: (p) => p.seen, cell: (p) => el("span", { style: "display:inline-flex;gap:8px;align-items:center;justify-content:flex-end" }, [el("span", { class: "meter", style: "width:60px" }, el("i", { style: `width:${Math.max(6, (Math.log10(p.seen + 1) / mx) * 100)}%` }), ), fmtN(p.seen)]) },
        { label: "Runs", num: true, get: (p) => p.runs, cell: (p) => (p.runs == null ? "—" : fmtN(p.runs)) },
        { label: "Signed", get: (p) => p.sig ?? "zz", cell: (p) => el("span", { style: isBad(p) ? "color:var(--sev-medium);font-weight:560" : "", class: p.sig ? "" : "c-3" }, p.sig ?? "not checked") },
        { label: "Latest time", get: (p) => (p.times.length ? p.times.reduce((a, b) => (b > a ? b : a)) : null), cell: (p) => (p.times.length ? shortWhen(p.times.reduce((a, b) => (b > a ? b : a))) : "—") },
        { label: "Ran from", get: (p) => [...p.folders][0] ?? "", cell: (p) => { const d = [...p.folders][0] ?? ""; return el("span", { class: "mono t-footnote", style: RISKY_DIR.test(d) ? "color:var(--sev-medium)" : "", title: d }, d.length > 40 ? `…${d.slice(-39)}` : d || "—"); } },
        { label: "Seen in", get: (p) => [...p.sources].join(", "), cell: (p) => el("span", { class: "c-3 t-footnote", title: [...p.sources].join(", ") }, [...p.sources].join(", ").slice(0, 46)) },
      ], shown, { onRow: open, searchText: (p) => `${p.label} ${p.name} ${p.path} ${[...p.folders].join(" ")} ${[...p.accounts].join(" ")}` }),
      el("p", { class: "note", style: "margin-top:10px" }, `${plural(shown.length, "program")}${hidden ? `; ${hidden} hidden by the date or account filter` : ""}${P.osShipped ? `; ${fmtN(P.osShipped)} stock OS programs left out` : ""}. "Records naming it" is the count across the whole scan. "Signed" comes from the record, or any record in the scan that checked the same path or hash; "not checked" means none did.`)].filter(Boolean));
  }
  draw();
  return card("Programs", "Every program the scan saw run or registered to run, from Prefetch, UserAssist, Amcache and every execution source in this scan.", host);
}

function endpointsCard(app, facts, findingById) {
  const E = buildEndpoints(facts);
  if (!E.conns.length) return card("Network endpoints", null, empty("No network connection records are in this report. The live connection collector may not have run, which is different from a machine with no connections."));
  const flagOf = (f) => { const fl = E.flags.get(f.Fields.remote_address); const fd = String(f.Fields.finding_refs ?? "").split(",").map((r) => findingById.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0]; return fl ? { tier: fl.tier, text: fl.what, fd } : fd ? { tier: fd.tier, text: `In finding: ${fd.title}`, fd } : null; };
  const { left } = mapNodes(E.conns);
  const open = (f) => { const F = f.Fields, m = flagOf(f); sheet.open({ title: `${progOf(F)} → ${isListen(F) ? `listening ${F.local_address ?? ""}` : F.remote_address}`, sub: "Connection record", body: [
    kvRows([["Program", progOf(F)], ["Remote", F.remote_address], ["Local", F.local_address], ["State", F.state], ["Protocol", F.protocol], ["Place", isListen(F) ? "This PC" : placeOf(hostOf(F.remote_address))], ["Flag", m?.text]]), h4("Record"), preBox(Object.entries(F).filter(([, v]) => !ABSENT(v)).map(([k, v]) => `${k}: ${v}`))],
    foot: m?.fd ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(m.fd.id)}`); } }, "Open the finding") : null }); };
  // programs on the left, their remote hosts on the right; one group per program, hover for what it reaches
  let top = Math.min(10, left.length);
  const mapHost = el("div", { class: "rows-scroll", style: "max-height:560px" });
  const drawMap = (all) => {
    const progs = left.slice(0, all ? left.length : top), RH = 26, W = Math.max(560, (document.querySelector(".page")?.clientWidth ?? 1000) - 100), LW = 230, RW = Math.min(360, W - LW - 80);
    let y = 8; const kids = [];
    for (const p of progs) {
      const remotes = [...p.remotes.keys()], n = Math.max(1, remotes.length + (p.listen.length ? 1 : 0)), py = y + (n * RH) / 2;
      kids.push(sv("rect", { x: 0, y: py - 12, width: LW, height: 24, rx: 12, fill: "var(--tint-fill)", stroke: "var(--tint-edge)", "data-p": p.name, tabindex: "0" }), sv("text", { x: 12, y: py + 4, style: "fill:var(--label-1);font-size:12px" }, p.name.length > 30 ? `${p.name.slice(0, 29)}…` : p.name));
      remotes.forEach((addr, i) => {
        const ry = y + i * RH + RH / 2, worst = p.remotes.get(addr).map(flagOf).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0];
        kids.push(sv("path", { d: `M${LW} ${py}C${LW + 60} ${py} ${W - RW - 60} ${ry} ${W - RW} ${ry}`, fill: "none", stroke: worst ? `var(--sev-${worst.tier})` : "var(--hairline-strong)", "stroke-width": worst ? 2 : 1 }),
          sv("rect", { x: W - RW, y: ry - 10, width: RW, height: 20, rx: 10, fill: worst ? `var(--sev-${worst.tier}-fill)` : "var(--fill-2)", stroke: worst ? `var(--sev-${worst.tier})` : null, "data-c": E.conns.indexOf(p.remotes.get(addr)[0]), tabindex: "0", style: "cursor:pointer" }),
          sv("text", { x: W - RW + 10, y: ry + 4, style: `fill:var(--label-2);font-size:11px;pointer-events:none` }, `${addr.length > 36 ? addr.slice(0, 35) + "…" : addr} · ${placeOf(hostOf(addr))}`));
      });
      if (p.listen.length) { const ry = y + remotes.length * RH + RH / 2; kids.push(sv("path", { d: `M${LW} ${py}C${LW + 60} ${py} ${W - RW - 60} ${ry} ${W - RW} ${ry}`, fill: "none", stroke: "var(--hairline-strong)", "stroke-dasharray": "4 4" }), sv("rect", { x: W - RW, y: ry - 10, width: RW, height: 20, rx: 10, fill: "none", stroke: "var(--hairline-strong)", "data-c": E.conns.indexOf(p.listen[0]), tabindex: "0", style: "cursor:pointer" }), sv("text", { x: W - RW + 10, y: ry + 4, style: "fill:var(--label-3);font-size:11px;pointer-events:none" }, `listening on ${plural(p.listen.length, "port")}`)); }
      y += n * RH + 14;
    }
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${y}`, role: "group", "aria-label": "Programs and the remote hosts they connect to" }, kids);
    svg.addEventListener("click", (e) => { const c = e.target.closest("[data-c]"); if (c) open(E.conns[+c.dataset.c]); });
    mapHost.replaceChildren(svg);
  };
  tip.bind(mapHost, "[data-c],[data-p]", (t) => { if (t.dataset.p) { const p = left.find((x) => x.name === t.dataset.p); return { title: p.name, rows: [["Remote hosts", p.remotes.size], ["Listening ports", p.listen.length || null]] }; } const f = E.conns[+t.dataset.c], m = flagOf(f); return { title: isListen(f.Fields) ? "Listening" : f.Fields.remote_address, rows: [["Program", progOf(f.Fields)], ["State", f.Fields.state], ["Place", isListen(f.Fields) ? "This PC" : placeOf(hostOf(f.Fields.remote_address))], ...(m ? [["Flag", m.text, m.tier]] : [])], note: "Click for the record" }; });
  const tools = vizTools({ zin: () => { top = Math.max(3, Math.ceil(top / 2)); drawMap(); }, zout: () => { top = Math.min(left.length, top * 2); drawMap(); }, reset: () => { top = Math.min(10, left.length); drawMap(); }, expand: () => { const c = tools.node.closest(".card"); const on = c.classList.toggle("viz-expanded"); mapHost.style.maxHeight = on ? "none" : "560px"; drawMap(on); } });
  drawMap();
  const rows = E.conns;
  return el("div", { class: "stack gap5" }, [
    card("Network map", `${plural(left.length, "program")} and what they connect to. Select a remote host for its record.`, el("div", {}, [trimNote(truncationsFor(app.truncations, E.pairs)), mapHost]), tools.node),
    card("Connections", "Every connection record, listening ports included. Nothing is ever contacted from this report.", miniTable([
      { label: "Program", get: (f) => progOf(f.Fields) },
      { label: "Remote", get: (f) => (isListen(f.Fields) ? "listening" : f.Fields.remote_address), cell: (f) => (isListen(f.Fields) ? el("span", { class: "c-3" }, `listening ${f.Fields.local_address ?? ""}`) : el("span", { class: "mono" }, f.Fields.remote_address)) },
      { label: "Place", get: (f) => (isListen(f.Fields) ? "This PC" : placeOf(hostOf(f.Fields.remote_address))) },
      { label: "State", get: (f) => f.Fields.state ?? "" },
      { label: "Flag", get: (f) => { const m = flagOf(f); return m ? 4 - RANK[m.tier] : 9; }, cell: (f) => { const m = flagOf(f); return m ? el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [sevPill(m.tier), el("span", { class: "t-footnote c-3" }, m.text.slice(0, 44))]) : "—"; } },
    ], rows, { onRow: open, searchText: (f) => `${progOf(f.Fields)} ${f.Fields.remote_address} ${f.Fields.local_address} ${f.Fields.state}` }))]);
}

export async function mount(host, app) {
  host.append(pageHead("Machine summary", "The whole machine, not only the findings, computed from the records in this report."), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the records.")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The records could not be read: ${e?.message ?? e}`)); return {}; }
  host.lastChild.remove();
  const findings = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding);
  const byId = new Map(findings.map((f) => [f.id, f]));
  host.append(sectionH("What we concluded about this machine", "Built from the records; not assessed is not a clean result"), ...conclusions(app, buildConclusions({ facts, modules: app.shown, truncations: app.truncations })).filter(Boolean),
    sectionH("Programs"), programsCard(app, facts, byId), sectionH("Network endpoints"), endpointsCard(app, facts, byId));
  void parseRules; void NOT_EVALUABLE;
  return {};
}
