import { el, clear, onDisplayTimezoneChange } from "./dom.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { timezoneToggle } from "./facts-table.js";
import { CORRELATION_MODULE, parseFinding } from "./correlation.js";
import { buildPrograms, renderPrograms } from "./correlation-summary.js";
import { buildEndpoints, renderEndpoints } from "./correlation-endpoints.js";
import { openRecord, closeDrawer, expandInDialog, closeExpanded, goToFinding } from "./correlation-drawer.js";
import { hideTip, toLocal, dayIndex, dayIso, isoDay, dayLabelY } from "./correlation-ui.js";

// Machine Summary (gateway correlation-engine.md §3.10): the whole machine rather than the findings — Programs and Network
// endpoints, computed in the browser from the module islands. Its own date/account filter applies to Programs only.

export function renderMachineSummary(container, { facts, modules, truncations }) {
  const findings = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding);
  findings.forEach((f, i) => { f.index = i; });
  const findingById = new Map(findings.map((f) => [f.id, f]));
  const names = new Map(modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  const moduleName = (id) => names.get(id) ?? id;
  const programs = buildPrograms(facts), endpoints = buildEndpoints(facts);
  const state = { r0: 0, r1: 0, minDay: 0, maxDay: 0, acct: "all" };
  const span = () => {
    const days = programs.rows.flatMap((p) => p.times.map((t) => dayIndex(toLocal(t))));
    state.minDay = state.r0 = days.length ? Math.min(...days) : 0;
    state.maxDay = state.r1 = days.length ? Math.max(...days) : 0;
  };
  span();
  const accounts = [...new Set(programs.rows.flatMap((p) => [...p.accounts]))].sort();

  clear(container);
  container.appendChild(el("div", { class: "flex flex-wrap items-end justify-between gap-3 mb-2" }, [
    el("div", {}, [el("h1", { class: "text-[30px] font-semibold text-text-primary" }, "Machine Summary"),
      el("p", { class: "text-[14px] text-text-secondary mt-1" }, "The whole machine, not just the findings, computed from the records in this report.")]),
    timezoneToggle(),
  ]));
  const filters = el("div", { class: "no-print flex flex-wrap items-center gap-3 mb-4 text-[12px] text-text-muted" });
  const printNote = el("p", { class: "print-only text-[12px] mb-2" });
  const progCard = el("div", { class: "glass-card p-5 cor-fixed" }), epCard = el("div", { class: "glass-card p-5 mt-4" });
  container.append(filters, printNote, progCard, epCard);

  // a program row that a finding cites opens that finding on the Correlation page
  const select = (i) => { closeDrawer(); if (findings[i]) goToFinding(findings[i].id); };
  const refresh = () => renderPrograms(progCard, { programs, truncations, state, findingById, select, refresh });
  function drawFilters() {
    clear(filters);
    const date = (label, value, pick) => el("label", { class: "inline-flex items-center gap-1.5" }, [label, el("input", { type: "date", class: "cor-input", min: dayIso(state.minDay), max: dayIso(state.maxDay), value: dayIso(value), onChange: (e) => { if (e.target.value) pick(isoDay(e.target.value)); } })]);
    const set = (a, b) => { state.r0 = Math.max(state.minDay, Math.min(a, b)); state.r1 = Math.min(state.maxDay, Math.max(a, b)); drawFilters(); refresh(); };
    filters.append(
      el("span", { class: "text-text-secondary font-medium" }, "Programs from"),
      date("From", state.r0, (d) => set(d, state.r1)),
      date("To", state.r1, (d) => set(state.r0, d)),
      el("button", { type: "button", class: "filter-chip", onClick: () => set(state.minDay, state.maxDay) }, "All dates"),
      el("label", { class: "inline-flex items-center gap-1.5 ml-auto" }, ["Account", el("select", { class: "cor-input max-w-[220px]", "aria-label": "Account", onChange: (e) => { state.acct = e.target.value; drawFilters(); refresh(); } },
        [["all", "All accounts"], ...accounts.map((a) => [a, a])].map(([v, l]) => el("option", { value: v, selected: v === state.acct ? "selected" : null }, l)))]),
    );
    printNote.textContent = `Programs filter: ${dayLabelY(state.r0)} – ${dayLabelY(state.r1)}, ${state.acct === "all" ? "all accounts" : `account ${state.acct}`}.`;
  }
  drawFilters();
  refresh();
  const openConnection = (f) => openRecord(f, {
    title: `${f.Fields.owner_command ?? `pid ${f.Fields.pid ?? "?"}`} → ${f.Fields.remote_address && !/^(0\.0\.0\.0|\*|::)?(:0)?$/.test(f.Fields.remote_address) ? f.Fields.remote_address : `listening ${f.Fields.local_address ?? ""}`}`,
    term: f.Fields.remote_address && !/^(0\.0\.0\.0|\*|::)?(:0)?$/.test(f.Fields.remote_address) ? f.Fields.remote_address : f.Fields.local_address,
    moduleName, findingById,
  });
  renderEndpoints(epCard, { endpoints, truncations, findingById, openRecord: openConnection, expand: expandInDialog });

  // the map has no width while the view is hidden, so fit it whenever the view comes on screen or the window changes
  let visible = false;
  onViewLifecycle(container, {
    enter: () => { visible = true; requestAnimationFrame(() => epCard.refitMap?.()); },
    exit: () => { visible = false; closeDrawer(); closeExpanded(); hideTip(); },
  });
  window.addEventListener("resize", () => { if (visible) epCard.refitMap?.(); });
  onDisplayTimezoneChange(() => { span(); drawFilters(); refresh(); });
}
