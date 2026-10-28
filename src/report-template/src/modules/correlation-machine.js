import { el, clear, onDisplayTimezoneChange } from "./dom.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { timezoneToggle } from "./facts-table.js";
import { CORRELATION_MODULE, parseFinding } from "./correlation.js";
import { buildConclusions, renderConclusions } from "./machine-conclusions.js";
import { buildPrograms, renderPrograms } from "./correlation-summary.js";
import { buildEndpoints, renderEndpoints, isListen, progOf } from "./correlation-endpoints.js";
import { isPhoneOnly } from "./correlation-verdict.js";
import { openRecord, closeDrawer, expandInDialog, closeExpanded, goToFinding } from "./correlation-drawer.js";
import { hideTip, toLocal, dayIndex, dayLabelY, minOf, maxOf, dateRangeInputs } from "./correlation-ui.js";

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
    // a zone switch keeps a narrowed range (day numbers are the ISO dates), clamped to the new span; a full range stays full
    const full = state.r0 <= state.minDay && state.r1 >= state.maxDay, was = [state.r0, state.r1];
    const days = programs.rows.flatMap((p) => p.times.map((t) => dayIndex(toLocal(t))));
    state.minDay = days.length ? minOf(days) : 0;
    state.maxDay = days.length ? maxOf(days) : 0;
    const clamp = (d) => Math.max(state.minDay, Math.min(state.maxDay, d));
    [state.r0, state.r1] = full ? [state.minDay, state.maxDay] : was.map(clamp);
  };
  span();
  const accounts = [...new Set(programs.rows.flatMap((p) => [...p.accounts]))].sort();

  clear(container);
  container.appendChild(el("div", { class: "flex flex-wrap items-end justify-between gap-3 mb-2" }, [
    el("div", {}, [el("h1", { class: "text-[30px] font-semibold text-text-primary" }, "Machine Summary"),
      el("p", { class: "text-[14px] text-text-secondary mt-1" }, "The whole machine, not just the findings, computed from the records in this report.")]),
    timezoneToggle(),
  ]));
  const conclusionsHost = el("div", {});
  renderConclusions(conclusionsHost, buildConclusions({ facts, modules, truncations }));
  container.appendChild(conclusionsHost);
  const filters = el("div", { class: "no-print flex flex-wrap items-center gap-3 mb-4 text-[12px] text-text-muted" });
  const printNote = el("p", { class: "print-only text-[12px] mb-2" });
  const progCard = el("div", { class: "glass-card p-5 cor-fixed" }), epCard = el("div", { class: "glass-card p-5 mt-4" });
  const phoneOnly = isPhoneOnly(facts);
  if (phoneOnly) container.appendChild(el("p", { class: "text-[12px] text-text-muted mb-4" }, "Programs and network endpoints are computer artifacts; not shown for a phone."));
  else container.append(filters, printNote, progCard, epCard);

  // a program row that a finding cites opens that finding on the Correlation page
  const select = (i) => { closeDrawer(); if (findings[i]) goToFinding(findings[i].id); };
  const refresh = () => phoneOnly || renderPrograms(progCard, { programs, truncations, state, findingById, select, refresh });
  function drawFilters() {
    clear(filters);
    const set = (a, b) => { state.r0 = Math.max(state.minDay, Math.min(a, b)); state.r1 = Math.min(state.maxDay, Math.max(a, b)); drawFilters(); refresh(); };
    filters.append(
      el("span", { class: "text-text-secondary font-medium" }, "Programs from"),
      ...dateRangeInputs(state.minDay, state.maxDay, state.r0, state.r1, set),
      el("button", { type: "button", class: "filter-chip", onClick: () => set(state.minDay, state.maxDay) }, "All dates"),
      el("label", { class: "inline-flex items-center gap-1.5 ml-auto" }, ["Account", el("select", { class: "cor-input max-w-[220px]", "aria-label": "Account", onChange: (e) => { state.acct = e.target.value; drawFilters(); refresh(); } },
        [["all", "All accounts"], ...accounts.map((a) => [a, a])].map(([v, l]) => el("option", { value: v, selected: v === state.acct ? "selected" : null }, l)))]),
    );
    printNote.textContent = `Programs filter: ${dayLabelY(state.r0)} – ${dayLabelY(state.r1)}, ${state.acct === "all" ? "all accounts" : `account ${state.acct}`}.`;
  }
  drawFilters();
  refresh();
  // the same listening test and program name as the map and table
  const openConnection = (f) => openRecord(f, {
    title: `${progOf(f.Fields)} → ${isListen(f.Fields) ? `listening ${f.Fields.local_address ?? ""}` : f.Fields.remote_address}`,
    term: isListen(f.Fields) ? f.Fields.local_address : f.Fields.remote_address,
    moduleName, findingById,
  });
  if (!phoneOnly) renderEndpoints(epCard, { endpoints, truncations, findingById, openRecord: openConnection, expand: expandInDialog });

  // the map has no width while the view is hidden, so fit it whenever the view comes on screen or the window changes
  let visible = false;
  onViewLifecycle(container, {
    enter: () => { visible = true; requestAnimationFrame(() => epCard.refitMap?.()); },
    exit: () => { visible = false; closeDrawer(); closeExpanded(); hideTip(); },
  });
  window.addEventListener("resize", () => { if (visible) epCard.refitMap?.(); });
  onDisplayTimezoneChange(() => { span(); drawFilters(); refresh(); });
}
