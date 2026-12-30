// Left navigation: top screens, findings screens, then every sub-artifact grouped by the question it answers.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "./icons.js";
import brandUrl from "../../assets/forensight-icon-64.png";
import { CORRELATION_MODULE } from "../../modules/correlation.js";
import { displayName } from "./names.js";

const TIER_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const worstTier = (b) => (b.critical ? "critical" : b.high ? "high" : b.medium ? "medium" : null);
const worstOf = (a, b) => (TIER_RANK[b] > (TIER_RANK[a] ?? 0) ? b : a);
export const subRoute = (moduleId, sub) => `#/m/${encodeURIComponent(moduleId)}/${encodeURIComponent(sub)}`;

/** Sub-artifact nav model: [{ moduleId, sub, label, count, worst, group, route }] with duplicate names qualified by module. */
export function navItems(app) {
  const uses = new Map();
  for (const m of app.shown) for (const sub of app.index.get(m.Id)?.keys() ?? []) uses.set(sub, (uses.get(sub) ?? 0) + 1);
  const out = [];
  for (const m of app.shown) for (const [sub, b] of app.index.get(m.Id) ?? []) out.push({ moduleId: m.Id, moduleName: m.DisplayName, sub, label: uses.get(sub) > 1 ? `${displayName(sub)} (${m.DisplayName})` : displayName(sub), count: b.count, worst: worstTier(b), route: subRoute(m.Id, sub) });
  return out;
}

/** The screens this report has, by kind of scan: the sidebar and the Constellation menu both read it. */
export const screenList = (app, corr) => {
  const top = [
    ["#/dashboard", "Dashboard", "dashboard"],
    ["#/constellation", "Evidence Map", "scan"],
    ...(app.isPhone ? [["#/device", "Device Summary", "laptop"], ["#/calls", "Call Logs", "terminal"], ["#/call-network", "Call Network", "wifi"], ["#/money", "Financial Activity", "key"]] : [["#/story", "Timeline", "story"], ["#/machine", "System Summary", "laptop"], ["#/activity", "User Activity", "user"], ["#/network", "Network Activity", "wifi"]]),
    ["#/correlation", "Correlated Findings", "link", corr ? [corr.count, worstTier(corr)] : null],
    ["#/gallery", "Media Gallery", "gallery", null, true],
  ];
  const findings = [["#/critical", "Critical Findings", "alert"], ["#/malware", "Malware Detection", "shield"], ["#/keys", "Keys & Secrets", "lock"], ["#/search", "Search", "search"]];
  return { top, findings };
};

export function buildSidebar(app) {
  const meta = app.meta;
  const corr = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding");
  const { top, findings } = screenList(app, corr);
  const link = (href, name, ic, pip, hidden) => el("a", { class: "nav-item nav-top", href, "data-route": href, hidden: hidden ? "" : null }, [icon(ic), el("span", {}, name), pip ? el("span", { class: "pip" }, [pip[1] ? el("i", { class: `sevdot ${pip[1]}` }) : null, fmtN(pip[0])]) : null]);
  // shown under the module an investigator looks in, whichever module read them
  const HOME = { "Removed Applications": "crossplatform.deletedfiles", "AirDrop History": "crossplatform.osmetrics" };
  const homeOf = (sub, id) => (app.shown.some((m) => m.Id === HOME[sub]) ? HOME[sub] : id);
  const subsOf = (id) => [...(app.index.get(id) ?? [])].map(([sub, b]) => [sub, b, id]);
  const modNode = (m) => {
    const subs = app.shown.flatMap((x) => subsOf(x.Id)).filter(([s, , id]) => homeOf(s, id) === m.Id);
    const total = subs.reduce((n, [, b]) => n + b.count, 0), worst = subs.reduce((w, [, b]) => worstOf(w, worstTier(b)), null);
    const wrap = el("div", { class: "nav-mod" });
    const row = el("button", { type: "button", class: "nav-item nav-modlink nav-mod-row", "aria-expanded": "false", title: m.IncompleteReason ?? m.DisplayName }, [el("span", { class: "nav-chev" }, icon("chevron")), el("span", { class: "grow" }, m.DisplayName), worst ? el("i", { class: `sevdot ${worst}`, role: "img", "aria-label": `Highest severity: ${worst}` }) : null, el("span", { class: `count${m.IncompleteReason ? " warn" : ""}` }, fmtN(total))]);
    row.addEventListener("click", () => row.setAttribute("aria-expanded", String(wrap.classList.toggle("open"))));
    if (!subs.length) row.disabled = true;
    const list = el("div", { class: "nav-sub" }, subs.map(([sub, b, id]) => { const r = subRoute(id, sub), w = worstTier(b); return el("a", { class: "nav-item", href: r, "data-route": r, title: b.rawHits ? `${sub}: ${fmtN(b.count)} matches (the page lists one row per value)` : sub }, [el("span", {}, displayName(sub)), w ? el("i", { class: `sevdot ${w}`, role: "img", "aria-label": `Highest severity: ${w}` }) : null, el("span", { class: "count" }, fmtN(b.count))]); }));
    wrap.append(row, list);
    return wrap;
  };
  const isAnalyzer = (m) => m.Id.startsWith("analyzers.");
  const collectors = app.shown.filter((m) => !isAnalyzer(m)), analyzers = app.shown.filter(isAnalyzer);
  const groups = [el("div", { class: "nav-cap" }, "Modules"), ...collectors.map(modNode), ...(analyzers.length ? [el("div", { class: "nav-cap" }, "Analysers"), ...analyzers.map(modNode)] : [])];
  // the Gallery entry stays hidden until the facts show at least one picture
  const galleryLink = () => aside.querySelector('[data-route="#/gallery"]');
  app.pictures?.().then(({ tiles }) => { const a = galleryLink(); if (a && tiles.length) { a.hidden = false; a.append(el("span", { class: "pip" }, fmtN(tiles.length))); } }).catch(() => {});
  const topNodes = top.map((t) => link(...t));
  topNodes.find((n) => n.dataset?.route === "#/constellation")?.append(el("small", { class: "cx-print-note" }, "The interactive Evidence Map is available in the HTML report."));
  const nav = el("nav", { class: "sb-scroll", "aria-label": "Report sections" }, [...topNodes, el("div", { class: "sb-sep" }), ...findings.map((t) => link(...t)), el("div", { class: "sb-sep" }), ...groups]);
  const host = meta.EvidenceSource?.Model ?? meta.EvidenceSource?.Identifier ?? meta.HostOs ?? "";
  const aside = el("aside", { class: "sidebar", "aria-label": "Report navigation" }, [
    el("div", { class: "sb-brand" }, [el("div", { class: "sb-mark" }, el("img", { src: brandUrl, alt: "", width: 30, height: 30 })), el("div", {}, [el("div", { class: "t-headline", style: "font-size:15px" }, "ForenSight"), el("div", { class: "t-caption c-3" }, "Triage Report")])]),
    el("div", { class: "sb-case" }, [el("div", { class: "t-caption c-3" }, "Case"), el("div", { class: "t-subhead w6 num" }, meta.CaseNumber ?? "No case number"), el("div", { class: "t-footnote c-2", style: "margin-top:2px" }, host)]),
    nav,
    el("div", { class: "sb-foot" }, [link("#/integrity", "Scan Integrity", "shield")]),
  ]);
  // the Keys & Secrets entry carries its row count and worst tier, read from the same grouping the page draws
  import("../screens/keys.js").then(({ keysModel }) => app.allFacts().then((fs) => {
    const m = keysModel(fs, app.isPhone), a = aside.querySelector('[data-route="#/keys"]');
    if (a && m.rows) a.append(el("span", { class: "pip" }, [m.worst ? el("i", { class: `sevdot ${m.worst}` }) : null, fmtN(m.rows)]));
  })).catch(() => {});
  // the sidebar shows the page's own count: the single-signals listing is not a finding, and a finding reported twice is one row
  if (corr) app.cardCount?.().then((n) => {
    const pip = aside.querySelector('[data-route="#/correlation"] .pip');
    if (pip?.lastChild) pip.lastChild.textContent = fmtN(n);
  }).catch(() => {});
  /** Marks the active route and opens the group holding it. */
  const setActive = (route) => {
    // exactly one link is current: the exact route, else the nearest parent route
    const links = [...aside.querySelectorAll("[data-route]")];
    const hit = links.find((a) => a.dataset.route === route) ?? links.filter((a) => route.startsWith(`${a.dataset.route}/`)).sort((a, b) => b.dataset.route.length - a.dataset.route.length)[0];
    links.forEach((a) => { if (a === hit) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
    const cur = aside.querySelector('.nav-sub [aria-current="page"]');
    if (cur) { const w = cur.closest(".nav-mod"); w.classList.add("open"); w.querySelector(".nav-modlink").setAttribute("aria-expanded", "true"); cur.scrollIntoView({ block: "nearest" }); }
  };
  return { aside, setActive };
}
