// Left navigation: top screens, findings screens, then every sub-artifact grouped by the question it answers.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "./icons.js";
import brandUrl from "../../assets/forensight-icon-64.png";
import { CORRELATION_MODULE } from "../../modules/correlation.js";

const TIER_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const worstTier = (b) => (b.critical ? "critical" : b.high ? "high" : b.medium ? "medium" : null);
const worstOf = (a, b) => (TIER_RANK[b] > (TIER_RANK[a] ?? 0) ? b : a);
export const subRoute = (moduleId, sub) => `#/m/${encodeURIComponent(moduleId)}/${encodeURIComponent(sub)}`;

/** Sub-artifact nav model: [{ moduleId, sub, label, count, worst, group, route }] with duplicate names qualified by module. */
export function navItems(app) {
  const uses = new Map();
  for (const m of app.shown) for (const sub of app.index.get(m.Id)?.keys() ?? []) uses.set(sub, (uses.get(sub) ?? 0) + 1);
  const out = [];
  for (const m of app.shown) for (const [sub, b] of app.index.get(m.Id) ?? []) out.push({ moduleId: m.Id, moduleName: m.DisplayName, sub, label: uses.get(sub) > 1 ? `${sub} (${m.DisplayName})` : sub, count: b.count, worst: worstTier(b), route: subRoute(m.Id, sub) });
  return out;
}

export function buildSidebar(app) {
  const meta = app.meta;
  const corr = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding");
  const top = [
    ["#/dashboard", "Dashboard", "dashboard"],
    ["#/constellation", "Constellation", "scan"],
    ...(app.isPhone ? [["#/device", "Device summary", "laptop"]] : [["#/story", "Story", "story"], ["#/machine", "Machine summary", "laptop"], ["#/activity", "Activity", "user"], ["#/network", "Network", "wifi"]]),
    ["#/correlation", "Correlation", "link", corr ? [corr.count, worstTier(corr)] : null],
    ["#/gallery", "Gallery", "gallery", null, true],
  ];
  const findings = [["#/critical", "Critical hits", "alert"], ["#/malware", "Malware detection", "shield"], ["#/search", "Filter search", "search"]];
  const link = (href, name, ic, pip, hidden) => el("a", { class: "nav-item nav-top", href, "data-route": href, hidden: hidden ? "" : null }, [icon(ic), el("span", {}, name), pip ? el("span", { class: "pip" }, [pip[1] ? el("i", { class: `sevdot ${pip[1]}` }) : null, fmtN(pip[0])]) : null]);
  const modNode = (m) => {
    const subs = [...(app.index.get(m.Id) ?? [])];
    const total = subs.reduce((n, [, b]) => n + b.count, 0), worst = subs.reduce((w, [, b]) => worstOf(w, worstTier(b)), null);
    const wrap = el("div", { class: "nav-mod" });
    const row = el("button", { type: "button", class: "nav-item nav-modlink nav-mod-row", "aria-expanded": "false", title: m.IncompleteReason ?? m.DisplayName }, [el("span", { class: "nav-chev" }, icon("chevron")), el("span", { class: "grow" }, m.DisplayName), worst ? el("i", { class: `sevdot ${worst}`, role: "img", "aria-label": `Worst finding here: ${worst}` }) : null, el("span", { class: `count${m.IncompleteReason ? " warn" : ""}` }, fmtN(total))]);
    row.addEventListener("click", () => row.setAttribute("aria-expanded", String(wrap.classList.toggle("open"))));
    if (!subs.length) row.disabled = true;
    const list = el("div", { class: "nav-sub" }, subs.map(([sub, b]) => { const r = subRoute(m.Id, sub), w = worstTier(b); return el("a", { class: "nav-item", href: r, "data-route": r, title: b.rawHits ? `${sub}: ${fmtN(b.count)} hits (the page lists one row per value)` : sub }, [el("span", {}, sub), w ? el("i", { class: `sevdot ${w}`, role: "img", "aria-label": `Worst finding here: ${w}` }) : null, el("span", { class: "count" }, fmtN(b.count))]); }));
    wrap.append(row, list);
    return wrap;
  };
  const isAnalyzer = (m) => m.Id.startsWith("analyzers.");
  const collectors = app.shown.filter((m) => !isAnalyzer(m)), analyzers = app.shown.filter(isAnalyzer);
  const groups = [el("div", { class: "nav-cap" }, "Modules"), ...collectors.map(modNode), ...(analyzers.length ? [el("div", { class: "nav-cap" }, "Analyzers"), ...analyzers.map(modNode)] : [])];
  const phoneSub = app.isPhone ? [["#/device/calls", "Calls", "terminal"], ["#/device/network", "Network", "wifi"], ["#/device/money", "Money", "key"]].map(([h, n, ic]) => el("a", { class: "nav-item", style: "margin-left:28px;height:32px;font-size:13px;font-weight:450", href: h, "data-route": h }, [icon(ic), el("span", {}, n)])) : [];
  // the Gallery entry stays hidden until the facts show at least one picture
  const galleryLink = () => aside.querySelector('[data-route="#/gallery"]');
  app.pictures?.().then(({ tiles }) => { const a = galleryLink(); if (a && tiles.length) { a.hidden = false; a.append(el("span", { class: "pip" }, fmtN(tiles.length))); } }).catch(() => {});
  const topNodes = top.flatMap((t) => [link(...t), ...(t[0] === "#/device" ? phoneSub : [])]);
  topNodes.find((n) => n.dataset?.route === "#/constellation")?.append(el("small", { class: "cx-print-note" }, "Interactive Constellation view available in the HTML report."));
  const nav = el("nav", { class: "sb-scroll", "aria-label": "Report sections" }, [...topNodes, el("div", { class: "sb-sep" }), ...findings.map((t) => link(...t)), el("div", { class: "sb-sep" }), ...groups]);
  const host = meta.EvidenceSource?.Model ?? meta.EvidenceSource?.Identifier ?? meta.HostOs ?? "";
  const aside = el("aside", { class: "sidebar", "aria-label": "Report navigation" }, [
    el("div", { class: "sb-brand" }, [el("div", { class: "sb-mark" }, el("img", { src: brandUrl, alt: "", width: 30, height: 30 })), el("div", {}, [el("div", { class: "t-headline", style: "font-size:15px" }, "ForenSight"), el("div", { class: "t-caption c-3" }, "Triage report")])]),
    el("div", { class: "sb-case" }, [el("div", { class: "t-caption c-3" }, "Case"), el("div", { class: "t-subhead w6 num" }, meta.CaseNumber ?? "No case number"), el("div", { class: "t-footnote c-2", style: "margin-top:2px" }, host)]),
    nav,
    el("div", { class: "sb-foot" }, [link("#/integrity", "Scan integrity", "shield")]),
  ]);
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
