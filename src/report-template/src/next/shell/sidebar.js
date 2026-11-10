// Left navigation: top screens, findings screens, then every sub-artifact grouped by the question it answers.
import { el, fmtN, slug } from "../../modules/dom.js";
import { icon } from "./icons.js";
import { GROUPS, groupOf, worstTier, TIER_RANK } from "./groups.js";
import { CORRELATION_MODULE } from "../../modules/correlation.js";

export const subRoute = (moduleId, sub) => `#/m/${encodeURIComponent(moduleId)}/${encodeURIComponent(sub)}`;

/** Sub-artifact nav model: [{ moduleId, sub, label, count, worst, group, route }] with duplicate names qualified by module. */
export function navItems(app) {
  const uses = new Map();
  for (const m of app.shown) for (const sub of app.index.get(m.Id)?.keys() ?? []) uses.set(sub, (uses.get(sub) ?? 0) + 1);
  const out = [];
  for (const m of app.shown) for (const [sub, b] of app.index.get(m.Id) ?? []) out.push({ moduleId: m.Id, moduleName: m.DisplayName, sub, label: uses.get(sub) > 1 ? `${sub} (${m.DisplayName})` : sub, count: b.count, worst: worstTier(b), group: groupOf(sub), route: subRoute(m.Id, sub) });
  return out;
}

export function buildSidebar(app) {
  const meta = app.meta;
  const corr = app.index.get(CORRELATION_MODULE)?.get("Correlated Finding");
  const top = [
    ["#/dashboard", "Dashboard", "dashboard"],
    ["#/correlation", "Correlation", "link", corr ? [corr.count, worstTier(corr)] : null],
    ...(app.isPhone ? [["#/device", "Device summary", "laptop"]] : [["#/story", "Story", "story"], ["#/machine", "Machine summary", "laptop"], ["#/activity", "User activity", "user"]]),
  ];
  const findings = [["#/modules", "All modules", "layers"], ["#/critical", "Critical hits", "alert"], ["#/malware", "Malware detection", "shield"], ["#/search", "Filter search", "search"]];
  const link = (href, name, ic, pip) => el("a", { class: "nav-item nav-top", href, "data-route": href }, [icon(ic), el("span", {}, name), pip ? el("span", { class: "pip" }, [pip[1] ? el("i", { class: `sevdot ${pip[1]}` }) : null, fmtN(pip[0])]) : null]);
  const items = navItems(app);
  const groups = GROUPS.map((g) => {
    const mine = items.filter((i) => i.group === g.id);
    if (!mine.length) return null;
    const head = el("button", { class: "nav-group-h", "aria-expanded": "false", onClick: () => head.setAttribute("aria-expanded", String(head.getAttribute("aria-expanded") !== "true")) }, [icon("chevron"), el("span", {}, g.name), el("span", { class: "pip-n" }, fmtN(mine.reduce((a, i) => a + i.count, 0)))]);
    const sub = el("div", { class: "nav-sub" }, mine.map((i) => el("a", { class: "nav-item", href: i.route, "data-route": i.route, title: `${i.label} - ${i.moduleName}` }, [
      el("span", {}, i.label), i.worst ? el("i", { class: `sevdot ${i.worst}`, role: "img", "aria-label": `Worst finding here: ${i.worst}` }) : el("span", { class: "count" }, fmtN(i.count))])));
    return [head, sub];
  }).filter(Boolean).flat();
  const phoneSub = app.isPhone ? [["#/device/calls", "Calls", "terminal"], ["#/device/network", "Network", "wifi"], ["#/device/money", "Money", "key"]].map(([h, n, ic]) => el("a", { class: "nav-item", style: "margin-left:28px;height:32px;font-size:13px;font-weight:450", href: h, "data-route": h }, [icon(ic), el("span", {}, n)])) : [];
  const topNodes = top.flatMap((t) => [link(...t), ...(t[0] === "#/device" ? phoneSub : [])]);
  const nav = el("nav", { class: "sb-scroll", "aria-label": "Report sections" }, [...topNodes, el("div", { class: "sb-sep" }), ...findings.map((t) => link(...t)), el("div", { class: "sb-sep" }), ...groups]);
  const host = meta.EvidenceSource?.Model ?? meta.EvidenceSource?.Identifier ?? meta.HostOs ?? "";
  const aside = el("aside", { class: "sidebar", "aria-label": "Report navigation" }, [
    el("div", { class: "sb-brand" }, [el("div", { class: "sb-mark" }, icon("scan")), el("div", {}, [el("div", { class: "t-headline", style: "font-size:15px" }, "ForenSight"), el("div", { class: "t-caption c-3" }, "Triage report")])]),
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
    if (cur) { cur.parentElement.previousElementSibling.setAttribute("aria-expanded", "true"); cur.scrollIntoView({ block: "nearest" }); }
  };
  return { aside, setActive, items };
}
void slug; void TIER_RANK;
