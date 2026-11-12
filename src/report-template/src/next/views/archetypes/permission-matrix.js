// Permission matrix: apps down the side, privacy services across the top, one cell per grant.
import { el, icon, seg, chip, tipBind, tipLine, sevPill } from "../ui.js";
import { opener, basename, USER_PATH, card } from "../kit.js";
import { fmtInstant } from "../../../modules/dom.js";

const SERVICE = { kTCCServiceSystemPolicyAllFiles: "All files", kTCCServiceScreenCapture: "Screen recording", kTCCServiceAccessibility: "Accessibility", kTCCServiceListenEvent: "Input monitoring", kTCCServiceCamera: "Camera", kTCCServiceMicrophone: "Microphone", kTCCServiceAppleEvents: "Automation", kTCCServicePostEvent: "Send keystrokes", kTCCServiceSystemPolicyDesktopFolder: "Desktop folder", kTCCServiceSystemPolicyDocumentsFolder: "Documents folder", kTCCServiceSystemPolicyDownloadsFolder: "Downloads folder", kTCCServiceDeveloperTool: "Developer tools" };
const svcName = (s) => SERVICE[s] ?? String(s).replace(/^kTCCService/, "").replace(/([a-z])([A-Z])/g, "$1 $2");
export const viable = (facts) => facts.length >= 3 && facts.every((f) => f.Fields?.client != null && f.Fields?.service != null);
const TIERS = ["critical", "high", "medium", "low"], RANK = { critical: 3, high: 2, medium: 1, low: 0 };
const tierOf = (f) => (String(f.Fields.risk ?? "").toLowerCase() in RANK ? String(f.Fields.risk).toLowerCase() : "low");
const appName = (f) => f.Fields.client_app || basename(f.Fields.client);

export function mount(host, app, ctx) {
  const open = opener(app);
  const risky = ctx.facts.every((f) => f.Fields.risk != null); // Privacy Grant Risk: same app x service grid, each cell coloured by its risk tier
  const services = [...new Set(ctx.facts.map((f) => f.Fields.service))];
  const byClient = new Map();
  for (const f of ctx.facts) { const c = f.Fields.client; if (!byClient.has(c)) byClient.set(c, new Map()); const prev = byClient.get(c).get(f.Fields.service); if (!prev || (risky && RANK[tierOf(f)] > RANK[tierOf(prev)])) byClient.get(c).set(f.Fields.service, f); }
  const top = (m) => Math.max(...[...m.values()].map((f) => RANK[tierOf(f)]));
  const allowed = (m) => (risky ? top(m) * 1000 + m.size : [...m.values()].filter((f) => f.Fields.auth_value === "Allowed").length);
  const st = { show: "all", q: "", odd: false };
  const clients = [...byClient.keys()].sort((a, b) => allowed(byClient.get(b)) - allowed(byClient.get(a)) || a.localeCompare(b));
  const odd = (c) => c.startsWith("/");
  const s = risky ? seg([{ key: "all", label: "All", n: ctx.facts.length }, ...TIERS.map((t) => ({ key: t, label: t[0].toUpperCase() + t.slice(1), n: ctx.facts.filter((f) => tierOf(f) === t).length })).filter((x) => x.n)], "all", (k) => { st.show = k; draw(); }, "Risk") : seg([{ key: "all", label: "All", n: ctx.facts.length }, { key: "Allowed", label: "Allowed", n: ctx.facts.filter((f) => f.Fields.auth_value === "Allowed").length }, { key: "Denied", label: "Denied", n: ctx.facts.filter((f) => f.Fields.auth_value === "Denied").length }], "all", (k) => { st.show = k; draw(); }, "Grant state");
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search apps", "aria-label": "Search apps" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); draw(); });
  host.appendChild(el("div", { class: "av-bar" }, [s.node, chip(risky ? "Held by a bare path" : "Run from a path, not an installed app", false, (on) => { st.odd = on; draw(); }, clients.filter(odd).length), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])]));
  const c = card({ title: risky ? "Which app holds which powerful permission" : "Who may use what", sub: risky ? "Each cell is one grant, coloured by its risk tier. A grant is a capability, not proof it was used. Click a cell for the record." : "Each cell is one recorded decision. Click a cell for the record." });
  const wrap = el("div", { class: "pt-wrap" }); c.body.appendChild(wrap); host.appendChild(c.card);
  function draw() {
    const rows = clients.filter((cl) => (!st.q || cl.toLowerCase().includes(st.q)) && (!st.odd || odd(cl)) && (st.show === "all" || [...byClient.get(cl).values()].some((f) => (risky ? tierOf(f) : f.Fields.auth_value) === st.show)));
    const head = el("tr", {}, [el("th", {}, `App (${rows.length})`), ...services.map((sv) => el("th", {}, svcName(sv))), risky ? el("th", {}, "Highest risk") : null]);
    const body = rows.map((cl) => el("tr", {}, [el("td", { title: cl }, [el("b", {}, risky ? appName([...byClient.get(cl).values()][0]) : basename(cl)), odd(cl) ? el("span", { class: "vw-flag", style: "margin-left:8px" }, USER_PATH.test(cl) ? "User folder" : "Path") : null]), ...services.map((sv) => {
      const f = byClient.get(cl).get(sv);
      if (!f) return el("td", {}, el("span", { class: "av-mono" }, "·"));
      if (risky) {
        const t = tierOf(f), nm = appName(f), b = el("button", { type: "button", class: `cell sev-${t}`, "aria-label": `${nm}, ${svcName(sv)}: ${t} risk` }, t[0].toUpperCase());
        b.addEventListener("click", () => open(f, ctx.facts, { title: nm, subtitle: `${svcName(sv)}, ${t} risk` }));
        tipBind(b, () => [el("div", { class: "tt" }, nm), tipLine("Permission", svcName(sv)), tipLine("Risk", t[0].toUpperCase() + t.slice(1)), tipLine("Capability", f.Fields.capability_granted), tipLine("Granted", fmtInstant(f.Fields.granted))]);
        return el("td", {}, b);
      }
      const ok = f.Fields.auth_value === "Allowed";
      const b = el("button", { type: "button", class: `cell ${ok ? "ok" : "no"}`, "aria-label": `${basename(cl)}, ${svcName(sv)}: ${f.Fields.auth_value}` }, ok ? "✓" : "✕");
      b.addEventListener("click", () => open(f, ctx.facts, { title: basename(cl), subtitle: `${svcName(sv)}: ${f.Fields.auth_value}` }));
      tipBind(b, () => [el("div", { class: "tt" }, basename(cl)), tipLine("Permission", svcName(sv)), tipLine("Decision", f.Fields.auth_value), tipLine("Changed", fmtInstant(f.Fields.last_modified_utc))]);
      return el("td", {}, b);
    }), risky ? el("td", {}, sevPill(TIERS[3 - top(byClient.get(cl))])) : null].filter(Boolean)));
    wrap.replaceChildren(el("table", { class: "mx" }, [el("thead", {}, head), el("tbody", {}, body)]));
    if (!rows.length) wrap.appendChild(el("div", { class: "av-empty" }, "No app matches."));
  }
  draw();
  return { destroy() {} };
}
