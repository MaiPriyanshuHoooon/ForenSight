// Permission matrix: apps down the side, privacy services across the top, one cell per grant.
import { el, icon, seg, chip, tipBind, tipLine } from "../ui.js";
import { opener, basename, USER_PATH, card } from "../kit.js";
import { fmtInstant } from "../../../modules/dom.js";

const SERVICE = { kTCCServiceSystemPolicyAllFiles: "All files", kTCCServiceScreenCapture: "Screen recording", kTCCServiceAccessibility: "Accessibility", kTCCServiceListenEvent: "Input monitoring", kTCCServiceCamera: "Camera", kTCCServiceMicrophone: "Microphone", kTCCServiceAppleEvents: "Automation", kTCCServicePostEvent: "Send keystrokes", kTCCServiceSystemPolicyDesktopFolder: "Desktop folder", kTCCServiceSystemPolicyDocumentsFolder: "Documents folder", kTCCServiceSystemPolicyDownloadsFolder: "Downloads folder", kTCCServiceDeveloperTool: "Developer tools" };
const svcName = (s) => SERVICE[s] ?? String(s).replace(/^kTCCService/, "").replace(/([a-z])([A-Z])/g, "$1 $2");
export const viable = (facts) => facts.length >= 3 && facts.every((f) => f.Fields?.client != null && f.Fields?.service != null);

export function mount(host, app, ctx) {
  const open = opener(app);
  const services = [...new Set(ctx.facts.map((f) => f.Fields.service))];
  const byClient = new Map();
  for (const f of ctx.facts) { const c = f.Fields.client; if (!byClient.has(c)) byClient.set(c, new Map()); byClient.get(c).set(f.Fields.service, f); }
  const allowed = (m) => [...m.values()].filter((f) => f.Fields.auth_value === "Allowed").length;
  const st = { show: "all", q: "", odd: false };
  const clients = [...byClient.keys()].sort((a, b) => allowed(byClient.get(b)) - allowed(byClient.get(a)) || a.localeCompare(b));
  const odd = (c) => c.startsWith("/");
  const s = seg([{ key: "all", label: "All", n: ctx.facts.length }, { key: "Allowed", label: "Allowed", n: ctx.facts.filter((f) => f.Fields.auth_value === "Allowed").length }, { key: "Denied", label: "Denied", n: ctx.facts.filter((f) => f.Fields.auth_value === "Denied").length }], "all", (k) => { st.show = k; draw(); }, "Grant state");
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search apps", "aria-label": "Search apps" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); draw(); });
  host.appendChild(el("div", { class: "av-bar" }, [s.node, chip("Run from a path, not an installed app", false, (on) => { st.odd = on; draw(); }, clients.filter(odd).length), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])]));
  const c = card({ title: "Who may use what", sub: "Each cell is one recorded decision. Click a cell for the record." });
  const wrap = el("div", { class: "pt-wrap" }); c.body.appendChild(wrap); host.appendChild(c.card);
  function draw() {
    const rows = clients.filter((cl) => (!st.q || cl.toLowerCase().includes(st.q)) && (!st.odd || odd(cl)) && (st.show === "all" || [...byClient.get(cl).values()].some((f) => f.Fields.auth_value === st.show)));
    const head = el("tr", {}, [el("th", {}, `App (${rows.length})`), ...services.map((sv) => el("th", {}, svcName(sv)))]);
    const body = rows.map((cl) => el("tr", {}, [el("td", { title: cl }, [el("b", {}, basename(cl)), odd(cl) ? el("span", { class: "vw-flag", style: "margin-left:8px" }, USER_PATH.test(cl) ? "User folder" : "Path") : null]), ...services.map((sv) => {
      const f = byClient.get(cl).get(sv);
      if (!f) return el("td", {}, el("span", { class: "av-mono" }, "·"));
      const ok = f.Fields.auth_value === "Allowed";
      const b = el("button", { type: "button", class: `cell ${ok ? "ok" : "no"}`, "aria-label": `${basename(cl)}, ${svcName(sv)}: ${f.Fields.auth_value}` }, ok ? "✓" : "✕");
      b.addEventListener("click", () => open(f, ctx.facts, { title: basename(cl), subtitle: `${svcName(sv)}: ${f.Fields.auth_value}` }));
      tipBind(b, () => [el("div", { class: "tt" }, basename(cl)), tipLine("Permission", svcName(sv)), tipLine("Decision", f.Fields.auth_value), tipLine("Changed", fmtInstant(f.Fields.last_modified_utc))]);
      return el("td", {}, b);
    })]));
    wrap.replaceChildren(el("table", { class: "mx" }, [el("thead", {}, head), el("tbody", {}, body)]));
    if (!rows.length) wrap.appendChild(el("div", { class: "av-empty" }, "No app matches."));
  }
  draw();
  return { destroy() {} };
}
