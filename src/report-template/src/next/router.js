// Hash router: '#/dashboard', '#/m/<moduleId>/<sub>', '#/search/<term>'... Screens come from screens/*.js (dynamic registry), sub-artifact pages from views/page.js.
import { el, clear, onDisplayTimezoneChange } from "../modules/dom.js";
import { icon } from "./shell/icons.js";
import { buildUp } from "./shell/motion.js";
import { SCREEN_NAMES as NAMES } from "./shell/names.js";

const screens = import.meta.glob("./screens/*.js");
const pageMods = import.meta.glob("./views/page.js");

const parse = () => {
  let raw = "";
  try { raw = decodeURIComponent(location.hash.replace(/^#\/?/, "")); } catch { /* mangled escape falls back to the dashboard */ }
  const [head = "dashboard", ...rest] = raw.split("/");
  return { head: head || "dashboard", rest, raw };
};
// ids and sub-artifact names may themselves contain slashes only encoded, but decode per segment for safety
const segs = () => location.hash.replace(/^#\/?/, "").split("/").map((s) => { try { return decodeURIComponent(s); } catch { return s; } });

function notice(title, text, detail) {
  return el("div", { class: "card" }, [el("div", { class: "notice-head flex gap3" }, [icon("alert"), el("h1", { class: "t-title3" }, title)]), el("p", { class: "t-subhead c-2", style: "margin-top:8px" }, text), detail ? el("p", { class: "mono t-footnote c-3", style: "word-break:break-all" }, detail) : null]);
}

export function startRouter(host, app) {
  let current = null, seq = 0, lastHash = null, enterT = 0, stopBuild = () => {};
  async function apply(rebuild = false) {
    const my = ++seq, { head } = parse(), s = segs();
    if (head === "modules") { location.replace("#/dashboard"); return; } // the All modules tab is gone; old links land on the dashboard
    // programs and network left the Machine summary; old deep links land on their new home
    if (head === "machine" && (s[1] === "programs" || s[1] === "network")) { location.replace(s[1] === "network" ? "#/network" : "#/activity/programs"); return; }
    // the phone's Calls, Call network and Money in and out left Device summary; old deep links land on their own screens
    if (head === "device" && ["calls", "network", "money"].includes(s[1])) { location.replace({ calls: "#/calls", network: "#/call-network", money: "#/money" }[s[1]]); return; }
    // the same route re-applied (time-zone switch, app.go to the current page) keeps the reader where they were
    const keepY = lastHash === location.hash ? scrollY : null; lastHash = location.hash;
    current?.unmount?.(); current = null;
    clear(host.page);
    // a new page, or a time-zone switch, fades in and builds up; the flag goes after its entrance, so later redraws inside the page stay still
    clearTimeout(enterT); const enter = keepY == null || rebuild; host.page.toggleAttribute("data-enter", enter); stopBuild(); stopBuild = enter ? buildUp(host.page) : () => {}; enterT = setTimeout(() => host.page.removeAttribute("data-enter"), 1200);
    host.setActive(s[0] === "m" ? `#/m/${s.slice(1).filter(Boolean).map(encodeURIComponent).join("/")}` : `#/${s.filter(Boolean).map(encodeURIComponent).join("/") || "dashboard"}`);
    const mount = async () => {
      if (head === "m" && s[1] && s[2]) {
        const mod = pageMods["./views/page.js"] && (await pageMods["./views/page.js"]());
        if (!mod?.mountSubArtifact) return notice("Artifact page not available", `${s[2]} (${s[1]}) cannot be opened in this report.`);
        return mod.mountSubArtifact(host.page, app, s[1], s[2]);
      }
      const key = head === "m" ? "module" : head;
      const loader = screens[`./screens/${key}.js`];
      if (!loader) return notice(`${NAMES[key] ?? "Page"} not available`, "This screen is not part of this report. The data is in facts.json.");
      return (await loader()).mount(host.page, app, { args: s.slice(1) });
    };
    try {
      const out = await mount();
      if (my !== seq) return out?.unmount?.();
      if (out instanceof Node) host.page.appendChild(out); else current = out;
    } catch (e) {
      if (my !== seq) return;
      clear(host.page);
      // a damaged data block must say so on screen: an empty view reads like a module that collected nothing
      host.page.appendChild(notice("Unable to load this page", "The report data is damaged. The full record is in facts.json.", String(e?.message ?? e)));
    }
    if (keepY != null) { window.scrollTo(0, keepY); return; }
    requestAnimationFrame(() => window.scrollTo(0, 0));   // after the page's first layout, not a forced one
  }
  window.addEventListener("hashchange", () => apply());
  onDisplayTimezoneChange(() => apply(true));
  window.addEventListener("fs-theme", () => current?.redraw?.());
  apply();
}
