// Spec sheet: one record read as labelled cards instead of a one-row table with dozens of columns.
import { el } from "../ui.js";
import { opener, card } from "../kit.js";
import { fmtInstant, isInstant } from "../../../modules/dom.js";
import { fieldLabelFor, fieldValueFor } from "../../../modules/field-labels.js";

const TF = new Set(["true", "false", "yes", "no", "enabled", "disabled", "on", "off"]);
const POS = new Set(["true", "yes", "enabled", "on"]);
const show = (k, v) => { const d = fmtInstant(fieldValueFor(k, v)); return typeof d === "object" ? JSON.stringify(d) : String(d); };
export const viable = (facts) => facts.length === 1; // several records read better as a table
const ID_LIKE = /^[0-9a-f-]{16,}$|^S-1-\d|^\{?[0-9a-f]{8}-[0-9a-f]{4}-/i;
const CODE_LIKE = /^\s*[<{[\/~]|^[A-Za-z]:\\|\n.*[<{=;]|^\S+\s+-{1,2}\w/;

export function mount(host, app, ctx) {
  const open = opener(app);
  const mk = (f) => {
    const entries = Object.entries(f.Fields).filter(([, v]) => v != null && v !== "");
    const short = entries.filter(([, v]) => String(v).length <= 60 && !String(v).includes("\n"));
    const long = entries.filter(([, v]) => !short.some(([k]) => k === v));
    const dates = short.filter(([, v]) => isInstant(v)), flags = short.filter(([, v]) => TF.has(String(v).toLowerCase())), rest = short.filter(([, v]) => !isInstant(v) && !TF.has(String(v).toLowerCase()));
    const longs = entries.filter(([, v]) => String(v).length > 60 || String(v).includes("\n"));
    const group = (title, items, fmt) => items.length ? el("section", { class: "vw-card ss-card" }, [el("h3", {}, title), el("dl", { class: "ss-kv" }, items.flatMap(([k, v]) => [el("dt", {}, fieldLabelFor(k)), el("dd", {}, fmt ? fmt(k, v) : show(k, v))]))]) : null;
    const heroSrc = rest.filter(([, v]) => String(v).length <= 24 && !ID_LIKE.test(String(v))).slice(0, 3), heroKeys = new Set(heroSrc.map(([k]) => k));
    const hero = heroSrc.map(([k, v]) => el("div", { class: "vw-card ss-stat" }, [el("div", { class: "v" }, show(k, v)), el("div", { class: "l" }, fieldLabelFor(k))]));
    const wrap = el("div", {}, [
      el("div", { class: "av-bar" }, [el("button", { type: "button", class: "vw-btn", onClick: () => open(f, ctx.facts) }, "Open full record")]),
      hero.length ? el("div", { class: "ss-hero" }, hero) : null,
      el("div", { class: "ss-grid" }, [
        group("Details", rest.filter(([k]) => !heroKeys.has(k))),
        group("Settings", flags, (k, v) => el("span", { class: `ss-tf ${POS.has(String(v).toLowerCase()) ? "on" : "off"}` }, [POS.has(String(v).toLowerCase()) ? "On" : "Off"])),
        group("Times", dates),
        ...longs.map(([k, v]) => el("section", { class: "vw-card ss-card", style: "grid-column:1/-1" }, [el("h3", {}, fieldLabelFor(k)), CODE_LIKE.test(show(k, v)) ? el("pre", { class: "vw-pre" }, show(k, v)) : el("p", { class: "ss-prose" }, show(k, v))])),
      ].filter(Boolean)),
    ]);
    return wrap;
  };
  const facts = ctx.facts;
  const stage = el("div", {});
  stage.appendChild(mk(facts[0]));
  host.appendChild(stage);
  return { destroy() {} };
}
