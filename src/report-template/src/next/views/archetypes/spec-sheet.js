// Spec sheet: one record read as labelled cards instead of a one-row table with dozens of columns.
import { el, seg, sevPill, isScored } from "../ui.js";
import { opener, card } from "../kit.js";
import { fmtInstant, isInstant } from "../../../modules/dom.js";
import { fieldLabelFor, fieldValueFor } from "../../../modules/field-labels.js";

const TF = new Set(["true", "false", "yes", "no", "enabled", "disabled", "on", "off"]);
const POS = new Set(["true", "yes", "enabled", "on"]);
const show = (k, v) => { const d = fmtInstant(fieldValueFor(k, v)); return typeof d === "object" ? JSON.stringify(d) : String(d); };
export const viable = (facts) => facts.length > 0 && facts.length <= 8;

export function mount(host, app, ctx) {
  const open = opener(app);
  const mk = (f) => {
    const entries = Object.entries(f.Fields).filter(([, v]) => v != null && v !== "");
    const short = entries.filter(([, v]) => String(v).length <= 60 && !String(v).includes("\n"));
    const long = entries.filter(([, v]) => !short.some(([k]) => k === v));
    const dates = short.filter(([, v]) => isInstant(v)), flags = short.filter(([, v]) => TF.has(String(v).toLowerCase())), rest = short.filter(([, v]) => !isInstant(v) && !TF.has(String(v).toLowerCase()));
    const longs = entries.filter(([, v]) => String(v).length > 60 || String(v).includes("\n"));
    const group = (title, items, fmt) => items.length ? el("section", { class: "vw-card ss-card" }, [el("h3", {}, title), el("dl", { class: "ss-kv" }, items.flatMap(([k, v]) => [el("dt", {}, fieldLabelFor(k)), el("dd", {}, fmt ? fmt(k, v) : show(k, v))]))]) : null;
    const hero = rest.slice(0, 3).map(([k, v]) => el("div", { class: "vw-card ss-stat" }, [el("div", { class: "v" }, show(k, v)), el("div", { class: "l" }, fieldLabelFor(k))]));
    const wrap = el("div", {}, [
      el("div", { class: "av-bar" }, [isScored(f) ? sevPill(f) : null, el("button", { type: "button", class: "vw-btn", onClick: () => open(f, ctx.facts) }, "Open full record")]),
      hero.length ? el("div", { class: "ss-hero" }, hero) : null,
      el("div", { class: "ss-grid" }, [
        group("Details", rest.slice(3)),
        group("Settings", flags, (k, v) => el("span", { class: `ss-tf ${POS.has(String(v).toLowerCase()) ? "on" : "off"}` }, [POS.has(String(v).toLowerCase()) ? "On" : "Off"])),
        group("Times", dates),
        ...longs.map(([k, v]) => el("section", { class: "vw-card ss-card", style: "grid-column:1/-1" }, [el("h3", {}, fieldLabelFor(k)), el("pre", { class: "vw-pre" }, show(k, v))])),
      ].filter(Boolean)),
    ]);
    return wrap;
  };
  const facts = ctx.facts;
  const stage = el("div", {});
  if (facts.length > 1) {
    const s = seg(facts.map((f, i) => ({ key: String(i), label: String(f.Fields.record_type ?? f.Fields.name ?? f.Fields.volume ?? `Record ${i + 1}`).slice(0, 28) })), "0", (k) => { stage.replaceChildren(mk(facts[+k])); });
    host.appendChild(el("div", { class: "av-bar" }, [s.node]));
  }
  stage.appendChild(mk(facts[0]));
  host.appendChild(stage);
  return { destroy() {} };
}
