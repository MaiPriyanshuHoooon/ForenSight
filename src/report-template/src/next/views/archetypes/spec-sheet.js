// Spec sheet: one record read as labelled cards instead of a one-row table with dozens of columns.
import { el, PREVIEW_KEY, fmtBytes } from "../ui.js";
import { opener, card } from "../kit.js";
import { fmtInstant, isInstant } from "../../../modules/dom.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../../modules/field-labels.js";

const TF = new Set(["true", "false", "yes", "no", "enabled", "disabled", "on", "off"]);
const POS = new Set(["true", "yes", "enabled", "on"]);
const IDLIKE = /(^|_)(id|pid|ppid|uid|gid|port|serial|year|hash|number|code|version)$/i;
const SIZE = { K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 };
const show = (k, v) => { const sz = /^(\d+(?:\.\d+)?)\s*([KMGT])B?$/i.exec(String(v)); if (sz) return `${fmtBytes(Number(sz[1]) * SIZE[sz[2].toUpperCase()])} (${v})`; if (/(^|_)(percent|pct)$/i.test(k) && /^\d+(\.\d+)?$/.test(String(v))) return `${v}%`; if (/^\d+$/.test(String(v))) { if (/bytes$/i.test(k) && Number(v) >= 1024) return `${fmtBytes(v)} (${Number(v).toLocaleString("en-US")} bytes)`; if (String(v).length >= 4 && !IDLIKE.test(k)) return Number(v).toLocaleString("en-US"); } const d = fmtInstant(fieldValueFor(k, v)); return typeof d === "object" ? JSON.stringify(d) : String(d); };
export const viable = (facts) => facts.length === 1; // several records read better as a table
/** Splits a record's non-empty fields into the spec sheet's groups; shared with the app cards so both show every field. */
export function specGroups(f) {
  const entries = Object.entries(f.Fields ?? {}).filter(([k, v]) => v != null && v !== "" && !isHiddenField(k) && !PREVIEW_KEY.test(k));
  const short = entries.filter(([, v]) => String(v).length <= 60 && !String(v).includes("\n"));
  return { entries, dates: short.filter(([, v]) => isInstant(v)), flags: short.filter(([, v]) => TF.has(String(v).toLowerCase())), rest: short.filter(([, v]) => !isInstant(v) && !TF.has(String(v).toLowerCase())), longs: entries.filter(([, v]) => String(v).length > 60 || String(v).includes("\n")) };
}
export const flagEl = (v) => el("span", { class: `ss-tf ${POS.has(String(v).toLowerCase()) ? "on" : "off"}` }, POS.has(String(v).toLowerCase()) ? "On" : "Off");
export { show as showValue, CODE_LIKE };
const ID_LIKE = /^[0-9a-f-]{16,}$|^S-1-\d|^\{?[0-9a-f]{8}-[0-9a-f]{4}-/i;
const CODE_LIKE = /^\s*[<{[\/~]|^[A-Za-z]:\\|\n.*[<{=;]|^\S+\s+-{1,2}\w/;

export function mount(host, app, ctx) {
  const open = opener(app);
  const mk = (f) => {
    const { dates, flags, rest, longs } = specGroups(f);
    const group = (title, items, fmt) => items.length ? el("section", { class: "vw-card ss-card" }, [el("h3", {}, title), el("dl", { class: "ss-kv" }, items.flatMap(([k, v]) => [el("dt", {}, fieldLabelFor(k)), el("dd", {}, fmt ? fmt(k, v) : show(k, v))]))]) : null;
    const heroSrc = rest.filter(([, v]) => String(v).length <= 24 && !ID_LIKE.test(String(v))).slice(0, 3), heroKeys = new Set(heroSrc.map(([k]) => k));
    const hero = heroSrc.map(([k, v]) => { const t = show(k, v), i = t.indexOf(" ("); return el("div", { class: "vw-card ss-stat" }, [el("div", { class: "v" }, i > 0 ? t.slice(0, i) : t), el("div", { class: "l" }, fieldLabelFor(k) + (i > 0 ? ` ${t.slice(i + 1)}` : ""))]); }); // big figure stays readable, the raw value rides in the label
    const wrap = el("div", { class: "ss-rec" }, [
      el("div", { class: "av-bar" }, [el("button", { type: "button", class: "vw-btn", onClick: () => open(f, ctx.facts) }, "Open Details")]),
      hero.length ? el("div", { class: "ss-hero" }, hero) : null,
      el("div", { class: "ss-grid" }, [
        group("Details", rest.filter(([k]) => !heroKeys.has(k))),
        group("Settings", flags, (k, v) => el("span", { class: `ss-tf ${POS.has(String(v).toLowerCase()) ? "on" : "off"}` }, [POS.has(String(v).toLowerCase()) ? "On" : "Off"])),
        group("Times", dates),
        ...longs.map(([k, v]) => el("section", { class: "vw-card ss-card wide" }, [el("h3", {}, fieldLabelFor(k)), CODE_LIKE.test(show(k, v)) ? el("pre", { class: "vw-pre" }, show(k, v)) : el("p", { class: "ss-prose" }, show(k, v))])),
      ].filter(Boolean)),
    ]);
    return wrap;
  };
  const facts = ctx.facts;
  const stage = el("div", {});
  facts.slice(0, 2).forEach((f, i) => { // one sheet per record (the app-like file-type pages carry 1-2)
    if (facts.length > 1) stage.appendChild(el("h2", { class: "ss-rec-h" }, f.Fields?.record_type ? String(f.Fields.record_type).replace(/^./, (c) => c.toUpperCase()) : `Artifact ${i + 1}`));
    stage.appendChild(mk(f));
  });
  host.appendChild(stage);
  return { destroy() {} };
}
