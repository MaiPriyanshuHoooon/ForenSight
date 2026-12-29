import { el } from "../../modules/dom.js";
import { revealFrom } from "./motion.js";
// Five themes: ForenSight Blue (default), Horizon, Spruce, Ember, Case File (light). Persisted per browser.
export const THEMES = { blue: "ForenSight Blue", horizon: "Horizon", spruce: "Spruce", ember: "Ember", paper: "Case File (Light)" };
const KEY = "fs-next-theme";
export const getTheme = () => document.documentElement.dataset.theme in THEMES ? document.documentElement.dataset.theme : "blue";
export function setTheme(t) {
  if (!(t in THEMES)) t = "blue";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem(KEY, t); } catch { /* storage may be blocked on file:// */ }
  window.dispatchEvent(new CustomEvent("fs-theme"));
}
/** Read a CSS variable off the root, for chart colours that must follow the theme. */
export const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

/** The report's one colour-theme select (the toolbar and the constellation both use it); it calls setTheme and reads THEMES. */
export function themePicker(id = "fs-theme") {
  return el("select", { class: "theme-pick no-print", id, "aria-label": "Colour theme", onChange: (e) => revealFrom(e.target, () => setTheme(e.target.value)) }, Object.entries(THEMES).map(([k, v]) => el("option", { value: k, selected: getTheme() === k ? "" : null }, v)));
}
