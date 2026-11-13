// Five themes: ForenSight Blue (default), Horizon, Spruce, Ember, Case File (light). Persisted per browser.
export const THEMES = { blue: "ForenSight Blue", horizon: "Horizon", spruce: "Spruce", ember: "Ember", paper: "Case File (light)" };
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
