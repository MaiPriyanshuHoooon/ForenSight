// Header filter icon + popover for one facts-table column (logic in column-filters.js).
import { el } from "./dom.js";
import { toggleMenu, closeMenu } from "./menu.js";
import { isActive } from "./column-filters.js";

const SVG = "http://www.w3.org/2000/svg";
const funnel = () => {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("viewBox", "0 0 16 16"); s.setAttribute("width", "11"); s.setAttribute("height", "11"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path");
  p.setAttribute("d", "M2 3h12l-4.5 5.5V13l-3 1.5V8.5z"); p.setAttribute("fill", "currentColor");
  s.appendChild(p);
  return s;
};

const SORT_LABELS = { time: ["Newest first", "Oldest first"], number: ["High to low", "Low to high"], choice: ["A to Z", "Z to A"], text: ["A to Z", "Z to A"] };
const dayStart = (v) => (v ? new Date(`${v}T00:00:00`).getTime() : null);
const dayEnd = (v) => (v ? new Date(`${v}T23:59:59.999`).getTime() : null);
const numOrNull = (v) => (v === "" || Number.isNaN(Number(v)) ? null : Number(v));
const inputCls = "bg-bg-tertiary/40 border border-border-rest rounded-lg px-2 py-1 text-[12px] text-text-primary w-full";

// One shared listener: the panel floats at body level, so it closes when the page (not its own list) scrolls.
if (typeof window !== "undefined") window.addEventListener("scroll", (e) => { if (!e.target.closest?.(".colfilter-panel")) closeMenu(); }, true);

/** Returns {btn, sync}. getSort() -> "asc"|"desc"|null for this column; setSort(dir|null) re-sorts the table. */
export function columnFilterButton({ label, kind, choices, state, onChange, getSort, setSort }) {
  const btn = el("button", { type: "button", class: "colfilter-btn no-print", "aria-label": `Filter ${label}`, "aria-haspopup": "true", "aria-expanded": "false", "aria-pressed": "false" }, [funnel()]);
  let panel = null;
  const inputs = [];
  const sortBtns = [];

  const sync = () => {
    btn.setAttribute("aria-pressed", String(isActive(kind, state) || getSort() != null));
    sortBtns.forEach(([b, dir]) => b.setAttribute("aria-pressed", String(getSort() === dir)));
  };
  const change = () => { onChange(); sync(); };
  const field = (title, input) => el("label", { class: "flex flex-col gap-1 text-[11px] text-text-muted" }, [title, input]);
  const bind = (input, apply) => { input.addEventListener("input", () => { apply(input.value); change(); }); inputs.push(input); return input; };

  function build() {
    const [first, second] = SORT_LABELS[kind];
    const body = [el("div", { class: "flex gap-1.5" }, [["desc", first], ["asc", second]].map(([dir, text]) => {
      const b = el("button", { type: "button", class: "filter-chip", "aria-pressed": "false" }, text);
      b.addEventListener("click", () => { setSort(getSort() === dir ? null : dir); });
      sortBtns.push([b, dir]);
      return b;
    }))];
    if (kind === "time") body.push(field("From", bind(el("input", { type: "date", class: inputCls, "aria-label": `${label} from` }), (v) => { state.from = dayStart(v); })),
      field("To", bind(el("input", { type: "date", class: inputCls, "aria-label": `${label} to` }), (v) => { state.to = dayEnd(v); })));
    else if (kind === "number") body.push(field("Min", bind(el("input", { type: "number", class: inputCls }), (v) => { state.min = numOrNull(v); })),
      field("Max", bind(el("input", { type: "number", class: inputCls }), (v) => { state.max = numOrNull(v); })));
    else if (kind === "choice") body.push(el("div", { class: "flex flex-col gap-1 max-h-48 overflow-y-auto" }, choices.map(([v, n]) => {
      const cb = el("input", { type: "checkbox", class: "accent-accent-cyan" });
      cb.addEventListener("change", () => { cb.checked ? state.sel.add(v) : state.sel.delete(v); change(); });
      inputs.push(cb);
      cb.dataset.value = v;
      return el("label", { class: "flex items-center gap-2 text-[12px] text-text-secondary cursor-pointer" }, [cb, el("span", { class: "truncate" }, v === "" ? "(blank)" : v), el("span", { class: "text-text-muted ml-auto" }, String(n))]);
    })));
    else body.push(field("Contains", bind(el("input", { type: "search", class: inputCls, autocomplete: "off" }), (v) => { state.has = v.trim().toLowerCase(); })),
      field("Does not contain", bind(el("input", { type: "search", class: inputCls, autocomplete: "off" }), (v) => { state.not = v.trim().toLowerCase(); })));
    const clear = el("button", { type: "button", class: "filter-chip self-start" }, "Clear this column");
    clear.addEventListener("click", () => { reset(); setSort(null); });
    body.push(clear);
    panel = el("div", { class: "kebab-panel colfilter-panel no-print flex flex-col gap-2", role: "dialog", "aria-label": `Filter ${label}`, hidden: true }, body);
    const root = el("div", { class: "colfilter-root no-print" }, [panel]);
    root.contains = (n) => panel.contains(n) || btn.contains(n); // click-outside boundary spans button + body-level panel
    root.btn = btn;
    document.querySelectorAll(".colfilter-root").forEach((r) => { if (!r.btn?.isConnected) r.remove(); }); // drop roots orphaned by a table re-render
    document.body.appendChild(root);
    btn.__root = root;
    sync();
  }

  function reset() {
    Object.assign(state, { min: null, max: null, from: null, to: null, has: "", not: "" });
    state.sel.clear();
    inputs.forEach((i) => { if (i.type === "checkbox") i.checked = false; else i.value = ""; });
  }

  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (!panel) build();
    const r = btn.getBoundingClientRect();
    panel.style.position = "fixed";
    panel.style.top = `${r.bottom + 6}px`;
    panel.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - 240))}px`;
    panel.style.right = "auto";
    toggleMenu(btn.__root, btn, panel);
  });
  return { btn, sync, reset };
}
