// Single-select-by-default chip groups: click replaces, shift/meta/ctrl-click toggles.
export const isMulti = (e) => !!(e && (e.shiftKey || e.metaKey || e.ctrlKey));

/** Applies one click to a Set in place; `all` (optional) is what an emptied all-on group falls back to. */
export function pick(set, value, e, all) {
  if (isMulti(e)) { set.has(value) ? set.delete(value) : set.add(value); return set; }
  const only = set.size === 1 && set.has(value);
  set.clear();
  if (only) { if (all) for (const v of all) set.add(v); } else set.add(value);
  return set;
}

const groups = new WeakMap();

/** Wires a chip button to a Set group: click semantics, sibling aria-pressed sync, and the multi-select hint. */
export function bindPick(btn, set, value, onChange, all) {
  const list = groups.get(set) ?? groups.set(set, []).get(set);
  list.push([value, btn]);
  if (!btn.getAttribute("title")) btn.setAttribute("title", "Shift-click to select more than one");
  btn.addEventListener("click", (e) => {
    pick(set, value, e, all);
    for (let i = list.length - 1; i >= 0; i--) { const [v, b] = list[i]; if (b.isConnected === false) list.splice(i, 1); else b.setAttribute("aria-pressed", String(set.has(v))); }
    onChange();
  });
  return btn;
}
