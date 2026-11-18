// Small page-building helpers shared by the shell-owned screens.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "./icons.js";
import { cleanText } from "./text.js";

export { pick, bindPick, isMulti } from "./pick.js";

export const pageHead = (title, lead, right) => el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, title), lead ? el("p", {}, lead) : null]), right ?? null]);
export const sectionH = (h, aside) => el("div", { class: "section-h" }, [el("h2", {}, h), aside ? el("span", { class: "aside" }, aside) : null]);
export const empty = (text) => el("p", { class: "empty-state" }, text);
export const plural = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;
export const h4 = (t) => el("h4", {}, t);
export const kvRows = (rows) => el("dl", { class: "dl" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, cleanText(String(v)))]));
export const preBox = (lines) => el("pre", { class: "inset mono t-footnote", style: "white-space:pre-wrap;margin:0;word-break:break-all" }, cleanText(lines.join("\n")));

/** A row of toggle chips; one active value. opts: [[value, label, count?]]. */
export function chipRow(opts, get, set) {
  const row = el("div", { class: "filters", style: "margin:0", role: "group" });
  const draw = () => row.replaceChildren(...opts.map(([v, t, n]) => el("button", { type: "button", class: "chip", "aria-pressed": String(get() === v), onClick: () => { set(v); draw(); } }, [t, n != null ? el("span", { class: "num c-3" }, fmtN(n)) : null])));
  draw();
  return row;
}

/** A card with a title block and optional right-hand control. */
export const card = (title, sub, body, right, cls = "") => el("section", { class: `card ${cls}`, "aria-label": title }, [
  el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, title), sub ? el("p", { class: "sub" }, sub) : null]), right ?? null]), body]);

export const seg = (opts, get, set) => {
  const node = el("div", { class: "seg", role: "group" });
  const draw = () => node.replaceChildren(...opts.map(([v, t]) => el("button", { type: "button", "aria-pressed": String(get() === v), onClick: () => { set(v); draw(); } }, t)));
  draw();
  return node;
};

/** Sortable, filterable, paged table. cols: [{label, get(row) -> sortable value, cell?(row) -> node|string, num?}] */
export function miniTable(cols, rows, { page = 25, onRow, searchText, empty: emptyText = "Nothing to show." } = {}) {
  let sort = null, dir = 1, q = "", p = 0;
  const host = el("div", {}), info = el("span", { class: "t-footnote c-3" }), body = el("tbody"), pager = el("div", { class: "flex gap2", style: "justify-content:flex-end;margin-top:10px" });
  const search = searchText ? el("input", { type: "search", placeholder: "Filter this table", "aria-label": "Filter this table", class: "theme-pick", style: "width:220px", onInput: (e) => { q = e.target.value.toLowerCase(); p = 0; draw(); } }) : null;
  const heads = cols.map((c, i) => el("th", { "aria-sort": "none", style: c.num ? "text-align:right" : "" }, el("button", { type: "button", class: "c-3", style: "font:inherit", onClick: () => { dir = sort === i ? -dir : 1; sort = i; draw(); } }, c.label)));
  const table = el("table", { class: "table" }, [el("thead", {}, el("tr", {}, heads)), body]);
  function draw() {
    let list = q ? rows.filter((r) => searchText(r).toLowerCase().includes(q)) : rows.slice();
    if (sort != null) list.sort((a, b) => { const x = cols[sort].get(a), y = cols[sort].get(b); return (x == null ? 1 : y == null ? -1 : x < y ? -1 : x > y ? 1 : 0) * dir; });
    const pages = Math.max(1, Math.ceil(list.length / page)); p = Math.min(p, pages - 1);
    heads.forEach((h, i) => h.setAttribute("aria-sort", sort === i ? (dir > 0 ? "ascending" : "descending") : "none"));
    body.replaceChildren(...list.slice(p * page, (p + 1) * page).map((r) => el("tr", onRow ? { tabindex: "0", style: "cursor:pointer", onClick: () => onRow(r), onKeydown: (e) => { if (e.key === "Enter") onRow(r); } } : {}, cols.map((c) => el("td", { style: c.num ? "text-align:right;font-variant-numeric:tabular-nums" : "" }, c.cell ? c.cell(r) : String(c.get(r) ?? "—"))))));
    if (!list.length) body.replaceChildren(el("tr", {}, el("td", { colspan: cols.length, class: "empty-state" }, emptyText)));
    info.textContent = `${fmtN(list.length)} of ${fmtN(rows.length)} row${rows.length === 1 ? "" : "s"}`;
    pager.replaceChildren(el("span", { class: "t-footnote c-3", style: "align-self:center" }, `Page ${p + 1} of ${pages}`), el("button", { class: "btn", disabled: p === 0 ? "" : null, onClick: () => { p--; draw(); } }, "Previous"), el("button", { class: "btn", disabled: p >= pages - 1 ? "" : null, onClick: () => { p++; draw(); } }, "Next"));
    pager.style.display = pages <= 1 ? "none" : "";
  }
  draw();
  host.append(el("div", { class: "flex between", style: "margin-bottom:10px" }, [info, search]), el("div", { style: "overflow-x:auto" }, table), pager);
  return host;
}
void icon;

/** Runs an in-place re-render and puts the page back at the scroll position it had. */
export function inPlace(fn) { const y = scrollY; fn(); if (scrollY !== y) scrollTo(0, y); }
