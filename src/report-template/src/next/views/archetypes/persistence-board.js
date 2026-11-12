// Persistence board: one column per kind of autostart, cards ordered so user-writable launch targets come first.
import { el, icon, chip, sevPill, isScored } from "../ui.js";
import { opener, basename, dirname, USER_PATH } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";

const COL_KEYS = ["type", "kind", "mechanism"];
const colKeyOf = (facts) => COL_KEYS.find((k) => { const s = new Set(facts.map((f) => f.Fields?.[k]).filter(Boolean)); return s.size >= 2 && s.size <= 6; });
const nameOf = (x) => x.name ?? x.unit_name ?? x.task_name ?? x.service_name ?? x.value_name ?? "";
const targetOf = (x) => x.program ?? x.target ?? x.exec_start ?? x.command ?? x.image_path ?? x.value_data ?? "";
export const viable = (facts) => facts.length >= 8 && !!colKeyOf(facts) && facts.some((f) => nameOf(f.Fields));

export function mount(host, app, ctx) {
  const open = opener(app);
  const ck = colKeyOf(ctx.facts);
  const cols = new Map(); for (const f of ctx.facts) { const k = String(f.Fields[ck]); if (!cols.has(k)) cols.set(k, []); cols.get(k).push(f); }
  const st = { user: false, login: false, q: "", scopes: new Set(), more: new Map() };
  const scopes = [...new Set(ctx.facts.map((f) => f.Fields.scope).filter(Boolean))];
  const userT = (f) => USER_PATH.test(targetOf(f.Fields));
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search name or program", "aria-label": "Search" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); st.more.clear(); draw(); });
  host.appendChild(el("div", { class: "av-bar" }, [chip("Runs from a user folder", false, (on) => { st.user = on; draw(); }, ctx.facts.filter(userT).length),
    ctx.facts.some((f) => f.Fields.run_at_load != null) ? chip("Starts at login", false, (on) => { st.login = on; draw(); }, ctx.facts.filter((f) => String(f.Fields.run_at_load) === "True").length) : null,
    ...scopes.map((s) => chip(s, false, (on) => { on ? st.scopes.add(s) : st.scopes.delete(s); draw(); })), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])].filter(Boolean)));
  const board = el("div", { style: `display:grid;grid-template-columns:repeat(${Math.min(cols.size, 4)},minmax(0,1fr));gap:16px;align-items:stretch` });
  host.appendChild(board);
  function draw() {
    const terms = st.q ? [st.q] : [];
    board.replaceChildren(...[...cols].sort((a, b) => b[1].length - a[1].length).map(([name, list]) => {
      const shown = list.filter((f) => (!st.user || userT(f)) && (!st.login || String(f.Fields.run_at_load) === "True") && (!st.scopes.size || st.scopes.has(f.Fields.scope)) && (!st.q || `${nameOf(f.Fields)} ${targetOf(f.Fields)}`.toLowerCase().includes(st.q)))
        .sort((a, b) => (userT(b) - userT(a)) || (!!b.Fields.finding_refs - !!a.Fields.finding_refs));
      const lim = st.more.get(name) ?? 40;
      return el("section", { class: "vw-card", style: "padding:14px;background:var(--fill-3)" }, [el("div", { style: "display:flex;justify-content:space-between;margin:2px 4px 10px" }, [el("h3", { class: "av-title" }, name), el("span", { class: "av-meta" }, `${fmtN(shown.length)} of ${fmtN(list.length)}`)]),
        ...shown.slice(0, lim).map((f) => {
          const x = f.Fields, t = targetOf(x), flags = [];
          if (x.scope) flags.push(`${x.scope[0].toUpperCase()}${x.scope.slice(1)} scope`); if (userT(f)) flags.push("Runs from user folder"); if (String(x.run_at_load) === "True") flags.push("Starts at login"); if (String(x.keep_alive) === "present") flags.push("Restarts if stopped"); if (String(x.disabled) === "True") flags.push("Disabled"); if (x.finding_refs) flags.push("Referenced by a finding");
          const c = el("button", { type: "button", style: "display:block;width:100%;text-align:left;padding:10px 12px;margin-bottom:8px;border-radius:var(--r-row);background:var(--fill-2);box-shadow:0 0 0 1px var(--hairline) inset" }, [
            el("div", { style: "display:flex;gap:8px;align-items:center" }, [el("b", { style: "overflow:hidden;text-overflow:ellipsis;flex:1;min-width:0;white-space:nowrap" }, highlight(nameOf(x), terms, [], [])), isScored(f) ? sevPill(f) : null]),
            t ? el("div", { class: "av-mono", style: "margin:4px 0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap", title: t }, [...highlight(basename(t.split(" ")[0]), terms, [], []), el("span", { style: "opacity:.6" }, `  ${dirname(t.split(" ")[0])}`)]) : null,
            flags.length ? el("div", { style: "display:flex;gap:4px;flex-wrap:wrap" }, flags.map((s) => el("span", { class: "vw-flag" }, s))) : null]);
          c.addEventListener("click", () => open(f, shown, { title: nameOf(x), subtitle: `${name}${x.scope ? ", " + x.scope : ""}` })); return c;
        }), shown.length > lim ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.more.set(name, lim + 60); draw(); } }, `Show more (${fmtN(shown.length - lim)})`) : null,
        !shown.length ? el("div", { class: "av-empty" }, "None match.") : null]);
    }));
  }
  draw();
  return { destroy() {} };
}
