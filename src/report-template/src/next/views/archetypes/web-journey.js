// Web journey: visits as a day-by-day story with sessions, a ranked site rail and a month overview that filters.
import { el, svg, icon, seg, chip, tipBind, tipLine, fmtBytes } from "../ui.js";
import { opener, card, basename } from "../kit.js";
import { fmtInstant, fmtN, displayParts, highlight } from "../../../modules/dom.js";

const TIME = ["visit_time_utc", "searched_at_utc", "start_utc", "last_accessed_utc"];
const SESSION_GAP = 30 * 60e3;
const hostOf = (u) => { try { return new URL(u).host.replace(/^www\./, ""); } catch { return String(u ?? "").split("/")[0]; } };
export function viable(facts) {
  const t = TIME.find((k) => facts.filter((f) => Date.parse(f.Fields?.[k])).length >= facts.length * 0.5);
  return !!t && facts.length >= 10 && facts.some((f) => f.Fields?.url || f.Fields?.source_url);
}

export function mount(host, app, ctx) {
  const open = opener(app);
  const tk = TIME.find((k) => ctx.facts.filter((f) => Date.parse(f.Fields?.[k])).length >= ctx.facts.length * 0.5);
  const rows = ctx.facts.map((f) => { const x = f.Fields, url = x.url ?? x.source_url ?? ""; return { f, t: Date.parse(x[tk]), url, domain: hostOf(url), title: x.title ?? x.term ?? (x.target_path ? basename(x.target_path) : url), browser: x.browser ?? "", sub: x.engine ?? "", n: x.visit_count ?? null, size: x.received_bytes }; }).filter((r) => Number.isFinite(r.t)).sort((a, b) => b.t - a.t);
  const st = { domain: null, month: null, browsers: new Set(), q: "", more: 250 };
  const byDomain = new Map(); rows.forEach((r) => byDomain.set(r.domain, (byDomain.get(r.domain) ?? 0) + 1));
  const topSites = [...byDomain].sort((a, b) => b[1] - a[1]).slice(0, 40);
  const browsers = [...new Set(rows.map((r) => r.browser).filter(Boolean))];
  const monthOf = (t) => new Date(t).toISOString().slice(0, 7);
  const months = new Map(); rows.forEach((r) => months.set(monthOf(r.t), (months.get(monthOf(r.t)) ?? 0) + 1));

  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search titles and addresses", "aria-label": "Search" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); st.more = 250; drawMain(); });
  host.appendChild(el("div", { class: "av-bar" }, [...browsers.map((b) => chip(b, false, (on) => { on ? st.browsers.add(b) : st.browsers.delete(b); st.more = 250; drawMain(); }, rows.filter((r) => r.browser === b).length)), el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])]));

  // month overview
  const mk = [...months.keys()].sort(), mmax = Math.max(...months.values()), W = 1000;
  const ov = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} 74`, style: "height:74px", role: "img", "aria-label": "Activity per month, click a bar to filter" });
  const bw = W / mk.length, bars = new Map();
  mk.forEach((k, i) => {
    const h = Math.max(2, (months.get(k) / mmax) * 48);
    const r = svg("rect", { x: i * bw + 1, y: 56 - h, width: Math.max(1, bw - 2), height: h, rx: 2, style: "cursor:pointer;fill:var(--data)", tabindex: "0" });
    const go = () => { st.month = st.month === k ? null : k; st.more = 250; bars.forEach((b, kk) => b.style.fill = !st.month || kk === st.month ? "var(--tint)" : "var(--data-soft)"); if (!st.month) bars.forEach((b) => b.style.fill = "var(--data)"); drawMain(); };
    r.addEventListener("click", go); r.addEventListener("keydown", (e) => e.key === "Enter" && go());
    tipBind(r, () => [el("div", { class: "tt" }, k), tipLine("Entries", fmtN(months.get(k)))]);
    ov.appendChild(r); bars.set(k, r);
    if (i % Math.ceil(mk.length / 10) === 0) ov.appendChild(svg("text", { x: i * bw, y: 70, class: "axt" }, k));
  });
  const oc = card({ title: "Activity over time", sub: "Entries per month. Click a month to focus on it, click again to clear." }); oc.body.appendChild(ov); oc.card.style.marginBottom = "16px"; host.appendChild(oc.card);

  const rail = el("div", { class: "l" }), main = el("div", { class: "r" });
  host.appendChild(el("div", { class: "av-stage av-split" }, [rail, main]));
  const max = topSites[0]?.[1] ?? 1;
  const sn = ctx.subArtifact.toLowerCase(), railTitle = /download/.test(sn) ? "Sources by number of downloads" : /search|term/.test(sn) ? "Search engines used" : "Most visited sites";
  function drawRail() {
    rail.replaceChildren(el("div", { class: "av-meta", style: "padding:4px 8px 8px" }, railTitle), ...topSites.map(([d, n]) => {
      const row = el("button", { type: "button", class: `av-row ${st.domain === d ? "sel" : ""}`, style: "flex-direction:column;align-items:stretch;gap:3px" }, [el("div", { style: "display:flex;gap:8px" }, [el("span", { class: "grow" }, d || "(no address)"), el("span", { class: "n" }, fmtN(n))]), el("div", { class: "meter", style: "height:3px;border-radius:2px;background:var(--fill-1)" }, el("i", { style: `display:block;height:100%;border-radius:2px;background:var(--data);width:${(n / max) * 100}%` }))]);
      row.addEventListener("click", () => { st.domain = st.domain === d ? null : d; st.more = 250; drawRail(); drawMain(); });
      return row;
    }));
  }
  function drawMain() {
    const terms = st.q ? [st.q] : [];
    const list = rows.filter((r) => (!st.domain || r.domain === st.domain) && (!st.month || monthOf(r.t) === st.month) && (!st.browsers.size || st.browsers.has(r.browser)) && (!st.q || `${r.title} ${r.url}`.toLowerCase().includes(st.q)));
    const out = [el("div", { class: "av-bar", style: "margin-bottom:6px" }, [el("span", { class: "vw-status" }, `${fmtN(list.length)} entries${st.domain ? ` on ${st.domain}` : ""}${st.month ? ` in ${st.month}` : ""}`)])];
    let day = null, prev = null;
    for (const r of list.slice(0, st.more)) {
      const p = displayParts(r.t);
      if (p.day !== day) { day = p.day; prev = null; out.push(el("h3", { style: "margin:16px 0 4px;font-size:var(--fs-subhead);color:var(--label-2);position:sticky;top:0;background:var(--canvas-raised);padding:6px 10px;border-radius:8px;z-index:1" }, `${new Date(`${p.day}T12:00:00Z`).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}`)); }
      if (prev != null && prev - r.t > SESSION_GAP) out.push(el("div", { class: "av-meta", style: "padding:2px 12px;font-size:var(--fs-footnote)" }, `${prev - r.t >= 36e5 ? Math.round((prev - r.t) / 36e5) + " h" : Math.round((prev - r.t) / 6e4) + " min"} quiet`));
      prev = r.t;
      const hh = `${String(p.hour).padStart(2, "0")}:${String(p.minute).padStart(2, "0")}`;
      const row = el("div", { class: "av-row", role: "button", tabindex: "0", style: "min-height:46px" }, [el("span", { class: "av-mono", style: "width:44px" }, hh), el("span", { style: "width:26px;height:26px;border-radius:8px;display:grid;place-items:center;background:var(--fill-1);color:var(--label-2);font-weight:650;flex:none" }, (r.domain.match(/[a-z0-9]/i)?.[0] ?? "•").toUpperCase()), el("div", { class: "grow" }, [el("div", { style: "font-weight:540;overflow:hidden;text-overflow:ellipsis" }, highlight(String(r.title).slice(0, 160), terms, [], [])), el("div", { class: "sub", style: "overflow:hidden;text-overflow:ellipsis" }, highlight(`${r.domain}${r.sub && r.sub !== r.domain ? " · via " + r.sub : ""}`, terms, [], []))]), r.size != null ? el("span", { class: "n" }, fmtBytes(r.size) ?? "") : null, r.n > 1 ? el("span", { class: "n" }, `${r.n} visits`) : null, r.browser ? el("span", { class: "vw-flag" }, r.browser) : null]);
      const go = () => open(r.f, list.map((z) => z.f), { title: String(r.title).slice(0, 120), subtitle: r.domain });
      row.addEventListener("click", go); row.addEventListener("keydown", (e) => e.key === "Enter" && go());
      out.push(row);
    }
    if (!list.length) out.push(el("div", { class: "av-empty" }, "Nothing matches these filters."));
    if (list.length > st.more) out.push(el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.more += 400; drawMain(); } }, `Show more (${fmtN(list.length - st.more)} left)`));
    main.replaceChildren(...out);
  }
  drawRail(); drawMain();
  return { destroy() {} };
}
