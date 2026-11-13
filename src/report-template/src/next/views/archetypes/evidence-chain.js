// Evidence chain: one horizontal chain per downloaded file or correlated finding, newest first; honest about links the record does not carry.
import { el, icon, chip, sevPill, isScored } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";
import { fx, msOf, shortDay, searchBox, trunc, nice, modulesWith } from "./shared.js";

const PAGE = 40;
const norm = (s) => String(s ?? "").toLowerCase().replace(/\.[a-z0-9]{1,5}$/, "").replace(/[^a-z0-9]/g, "");
export const viable = (facts) => facts.length >= 1;

const node = (k, v, s, cls = "") => el("div", { class: `ec-node ${cls}` }, [el("div", { class: "k" }, k), el("div", { class: "v" }, v), s ? el("div", { class: "s", title: s }, trunc(s, 70)) : null]);
const link = (broken) => el("span", { class: `ec-link ${broken ? "broken" : ""}`, "aria-hidden": "true" }, icon("chevR", 14));
function steps(f) { try { const a = JSON.parse(f.Fields.steps); return Array.isArray(a) ? a : []; } catch { return []; } }

export function mount(host, app, ctx) {
  const open = opener(app), sub = ctx.subArtifact;
  const mode = sub === "Correlated Finding" ? "finding" : sub === "Downloads Without Source URL" ? "nosrc" : "dl";
  const st = { a: new Set(), b: new Set(), next: false, q: "", lim: PAGE };
  const redo = () => { st.lim = PAGE; draw(); };
  let dead = false, rows = [], barHost = el("div", { class: "av-bar" }), body = el("div", { class: "ec-list" });
  host.append(barHost, body);

  if (mode === "finding") rows = ctx.facts.map((f) => ({ f, steps: steps(f), a: fx(f, "triage_group"), b: null, t: msOf(fx(f, "last_act_utc", "first_act_utc")) ?? 0 })).filter((r) => r.steps.length);
  else if (mode === "dl") rows = ctx.facts.map((f) => ({ f, a: fx(f, "file_type"), b: fx(f, "responsible_app", "downloaded_by"), t: msOf(fx(f, "quarantined_utc")) ?? 0, next: null }));
  else {
    const by = new Map();
    for (const f of ctx.facts) { const k = `${fx(f, "responsible_app_name") ?? "Unknown app"}|${fx(f, "arrival_method") ?? "unknown"}`; (by.get(k) ?? by.set(k, []).get(k)).push(f); }
    rows = [...by].map(([k, fs]) => { const ts = fs.map((f) => msOf(fx(f, "quarantined_utc"))).filter(Boolean); return { f: fs[0], fs, app: k.split("|")[0], how: k.split("|")[1], a: k.split("|")[1], b: k.split("|")[0], lo: Math.min(...ts), hi: Math.max(...ts), t: Math.max(...ts) }; });
  }
  rows.sort((x, y) => mode === "nosrc" ? y.fs.length - x.fs.length : y.t - x.t);

  if (mode === "dl") {
    const sources = [["Unified Logs", "was opened", (f, n, nm) => Object.values(f.Fields).some((v) => typeof v === "string" && v.toLowerCase().includes(nm)) && /open|launch|gatekeeper/i.test(`${f.Fields.event ?? ""} ${f.Fields.summary ?? ""}`)], ["Recent Items (MRU)", "appears in Recent Items", (f, n, nm) => Object.values(f.Fields).some((v) => typeof v === "string" && v.toLowerCase().includes(nm))], ["Installed Applications", "installed as an application", (f, n) => n.length >= 4 && (norm(fx(f, "name", "application")) === n || norm(fx(f, "name", "application")).startsWith(n))], ["Extensions", "installed as a browser extension", (f, n) => n.length >= 4 && norm(fx(f, "name")).startsWith(n)]];
    Promise.all(sources.map(async ([s]) => (await Promise.all(modulesWith(app, s).map((m) => app.subFacts(m, s).catch(() => [])))).flat())).then((res) => {
      for (const r of rows) {
        const name = fx(r.f, "file_name"); if (!name) continue;
        const nm = name.toLowerCase(), n = norm(name);
        sources.some(([s, what, test], i) => { const hit = res[i].find((f) => test(f, n, nm)); if (hit) { r.next = { src: s, what, text: fx(hit, "name", "application", "summary") ?? s, f: hit }; return true; } return false; });
      }
      if (!dead) { build(); draw(); }
    });
  }

  function build() {
    const cnt = (k) => rows.reduce((m, r) => (r[k] ? m.set(r[k], (m.get(r[k]) ?? 0) + (r.fs?.length ?? 1)) : m), new Map());
    const A = [...cnt("a")].sort((x, y) => y[1] - x[1]).slice(0, 6), B = [...cnt("b")].sort((x, y) => y[1] - x[1]).slice(0, 5);
    barHost.replaceChildren(...[
      ...(A.length > 1 ? A.map(([k, n]) => chip(mode === "finding" ? k : k, st.a.has(k), (on) => { on ? st.a.add(k) : st.a.delete(k); redo(); }, n)) : []),
      ...(mode !== "finding" && B.length > 1 ? B.map(([k, n]) => chip(`From ${k}`, st.b.has(k), (on) => { on ? st.b.add(k) : st.b.delete(k); redo(); }, n)) : []),
      mode === "dl" ? chip("Has a next step", st.next, (on) => { st.next = on; redo(); }, rows.filter((r) => r.next).length) : null,
      el("span", { class: "grow" }), searchBox((q) => { st.q = q; redo(); }, "Search the chains"),
    ].filter(Boolean));
  }

  function chain(r, terms) {
    const x = r.f.Fields;
    if (mode === "finding") {
      const t = fx(r.f, "title") ?? "Correlated finding";
      return el("div", { class: "ec-card" }, [
        el("div", { class: "ec-head" }, [el("b", {}, highlight(trunc(t, 120), terms, [], [])), isScored(r.f) ? sevPill(r.f) : null, el("span", { class: "vw-flag" }, x.triage_group ?? "Finding")]),
        el("div", { class: "ec-chain" }, r.steps.flatMap((s, i) => [i ? link(false) : null, node(s.step ?? "Step", trunc(s.item ?? s.sub_artifact ?? "", 60), `${s.sub_artifact ?? ""}${s.act_utc ? ` · ${shortDay(msOf(s.act_utc) ?? 0)}` : " · no time recorded"}`, s.act_utc ? "" : "undated")].filter(Boolean))),
        el("div", { class: "ec-foot" }, [x.completeness, x.other_explanations ? `Other explanations: ${trunc(x.other_explanations.replace(/\s*\n\s*/g, " "), 160)}` : null, x.label ?? "Investigative lead · not an evaluative opinion"].filter(Boolean).join("  ·  ")),
      ]);
    }
    if (mode === "nosrc") {
      const n = r.fs.length;
      return el("div", { class: "ec-card" }, [
        el("div", { class: "ec-chain" }, [node("Origin", "Source not recorded", "Quarantine kept the arrival, not the address", "broken"), link(true), node("App", r.app, fx(r.f, "responsible_app_bundle_id") ?? ""), link(false), node("Arrival", nice(r.how), fx(r.f, "arrival_type") ?? ""), link(false), node("Files", `${fmtN(n)} file${n === 1 ? "" : "s"}`, r.hi ? `${shortDay(r.lo)}${r.hi > r.lo ? ` to ${shortDay(r.hi)}` : ""}` : "no date")]),
      ]);
    }
    const nm = fx(r.f, "file_name"), dom = fx(r.f, "domain"), url = fx(r.f, "downloaded_from_url");
    const nodes = [];
    if (fx(r.f, "origin_domain") || sub === "Download Provenance (Quarantine)") nodes.push(fx(r.f, "origin_domain") ? node("Origin page", fx(r.f, "origin_domain"), fx(r.f, "origin_url") ?? "") : node("Origin page", "Not recorded", "", "broken"));
    nodes.push(node("Download", dom ?? "(source not recorded)", url ?? "", dom ? "" : "broken"), node("App", r.b ?? "Unknown app", fx(r.f, "responsible_app_bundle_id") ?? ""), node("File", nm ?? "(file name not recorded)", fx(r.f, "file_type") ?? "", `${nm ? "" : "broken"} ${isScored(r.f) ? "scored" : ""}`));
    nodes.push(r.next ? node("Next step", nice(r.next.what), trunc(String(r.next.text), 70), "found") : node("Next step", "No open or run recorded", "", "none"));
    return el("div", { class: "ec-card" }, [
      el("div", { class: "ec-head" }, [el("span", { class: "av-meta" }, r.t ? shortDay(r.t) : "No date"), isScored(r.f) ? sevPill(r.f) : null, x.why_it_matters ? el("span", { class: "ec-why" }, nice(x.why_it_matters)) : null]),
      el("div", { class: "ec-chain" }, nodes.flatMap((n, i) => (i ? [link(false), n] : [n]))),
      x.scoring_note ? el("div", { class: "ec-foot" }, trunc(x.scoring_note, 200)) : (!r.next ? el("div", { class: "ec-foot" }, "A quarantine record shows a file arrived. It does not show that it was opened or run.") : null),
    ]);
  }
  function draw() {
    const terms = st.q ? [st.q] : [];
    const hay = (r) => mode === "finding" ? `${fx(r.f, "title")} ${r.steps.map((s) => s.item).join(" ")}` : mode === "nosrc" ? `${r.app} ${r.how}` : `${fx(r.f, "file_name") ?? ""} ${fx(r.f, "domain") ?? ""} ${fx(r.f, "origin_domain") ?? ""} ${r.b ?? ""}`;
    const list = rows.filter((r) => (!st.a.size || st.a.has(r.a)) && (!st.b.size || st.b.has(r.b)) && (!st.next || r.next) && (!st.q || hay(r).toLowerCase().includes(st.q)));
    const nodes = list.slice(0, st.lim).map((r) => { const c = chain(r, terms); c.setAttribute("role", "button"); c.setAttribute("tabindex", "0"); const go = () => open(r.f, (r.fs ?? list.map((z) => z.f)), { title: mode === "finding" ? fx(r.f, "title") : mode === "nosrc" ? `${r.app}, ${nice(r.how)}` : (fx(r.f, "file_name") ?? "Download"), subtitle: sub }); c.addEventListener("click", go); c.addEventListener("keydown", (e) => e.key === "Enter" && go()); return c; });
    body.replaceChildren(...(nodes.length ? nodes : [el("div", { class: "av-empty" }, "No chain matches.")]), ...(list.length > st.lim ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.lim += PAGE; draw(); } }, `Show more (${fmtN(list.length - st.lim)})`)] : []));
  }
  build(); draw();
  return { destroy() { dead = true; } };
}
