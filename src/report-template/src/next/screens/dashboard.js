// Dashboard: verdict hero, order of work, the critical items, one chart whose days lead to Story, and a one-line footnote of counts.
import { el, fmtN, fmtDuration } from "../../modules/dom.js";
import { buildStory, STAGES } from "../../modules/insight-story.js";
import { SEV_NAME, dkey, dlabel } from "../../modules/insight-kit.js";
import { icon, sv } from "../shell/icons.js";
import { tip, sevPill } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";
import { vizCard, footprintCard } from "../dash/charts.js";
import { buildVerdict } from "../dash/verdict.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import "./top.css";

const DAY = 864e5, RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const section = (h, aside) => el("div", { class: "section-h" }, [el("h2", {}, h), aside ? el("span", { class: "aside" }, aside) : null]);
const OS = { MacOS: "macOS", Windows: "Windows", Linux: "Linux" };
const fieldOf = (f, keys) => { for (const k of keys) { const v = f.Fields?.[k]; if (v != null && v !== "" && v !== "None") return String(v); } return ""; };

function deviceCard(app) {
  const src = app.meta.EvidenceSource ?? {}, phone = src.Kind === "iPhone";
  const kv = (k, v) => el("div", {}, [el("div", { class: "t-caption c-3" }, k), el("div", { class: "t-subhead mono", style: "word-break:break-all" }, v || "Not recorded")]);
  return el("section", { class: "card hero", "aria-label": "Device examined" }, el("div", { style: "display:grid;grid-template-columns:auto 1fr;gap:var(--s6);align-items:center" }, [
    el("div", { class: "sb-mark", style: "width:64px;height:64px;border-radius:18px" }, icon("scan")),
    el("div", {}, [el("div", { class: "flex gap3" }, [el("h2", { class: "t-title2", style: "margin:0;font-size:var(--fs-title2)" }, src.Model || (phone ? "iPhone" : "Android phone")), el("span", { class: "chip" }, `${src.ExtractionType || "Logical"} extraction`)]),
      el("div", { class: "grid", style: "margin-top:16px;gap:var(--s4)" }, [["OS", src.OsVersion], [phone ? "UDID" : "Serial", src.Identifier], ["Collected via", src.ConnectedVia], ["Manufacturer", src.Manufacturer]].map(([k, v]) => el("div", { class: "span-3" }, kv(k, v)))),
      el("button", { class: "btn primary", style: "margin-top:20px", onClick: () => app.go("#/device") }, ["Open the device summary", icon("chevron")])])]));
}

/** Rows for the critical card: every Critical encryption or live-indicator fact first, then High and Critical correlation findings. */
function criticalRows(app, facts, findings) {
  const rows = [];
  for (const f of facts) {
    if (f.Severity !== "CriticalFde" && f.Severity !== "CriticalIoc") continue;
    const fde = f.Severity === "CriticalFde";
    const title = fde ? `Full-disk encryption is active${fieldOf(f, ["volume"]) ? ` on ${fieldOf(f, ["volume"])}` : ""}` : cleanText(f.SubArtifact);
    const line = fde ? [fieldOf(f, ["os_provider"]), fieldOf(f, ["method"])].filter(Boolean).join(" · ") : cleanText(fieldOf(f, ["process_name", "remote_address", "path", "matchedValue", "signature", "note"])).slice(0, 140);
    rows.push({ pill: sevPill("critical", fde ? "fde" : "ioc"), title, line, act: fde ? "Open details" : "Open record", go: () => app.openRecord(f, { title: f.SubArtifact }) });
  }
  const crit = rows.length;
  findings.filter((f) => RANK[f.tier] >= 2).sort((a, b) => RANK[b.tier] - RANK[a.tier] || (a.t0 ?? Infinity) - (b.t0 ?? Infinity)).forEach((f) => rows.push({ pill: sevPill(f.tier), title: cleanText(f.line), line: [STAGES[f.stage]?.[2] && f.stage, f.accounts.slice(0, 2).join(", ")].filter(Boolean).join(" · "), act: "Open finding", go: () => app.go(`#/correlation/${encodeURIComponent(f.id)}`) }));
  return { rows, crit };
}

function criticalCard(app, { rows, crit }) {
  const SHOW = 5, list = rows.slice(0, SHOW);
  return [section(crit ? "Critical items" : "Top findings", crit ? `${fmtN(crit)} live or active` : `${fmtN(rows.length)} scored High`),
    el("div", { class: "card", style: "padding:12px" }, [...list.map((r) => el("button", { type: "button", class: "crit", onClick: r.go }, [el("span", {}, r.pill), el("span", { style: "min-width:0" }, [el("span", { class: "t-body w6", style: "display:block" }, r.title), r.line ? el("span", { class: "t-subhead c-3 oneline", style: "display:block;margin-top:2px" }, r.line) : null]), el("span", { class: "link t-subhead" }, [r.act, " ", icon("chevron", "chev-inline")])])),
      rows.length > SHOW ? el("div", { style: "padding:8px 8px 4px" }, el("button", { class: "btn ghost", onClick: () => app.go("#/critical") }, [`Show all ${fmtN(rows.length)}`, icon("chevron")])) : null])];
}

/** Stacked severity bars per day, drag to zoom, click a day for Story. */
function dayChart(app, findings, scanMs, tall) {
  const dated = findings.filter((f) => f.t0 != null);
  if (!dated.length) return null;
  const keys = dated.map((f) => dkey(f.t0)), scanKey = Number.isFinite(scanMs) ? dkey(scanMs) : null;
  const dn = (k) => Math.floor(Date.parse(k) / DAY), lo = Math.min(...keys.map(dn)), hi = Math.max(...keys.map(dn), scanKey ? dn(scanKey) : 0);
  const days = Array.from({ length: hi - lo + 1 }, (_, i) => ({ i, key: new Date((lo + i) * DAY).toISOString().slice(0, 10), low: 0, medium: 0, high: 0, critical: 0 }));
  dated.forEach((f) => { days[dn(dkey(f.t0)) - lo][f.tier]++; });
  const tot = (d) => d.low + d.medium + d.high + d.critical, N = days.length;
  const hasLow = dated.some((f) => f.tier === "low"), fmt = (k) => dlabel(k).slice(4, 10);
  let a = 0, b = N - 1, W = 1100, sx = null;
  const L = 32, B = 28, T = 10;
  const viz = vizCard({ title: "When the findings happened", sub: "",
    onZoom: (d) => zoom(d > 0 ? 0.5 : 2), onReset: () => { a = 0; b = N - 1; draw(); }, onExpand: () => draw(),
    legend: [el("span", {}, [el("i", { class: "fill-ioc" }), "Critical"]), el("span", {}, [el("i", { class: "fill-high" }), "High"]), el("span", {}, [el("i", { class: "fill-medium" }), "Medium"]), hasLow ? el("span", {}, [el("i", { class: "fill-low" }), "Low"]) : null, el("span", { class: "c-3" }, "Drag across days to zoom. Click a day to see it in Story.")] });
  const svg = sv("svg", { class: "chart", role: "group", "aria-label": "Findings per day, stacked by severity" });
  viz.body.appendChild(svg);
  const dayTip = (d) => ({ title: dlabel(d.key), rows: tot(d) ? ["critical", "high", "medium", "low"].filter((k) => d[k]).map((k) => [SEV_NAME[k], d[k], k]) : [["No findings", ""]], note: tot(d) ? "Click to open this day in Story" : null });
  function draw() {
    W = svg.clientWidth || W;
    const H = viz.isExpanded() ? 420 : tall ? 330 : 240, vis = days.slice(a, b + 1), mx = Math.max(4, ...vis.map(tot)), nice = mx <= 6 ? 2 : mx <= 12 ? 4 : Math.ceil(mx / 5 / 5) * 5, top = Math.ceil(mx / nice) * nice;
    const bw = (W - L) / vis.length, Y = (v) => T + (H - B - T) * (1 - v / top), P = [];
    for (let v = 0; v <= top; v += nice) P.push(sv("line", { class: "grid-line", x1: L, x2: W, y1: Y(v), y2: Y(v) }), sv("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, String(v)));
    const step = Math.max(1, Math.ceil(vis.length / Math.max(2, Math.floor((W - L) / 70))));
    vis.forEach((d, k) => {
      const w = Math.max(4, Math.min(34, bw - Math.min(4, bw * 0.2))), x = L + k * bw; let y = H - B;
      [["low", "var(--sev-low)"], ["medium", "var(--sev-medium)"], ["high", "var(--sev-high)"], ["critical", "var(--sev-critical)"]].forEach(([s, c]) => { if (!d[s]) return; const hh = (H - B - T) * d[s] / top; y -= hh; P.push(sv("rect", { class: "bar", x: x + (bw - w) / 2, y, width: w, height: hh, rx: Math.min(3, w / 3), fill: s === "critical" ? "url(#hatch)" : c, ...(s === "critical" ? { stroke: "var(--sev-critical)", "stroke-width": 1 } : {}) })); });
      P.push(sv("rect", { class: "hit daybar", "data-day": d.i, x, y: T, width: bw, height: H - B - T, fill: "transparent", tabindex: "0", role: "img", "aria-label": `${dlabel(d.key)}: ${tot(d)} findings` }));
      if (k % step === 0) P.push(sv("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle" }, fmt(d.key)));
    });
    const si = scanKey ? dn(scanKey) - lo : -1;
    if (si >= a && si <= b) { const sxp = L + (si - a + 1) * bw; P.push(sv("line", { x1: sxp - 0.5, x2: sxp - 0.5, y1: T, y2: H - B, stroke: "var(--tint)", "stroke-dasharray": "3 4", "stroke-width": 1.2 }), sv("text", { x: sxp - 8, y: T + 12, "text-anchor": "end", style: "fill:var(--tint-strong)" }, "Scan taken")); }
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const hatch = sv("defs", {}, sv("pattern", { id: "hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, [sv("rect", { width: 6, height: 6, fill: "color-mix(in srgb, var(--sev-critical) 40%, transparent)" }), sv("rect", { width: 3, height: 6, fill: "var(--sev-critical)" })]));
    svg.replaceChildren(hatch, ...P, sv("rect", { class: "sel-rect", id: "sel", height: H - B - T, y: T, width: 0, rx: 4 }));
    viz.setSub(`${fmt(days[a].key)} to ${fmt(days[b].key)}. ${fmtN(vis.reduce((s, d) => s + tot(d), 0))} findings in view.`);
    viz.tools.zin.disabled = b - a < 4; viz.tools.zout.disabled = viz.tools.reset.disabled = a === 0 && b === N - 1;
  }
  function zoom(f) { const c = (a + b) / 2, half = Math.max(2, Math.round((b - a + 1) * f / 2)); a = Math.max(0, Math.round(c - half)); b = Math.min(N - 1, Math.round(c + half) - 1 + (f > 1 ? 1 : 0)); if (f > 1 && b - a >= N - 2) { a = 0; b = N - 1; } draw(); }
  const idx = (e) => { const r = svg.getBoundingClientRect(), x = (e.clientX - r.left) / r.width * W, bw = (W - L) / (b - a + 1); return Math.max(a, Math.min(b, a + Math.floor((x - L) / bw))); };
  const toStory = (d) => tot(d) && app.go(`#/story/${d.key}`);
  svg.addEventListener("pointerdown", (e) => { sx = idx(e); svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", (e) => { if (sx == null) return; const i = idx(e), bw = (W - L) / (b - a + 1), s = svg.querySelector("#sel"); s.setAttribute("x", L + (Math.min(sx, i) - a) * bw); s.setAttribute("width", (Math.abs(i - sx) + 1) * bw); tip.hide(); });
  svg.addEventListener("pointerup", (e) => { if (sx == null) return; const i = idx(e), l0 = Math.min(sx, i), h0 = Math.max(sx, i); sx = null; if (h0 - l0 >= 1) { a = l0; b = h0; draw(); } else toStory(days[i]); });
  svg.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.dataset?.day != null) toStory(days[+e.target.dataset.day]); });
  tip.bind(svg, ".daybar", (t) => dayTip(days[+t.dataset.day]));
  const ro = new ResizeObserver(() => { if (svg.clientWidth && Math.abs(svg.clientWidth - W) > 2) draw(); });
  requestAnimationFrame(() => { draw(); ro.observe(svg); });
  return { node: viz.card, stop: () => ro.disconnect() };
}

export function mount(host, app) {
  const meta = app.meta, S = app.summary, stops = [];
  const elapsed = fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc);
  const items = typeof meta.ItemsProcessed === "number" ? meta.ItemsProcessed : null;
  const elev = app.footprint.filter((e) => e.Kind === "Elevation").length;
  const body = el("div", {});
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, el("h1", {}, "Dashboard")), el("div", { class: "flex gap2" }, [elev > 0 ? el("span", { class: "chip" }, [icon("key"), "Elevated scan"]) : null, el("span", { class: "chip" }, [icon("shield"), `${fmtN(app.shown.length)} module${app.shown.length === 1 ? "" : "s"} ran`])])]), body);

  // facts removed as system noise, read from the report's own footprint entry; absent means no figure is shown
  const noise = (() => { for (const e of app.footprint) { const m = e.ModuleId === "report" && /System-noise drop:\s*([\d,]+) fact/.exec(e.Detail ?? ""); if (m) return Number(m[1].replace(/,/g, "")); } return null; })();
  const kept = S.totalCollected, inReport = S.totalFacts, b = (n) => el("b", {}, fmtN(n));
  const foot = el("div", { class: "footline" }, [el("span", {}, [b(kept + (noise ?? 0)), " facts collected"]), noise ? el("span", {}, [b(noise), " system noise removed"]) : null, el("span", {}, [b(inReport), " in this report"]), items != null ? el("span", {}, [b(items), " items examined"]) : null, el("span", {}, [el("b", {}, elapsed), " scan time"]), el("span", {}, [b(app.shown.length), " modules"]), el("a", { class: "link", href: "#/integrity" }, "Open Scan integrity")]);

  // modules that ran incomplete or not at all are said first, never shown as clean runs
  const warn = app.shown.filter((m) => m.IncompleteReason);
  const warnCard = warn.length ? el("div", { class: "card", style: "margin-bottom:20px;box-shadow:0 0 0 1px var(--sev-medium) inset" }, [el("h3", { class: "t-headline" }, `${warn.length} module${warn.length === 1 ? "" : "s"} did not finish cleanly`), ...warn.map((m) => el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, [el("b", {}, `${m.DisplayName}${m.NotRun ? " (not run)" : " (incomplete)"}: `), m.IncompleteReason]))]) : null;

  if (app.isPhone) { body.append(...[warnCard, deviceCard(app), foot].filter(Boolean)); return {}; }
  body.append(el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the triage verdict.")));
  let dead = false;
  Promise.all([app.verdict(), app.allFacts()]).then(([vf, facts]) => {
    if (dead) return;
    // the count the Correlation page shows: every linked finding (posture included), unlinked signals excluded
    const linked = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01").length;
    const findings = buildStory(facts), crit = criticalRows(app, facts, findings);
    const { hero, order } = buildVerdict(app, vf, app.truncations, { critical: crit.crit, findings: linked, os: OS[meta.HostOs] });
    const fp = app.footprint.length ? footprintCard(app) : null, chart = dayChart(app, findings, Date.parse(meta.ScanStartUtc), !!fp);
    if (chart) stops.push(chart.stop);
    const pair = chart && fp ? el("div", { class: "dash-pair" }, [chart.node, fp]) : null;
    body.replaceChildren(...[warnCard, hero, order ? section("Order of work") : null, order, ...(crit.rows.length ? criticalCard(app, crit) : []), chart || fp ? section(chart ? "Over time" : "What the tool did") : null, pair ?? chart?.node ?? fp, foot].filter(Boolean));
  }).catch((e) => body.replaceChildren(el("div", { class: "card" }, [el("h3", {}, "The verdict could not be read"), el("p", { class: "t-subhead c-2" }, "The correlation island failed to decode, so there is no verdict to show, not even a clean one."), el("p", { class: "mono t-footnote c-3" }, String(e?.message ?? e))])));
  return { unmount() { dead = true; stops.forEach((s) => s()); } };
}
