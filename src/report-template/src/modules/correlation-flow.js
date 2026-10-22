import { add, hover, showTip, SEV_VAR, TIER_LABEL, reducedMotion, leaf, fullWhen, shortWhen } from "./correlation-ui.js";

// Flow tab: module → record → the chain of items the records connect, for the selected finding (ported from demo v3).

/** One stroke icon per item kind, on a 24-unit grid. */
export const ICON_PATHS = {
  website: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18Z M3 12h18 M12 3c3.2 3.6 3.2 14.4 0 18 M12 3c-3.2 3.6-3.2 14.4 0 18",
  file: "M7 3h7l5 5v13H7Z M14 3v5h5 M10 13h6 M10 17h6",
  program: "M3 5h18v14H3Z M3 9h18 M8 13l3 2-3 2",
  registry: "M8 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8Z M11 12l8-8 M16 7l3 3 M14 9l2 2",
  endpoint: "M4 5h16v5H4Z M4 14h16v5H4Z M8 7.5h.01 M8 16.5h.01 M12 10v4",
  account: "M12 12a4 4 0 1 0 0-8a4 4 0 1 0 0 8Z M4 21c0-4 3.6-6 8-6s8 2 8 6",
  container: "M6 11h12v10H6Z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2",
  device: "M9 2h6v6H9Z M7 8h10v8a5 5 0 0 1-10 0Z M12 21v1",
  log: "M5 3h14v18H5Z M8 8h8 M8 12h8 M8 16h5",
};
const KIND_NAME = { website: "Website", file: "File", program: "Program", registry: "Registry key", endpoint: "Network address", account: "Account", container: "Encrypted container", device: "Removable device", log: "Event log" };
const KEY_NAME = { Path: "file", Sha1: "hash", Vol: "volume", Endpoint: "address", Pid: "process", Sid: "account", Name: "name", Group: "group", Actor: "actor", Parent: "parent program", Target: "target", NameSize: "name and size", Account: "account" };

/** What kind of thing a step's item is, read from the item text and its source. */
export function kindOf(s) {
  const item = String(s.item ?? ""), sub = String(s.sub_artifact ?? "");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(item)) return "website";
  if (/^\[?[0-9a-f:.]+\]?:\d+$/i.test(item) || /^\d{1,3}(\.\d{1,3}){3}$/.test(item)) return "endpoint";
  if (/^(HKLM|HKCU|HKU|HKEY_)|\\CurrentVersion\\Run/i.test(item)) return "registry";
  if (/\.(hc|tc|vc|vhdx?|dmg|sparsebundle)$/i.test(item)) return "container";
  if (/usb|removable|device/i.test(sub)) return "device";
  if (/\.(exe|dll|bat|cmd|ps1|vbs|scr|com|msi|jar|sh|py|app)\b/i.test(item)) return "program";
  if (/log clear|cleared/i.test(`${s.step} ${sub}`)) return "log";
  if (!/[\\/]/.test(item) && (/^(Sid|Name|Account)$/.test(s.join_key ?? "") || /account|logon|sign/i.test(sub))) return "account";
  return "file";
}

const nodeId = (s) => (s.item && s.item !== "-" && s.item !== "(item not recorded)" ? s.item : s.join_value || s.step);

function verbOf(s) {
  const key = KEY_NAME[s.join_key] ?? (s.join_key ? String(s.join_key).toLowerCase() : "value");
  switch (s.link_type) {
    case "identity": return `same ${key}`;
    case "record": return "named in record";
    case "value": return `shared ${key}`;
    case "sidebyside": return "same account, close in time";
    default: return "then";
  }
}

/** Adds `chain` (distinct items in step order) to a finding and `node` to each step. */
export function buildChain(f) {
  const idx = new Map();
  f.chain = [];
  f.steps.forEach((s) => {
    const id = nodeId(s);
    if (!idx.has(id)) { idx.set(id, f.chain.length); f.chain.push({ id, kind: kindOf(s), verb: verbOf(s) }); }
    s.node = idx.get(id);
    s.dashed = s.link_type === "value" || s.link_type === "sidebyside";
  });
}

/** Everything the findings say about one item, for hover details. */
export function itemRows(findings, id) {
  let kind = null, first = null;
  const subs = new Set(), names = new Set();
  findings.forEach((f) => f.steps.forEach((s) => {
    if (f.chain[s.node]?.id !== id) return;
    kind ??= f.chain[s.node].kind;
    subs.add(s.sub_artifact);
    names.add(f.shortName);
    if (s.ms != null && (first == null || s.ms < first)) first = s.ms;
  }));
  return [["Item", id], ["Type", KIND_NAME[kind] ?? "Item"], ["First seen", first == null ? "undated" : shortWhen(first)], ["Records", [...subs].join(", ")], ["In findings", [...names].join(", ")]];
}

export function stepRows(f, s, quiet) {
  return [
    ["When", s.act_utc ? fullWhen(s.act_utc) : "no time recorded (live or undated record)"],
    ["Severity", TIER_LABEL[f.tier]],
    ["Item", s.item],
    ["Process", s.process],
    ["Launched by", s.parent],
    ["Account", s.account],
    ["Records", s.record_count > 1 ? `${s.record_count} merged into this step` : null],
    ["Hour", quiet ? "unusual for this machine (a quiet hour)" : null],
    ["Source", `${s.module} › ${s.sub_artifact}`],
    ["Link", s.link_type ? `${verbOf(s)}${s.dashed ? " (matched on a shared value, not an identifier)" : ""}` : "first step"],
    ["Finding", f.title],
  ];
}

const NS = "http://www.w3.org/2000/svg";
let pathSeq = 0;
/** Small chevrons that travel along a path; skipped under reduced motion. */
function chevrons(svg, d, n, speed, size = 1) {
  if (reducedMotion()) return;
  const id = `cor-mp${pathSeq++}`;
  const p = add(svg, "path", { id, d, fill: "none", stroke: "none" });
  const len = typeof p.getTotalLength === "function" ? p.getTotalLength() : 100;
  const dur = Math.max(1.2, len / speed);
  for (let k = 0; k < n; k++) {
    const c = add(svg, "path", { d: `M${-2.5 * size} ${-3.5 * size}L${1.5 * size} 0L${-2.5 * size} ${3.5 * size}`, fill: "none", stroke: "var(--color-glow-blue-lighter)", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round", class: "no-print" });
    const a = add(c, "animateMotion", { dur: `${dur}s`, repeatCount: "indefinite", rotate: "auto", begin: `${(-k * dur) / n}s` });
    const mp = document.createElementNS(NS, "mpath");
    mp.setAttribute("href", `#${id}`);
    a.appendChild(mp);
  }
}

function icon(p, kind, cx, cy, col, size = 16) {
  add(p, "path", { d: ICON_PATHS[kind] ?? ICON_PATHS.file, transform: `translate(${cx - size / 2} ${cy - size / 2}) scale(${size / 24})`, fill: "none", stroke: col, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", "pointer-events": "none", "vector-effect": "non-scaling-stroke" });
}

const clip = (t, n) => (t.length > n ? `${t.slice(0, n - 1)}…` : t);

/** Draws the selected finding into `svg`. `ctx`: findings, moduleName(id), stepOn(s), isQuiet(s), openStep(f, s), focusStep(fi, k). */
export function renderFlow(svg, W, f, fi, ctx, minH = 440) {
  W = Math.max(W, 400 + (f.chain.length - 1) * 120 + 70); // long chains widen the drawing (the card scrolls) rather than overlap labels
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  const n = f.steps.length, sp = 56, H = Math.max(minH, n * sp + 110);
  svg.dataset.w = W; // the caller scales width/height for zoom against this viewBox
  svg.dataset.h = H;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("width", W);
  svg.setAttribute("height", H);
  svg.setAttribute("font-family", "IBM Plex Sans");
  const col = SEV_VAR[f.tier], r = 18, recX = 150, recW = 190, x0 = recX + recW + 60;
  [["MODULE", 16], ["RECORD", recX], ["HOW IT CONNECTS", x0 - 20]].forEach(([t, x]) => add(svg, "text", { x, y: 28, fill: "var(--color-text-muted)", "font-size": 10, "letter-spacing": 1 }, t));
  const Y = H / 2 + 6, recY = f.steps.map((_, i) => Y - ((n - 1) * sp) / 2 + i * sp);
  for (let i = 0; i < n;) {
    let j = i;
    while (j + 1 < n && f.steps[j + 1].module === f.steps[i].module) j++;
    add(svg, "rect", { x: 16, y: recY[i] - 16, width: 116, height: recY[j] - recY[i] + 32, rx: 7, fill: "var(--color-bg-tertiary)", "fill-opacity": 0.35, stroke: "var(--color-border-rest)" });
    add(svg, "text", { x: 26, y: (recY[i] + recY[j]) / 2 + 4, fill: "var(--color-text-primary)", "font-size": 12 }, clip(ctx.moduleName(f.steps[i].module), 15));
    i = j + 1;
  }
  const k = f.chain.length, x1 = W - 70;
  const X = f.chain.map((_, i) => (k === 1 ? (x0 + x1) / 2 : x0 + (i * (x1 - x0)) / (k - 1)));
  const labelMax = k === 1 ? 40 : Math.max(8, Math.floor(((x1 - x0) / (k - 1)) * 2 / 7));
  f.steps.forEach((s, i) => {
    const y = recY[i], dash = s.dashed ? "4 3" : null, on = ctx.stepOn(s), g = add(svg, "g", { opacity: on ? 1 : 0.25, "data-k": i });
    add(g, "path", { d: `M132 ${y}L${recX} ${y}`, stroke: "var(--color-accent-cyan)", "stroke-opacity": 0.55, "stroke-width": 1.5 });
    add(g, "rect", { x: recX, y: y - 15, width: recW, height: 30, rx: 7, fill: "var(--color-bg-surface)", stroke: "var(--color-glow-blue)", "stroke-opacity": 0.6, "stroke-dasharray": dash });
    const t = add(g, "text", { x: recX + 10, y: y + 4.5, fill: "var(--color-text-primary)", "font-size": 12.5 });
    add(t, "tspan", { fill: "var(--color-glow-blue-light)" }, `${i + 1}  `);
    add(t, "tspan", {}, clip(s.sub_artifact, 22));
    if (ctx.isQuiet(s)) add(g, "circle", { cx: recX + recW - 10, cy: y, r: 4, fill: "none", stroke: SEV_VAR.medium, "stroke-width": 1.4, "stroke-dasharray": "2 2" });
    if (!on) add(svg, "text", { x: recX, y: y + 26, fill: "var(--color-text-muted)", "font-size": 10 }, "outside the filter");
    const hit = add(svg, "rect", { x: recX, y: y - 15, width: recW, height: 30, fill: "transparent", tabindex: "0", role: "button", "aria-label": `Step ${i + 1}: ${s.step}. Open record` });
    hover(hit, (e) => showTip(e, `${i + 1}. ${s.step}`, stepRows(f, s, ctx.isQuiet(s))));
    hit.addEventListener("click", () => ctx.openStep(f, s));
    hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.openStep(f, s); } });
    hit.addEventListener("mouseenter", () => ctx.focusStep(fi, i));
    hit.addEventListener("mouseleave", () => ctx.focusStep(null));
    const x = X[s.node], level = Math.abs(y - Y) < 6, ey = level ? Y : y < Y ? Y - r - 2 : Y + r + 2, ex = level ? x - r - 2 : x;
    const d = `M${recX + recW} ${y}C${(recX + recW + ex) / 2} ${y},${ex} ${y},${ex} ${ey}`;
    add(g, "path", { d, fill: "none", stroke: "var(--color-glow-blue)", "stroke-opacity": 0.45, "stroke-width": 1.3, "stroke-dasharray": dash });
    if (on) chevrons(g, d, 1, 60, 0.85);
  });
  const sg = add(svg, "g", { class: "cor-segs" });
  for (let i = 0; i < k - 1; i++) {
    const d = `M${X[i] + r + 5} ${Y}L${X[i + 1] - r - 5} ${Y}`;
    add(sg, "path", { d, stroke: "var(--color-glow-blue)", "stroke-width": 9, "stroke-opacity": 0.16, "stroke-linecap": "round" });
    add(sg, "path", { d, stroke: "var(--color-glow-blue-light)", "stroke-width": 2, "stroke-dasharray": f.steps.find((s) => s.node === i + 1)?.dashed ? "5 4" : null });
    add(sg, "text", { x: (X[i] + X[i + 1]) / 2, y: Y - 8, fill: "var(--color-text-secondary)", "font-size": 10.5, "text-anchor": "middle" }, clip(f.chain[i + 1].verb, labelMax + 4));
    chevrons(sg, d, 2, 26);
  }
  X.forEach((x, i) => {
    const ng = add(svg, "g", { "data-n": i });
    add(ng, "circle", { cx: x, cy: Y, r, fill: "none", stroke: col, "stroke-width": 2, class: "cor-pulse" });
    add(ng, "circle", { cx: x, cy: Y, r: r + 6, fill: col, opacity: 0.08 });
    add(ng, "circle", { cx: x, cy: Y, r, fill: "var(--color-bg-base)", stroke: col, "stroke-width": 2.4 });
    icon(ng, f.chain[i].kind, x, Y, col, 17);
    hover(add(ng, "circle", { cx: x, cy: Y, r: r + 4, fill: "transparent" }), (e) => showTip(e, leaf(f.chain[i].id), itemRows(ctx.findings, f.chain[i].id), col));
    add(ng, "text", { x, y: i % 2 ? Y + r + 22 : Y - r - 26, fill: "var(--color-text-primary)", "text-anchor": "middle", "font-size": 11, "font-family": "IBM Plex Mono" }, clip(leaf(f.chain[i].id), labelMax));
  });
}

/** Natural size of the one-row flow for a finding (what renderFlow draws at zoom 1, before any card width). */
export const flowSize = (f) => ({ w: 400 + Math.max(1, f.chain.length - 1) * 120 + 70, h: Math.max(360, f.steps.length * 56 + 110) });

