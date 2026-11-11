// Data movement as a real flow: Sankey (default) or a draggable node graph. Files seen opened, by where they lived, which archives sit between, and where they reach.
import { el, fmtN } from "../../modules/dom.js";
import { buildFlow } from "../../modules/data-movement.js";
import { when } from "../../modules/insight-kit.js";
import { sheet, tip, vizTools } from "../shell/kit.js";
import { sv, icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { card, chipRow, seg, kvRows, preBox, empty } from "../shell/ui.js";
import { viewport, dragNode } from "./viewport.js";

const COL = { src: "var(--cat-1)", arch: "var(--cat-2)", exit: "var(--cat-3)", usb: "var(--cat-4)", cloud: "var(--cat-5)" };
const short = (s) => String(s ?? "").replace(/ \(serial.*/, "");

function model(D, g) {
  const srcs = D.sources.filter((x) => g.folder === "all" || x.name === g.folder).map((x) => ({ id: `s:${x.name}`, type: "src", label: x.name, v: x.files, raw: x, col: COL.src }));
  const archs = Object.entries(D.archBy).filter(([k]) => g.folder === "all" || k === g.folder).map(([k, n]) => ({ id: `a:${k}`, type: "arch", label: `Archives in ${k}`, v: n, folder: k, col: COL.arch, raw: { files: D.arch.filter((a) => a.folder === k).map((a) => a.t) } }));
  const ex = D.exits.filter((e) => e.files >= +g.min && (g.exit === "all" || (g.exit === "usb" ? e.usb.length > 0 : g.exit === "fixed" ? e.usb.length === 0 : false)));
  const exits = ex.map((e) => ({ id: `e:${e.drive}${e.ser}`, type: "exit", label: `${e.drive} ${e.vol || "unnamed volume"}`, sub: e.usb.length ? short(e.usb[0].dev) : "no matching USB history", v: e.files, col: COL.exit, raw: e }));
  if ((g.exit === "all" || g.exit === "cloud") && D.onedrive) exits.push({ id: "c:cloud", type: "cloud", label: "Cloud-sync folder", sub: "account not shown here", v: D.onedrive, col: COL.cloud, raw: { cloud: D.cloud } });
  const edges = [];
  archs.forEach((a) => { const sn = srcs.find((s) => s.label === a.folder); if (sn) edges.push({ a: sn.id, b: a.id, v: a.v, rec: true, tip: { title: `${a.v} archive${a.v === 1 ? "" : "s"} seen in ${a.folder}`, rows: [["Recorded", "the user opened these archives"]] } }); });
  if (g.gap) archs.forEach((a) => exits.forEach((e) => edges.push({ a: a.id, b: e.id, v: 0, rec: false, tip: { title: `Not recorded: ${a.label} to ${e.label}`, rows: [], note: "No copy from these archives to this place was recorded. The dashed link only marks where one could land." } })));
  return { srcs, archs, exits, edges };
}
const nodeTip = (n) => ({ title: n.label, rows: [...(n.sub ? [[n.sub, ""]] : []), [n.type === "arch" ? "Archives" : "Files seen opened", fmtN(n.v)]], note: "Click for the details" });
function nodeSheet(n) {
  if (n.type === "src") sheet.open({ title: n.label, sub: "Your folder", body: [kvRows([["Files seen opened", n.v]]), preBox(n.raw.ex)] });
  else if (n.type === "arch") sheet.open({ title: n.label, sub: "Archives", body: [kvRows([["Archives seen", n.v]]), preBox(n.raw.files), el("p", { class: "t-subhead c-3" }, "These are archives the user opened. Their contents were not read.")] });
  else if (n.type === "exit") { const e = n.raw; sheet.open({ title: n.label, sub: "Volume", body: [kvRows([["Drive", e.drive], ["Volume name", e.vol], ["Serial", e.ser], ["Files seen opened from it", e.files], ["Last access", e.last ? when(e.last) : "no time recorded"]]), e.usb.length ? el("h4", {}, "USB devices with this volume name") : null, e.usb.length ? preBox(e.usb.map((u) => `${short(u.dev)}${u.serial ? ` (${u.serial})` : ""}`)) : el("p", { class: "t-subhead c-3" }, "No USB history names this volume."), el("h4", {}, "Examples"), preBox(e.ex)] }); }
  else if (n.type === "usb") sheet.open({ title: n.label, sub: "USB device", body: [kvRows([["Device", n.raw.dev], ["Serial", n.raw.serial]])] });
  else sheet.open({ title: n.label, sub: "Cloud folder", body: [kvRows([["Files seen opened inside it", n.v]]), ...n.raw.cloud.map((c) => kvRows([["App", c.app ?? c.provider], ["Where", c.path ?? c.cloud_root]]))] });
}

const TOP = 30, sankeyColH = (M) => Math.min(480, Math.max(150, Math.max(M.srcs.length, M.archs.length, M.exits.length) * 46));
function sankey(M, vp) {
  const COLH = sankeyColH(M), X = [40, 560, M.archs.length ? 1080 : 780], NW = 16, kids = [];
  [[M.srcs.length, "YOUR FOLDERS", X[0]], [M.archs.length, "ARCHIVES", X[1]], [M.exits.length, "EXITS: VOLUMES AND CLOUD", X[2] - 210]].filter(([n]) => n).forEach(([, t, x]) => kids.push(sv("text", { x, y: 16, style: "letter-spacing:.5px;font-size:11px" }, t)));
  const lay = (nodes, minH) => { const tot = nodes.reduce((a, n) => a + Math.max(n.v, 1), 0), gap = 14, avail = COLH - gap * Math.max(0, nodes.length - 1); let y = TOP; nodes.forEach((n) => { n.h = Math.max(minH, (Math.max(n.v, 1) / tot) * avail); n.y = y; y += n.h + gap; }); };
  lay(M.srcs, 22); lay(M.archs, 40); lay(M.exits, 22);
  M.srcs.forEach((n) => { n.x = X[0]; }); M.archs.forEach((n) => { n.x = X[1]; }); M.exits.forEach((n) => { n.x = X[2] - NW; });
  const all = [...M.srcs, ...M.archs, ...M.exits], by = Object.fromEntries(all.map((n) => [n.id, n])), outc = {}, inc = {};
  M.edges.forEach((e, i) => {
    const a = by[e.a], b = by[e.b]; let t0, t1;
    if (e.rec) { t0 = Math.min(a.h, Math.max(6, (e.v / Math.max(a.v, 1)) * a.h * 3)); t1 = Math.min(b.h, Math.max(6, b.h)); }
    else { const kn = M.edges.filter((x) => x.a === e.a && !x.rec).length; t0 = Math.max(4, Math.min(a.h / kn, 18)); t1 = Math.min(b.h, 10); }
    const y0 = a.y + (outc[a.id] ?? 0), y1 = b.y + (inc[b.id] ?? 0); outc[a.id] = (outc[a.id] ?? 0) + t0; inc[b.id] = (inc[b.id] ?? 0) + t1;
    const x0 = a.x + NW, x1 = b.x, mx = (x0 + x1) / 2;
    kids.push(sv("path", { d: `M${x0} ${y0}C${mx} ${y0} ${mx} ${y1} ${x1} ${y1}L${x1} ${y1 + t1}C${mx} ${y1 + t1} ${mx} ${y0 + t0} ${x0} ${y0 + t0}Z`, fill: e.rec ? COL.arch : "none", "fill-opacity": ".35", stroke: e.rec ? "none" : "var(--label-3)", "stroke-dasharray": e.rec ? null : "5 4", "data-edge": i, tabindex: "0" }));
    if (!e.rec) kids.push(sv("text", { x: mx, y: (y0 + y1) / 2 + 3, "text-anchor": "middle", style: "font-size:10px;pointer-events:none" }, "not recorded"));
  });
  all.forEach((n) => {
    const left = n.type === "exit" || n.type === "cloud", tx = left ? n.x - 8 : n.x + NW + 8, anc = left ? "end" : "start";
    kids.push(sv("g", { "data-n": n.id, tabindex: "0", role: "button", style: "cursor:pointer", "aria-label": `${n.label}, ${n.v}` }, [sv("rect", { x: n.x, y: n.y, width: NW, height: n.h, rx: 3, fill: n.col }),
      sv("text", { x: tx, y: n.y + n.h / 2 + (n.sub ? -2 : 4), "text-anchor": anc, style: "fill:var(--label-1);font-size:12px;font-weight:560" }, `${cleanText(n.label)} · ${fmtN(n.v)}`),
      n.sub ? sv("text", { x: tx, y: n.y + n.h / 2 + 13, "text-anchor": anc, style: "font-size:11px" }, cleanText(n.sub).slice(0, 44)) : null]));
  });
  vp.root.replaceChildren(...kids);
  return all;
}

function graph(M, vp, pos) {
  const usbN = [];
  M.exits.forEach((e) => { if (e.raw?.usb?.length) { const u = e.raw.usb[0]; usbN.push({ id: `u:${u.serial}`, type: "usb", label: short(u.dev).split(" ").slice(0, 3).join(" "), v: 1, col: COL.usb, raw: u, link: e.id }); } });
  const nodes = [...M.srcs, ...M.archs, ...M.exits, ...usbN], cols = { src: 110, arch: 420, exit: 760, cloud: 760, usb: 1060 }, cnt = {};
  nodes.forEach((n) => { if (!pos[n.id]) { const k = (cnt[n.type] = (cnt[n.type] ?? 0) + 1); pos[n.id] = { x: cols[n.type], y: 70 + (k - 1) * (n.type === "src" ? 110 : n.type === "arch" ? 100 : 78) }; } });
  const edges = [...M.edges, ...usbN.map((u) => ({ a: u.link, b: u.id, rec: true, v: 1, tip: { title: "Joined by volume name", rows: [], note: "The USB history names the same volume." } }))];
  const by = Object.fromEntries(nodes.map((n) => [n.id, n])), R = (n) => (n.type === "arch" ? Math.max(18, 10 + n.v * 2) : Math.max(14, Math.min(46, 8 + Math.sqrt(n.v) * 3.2)));
  const kids = [], lines = edges.filter((e) => by[e.a] && by[e.b]).map((e, i) => { const l = sv("line", { stroke: "var(--label-3)", "stroke-width": e.rec ? 2 : 1.2, "stroke-dasharray": e.rec ? null : "5 4", opacity: e.rec ? ".8" : ".55", "data-edge": M.edges.indexOf(e) >= 0 ? M.edges.indexOf(e) : null }); kids.push(l); return { e, l, i }; });
  const upd = () => lines.forEach(({ e, l }) => { const a = pos[e.a], b = pos[e.b]; l.setAttribute("x1", a.x); l.setAttribute("y1", a.y); l.setAttribute("x2", b.x); l.setAttribute("y2", b.y); });
  [["YOUR FOLDERS", 110], ["ARCHIVES", 420], ["EXITS", 760], ["USB DEVICE", 1060]].forEach(([t, x]) => kids.push(sv("text", { x, y: 22, "text-anchor": "middle", style: "font-size:11px;letter-spacing:.5px" }, t)));
  nodes.forEach((n) => {
    const c = sv("circle", { r: R(n), fill: n.col, "fill-opacity": ".28", stroke: n.col, "stroke-width": 2 }), label = sv("text", { "text-anchor": "middle", style: "pointer-events:none;fill:var(--label-1);font-size:12px;font-weight:560" }, `${cleanText(n.label)}${n.type === "usb" ? "" : ` · ${fmtN(n.v)}`}`);
    const g = sv("g", { "data-n": n.id, tabindex: "0", role: "button", style: "cursor:grab" }, [c, label]);
    const place = () => { const p = pos[n.id]; c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); label.setAttribute("x", p.x); label.setAttribute("y", p.y + R(n) + 15); upd(); };
    dragNode(g, vp, () => pos[n.id], (x, y) => { pos[n.id] = { x, y }; place(); }, () => nodeSheet(n));
    kids.push(g); place();
  });
  vp.root.replaceChildren(...kids);
  return nodes;
}

/** The data-movement card. Returns null when the scan holds no opened-file records. */
export function flowCard(app, facts) {
  const D = buildFlow(facts);
  if (!D.sources.length && !D.exits.length) return null;
  const g = { folder: "all", exit: "all", min: "0", gap: false }, pos = {};
  let mode = "sankey", vp = null, nodes = new Map(), M = null, expanded = false;
  const hasExit = D.exits.length > 0 || D.onedrive > 0;
  const line = (st) => el("i", { style: `background:transparent;border-top:2px ${st} var(--label-3);height:0;border-radius:0` });
  const legendItems = (M) => [[M.srcs.length, "src", "Your folders"], [M.archs.length, "arch", "Archives"], [M.exits.some((e) => e.type === "exit"), "exit", "Exits (volumes)"], [M.exits.some((e) => e.type === "cloud"), "cloud", "Cloud"]].filter(([n]) => n).map(([, k, t]) => el("span", {}, [el("i", { style: `background:${COL[k]}` }), t]))
    .concat(M.edges.some((e) => e.rec) ? [el("span", {}, [line("solid"), "Recorded"])] : [], M.edges.some((e) => !e.rec) ? [el("span", {}, [line("dashed"), "Not recorded"])] : [], el("span", { class: "c-3" }, "Drag to pan, Ctrl or Cmd with the wheel to zoom."));
  const body = el("div", {}), legend = el("div", { class: "legend", style: "margin-top:12px" });
  function draw() {
    M = model(D, g);
    if (!M.srcs.length && !M.exits.length) return body.replaceChildren(empty("Nothing matches these filters."));
    vp = viewport(1180, mode === "sankey" ? TOP + sankeyColH(M) + 30 : 560);
    legend.replaceChildren(...legendItems(M));
    nodes = new Map((mode === "sankey" ? sankey(M, vp) : graph(M, vp, pos)).map((n) => [n.id, n]));
    vp.svg.setAttribute("aria-label", mode === "sankey" ? "Data movement flow, left to right" : "Data movement node graph");
    if (mode === "sankey") vp.svg.addEventListener("click", (e) => { const n = nodes.get(e.target.closest("[data-n]")?.dataset.n); if (n) nodeSheet(n); });
    body.replaceChildren(vp.svg);
  }
  tip.bind(body, "[data-n],[data-edge]", (t) => { if (t.dataset.n) return nodeTip(nodes.get(t.dataset.n)); const e = M.edges[+t.dataset.edge]; return e?.tip; });
  const tools = vizTools({ zin: () => vp?.zoom(1.3), zout: () => vp?.zoom(1 / 1.3), reset: () => { Object.keys(pos).forEach((k) => delete pos[k]); draw(); },
    expand: () => { expanded = !expanded; c.classList.toggle("viz-expanded", expanded); } });
  const controls = el("div", { class: "filters flow-filters", style: "margin:0 0 16px", hidden: "" }, [
    chipRow([["all", "All folders"], ...D.sources.map((x) => [x.name, x.name])], () => g.folder, (v) => { g.folder = v; draw(); }),
    hasExit ? chipRow([["all", "All exits"], ["usb", "USB match"], ["fixed", "No USB match"], ["cloud", "Cloud"]], () => g.exit, (v) => { g.exit = v; draw(); }) : null,
    hasExit ? chipRow([["0", "Any size"], ["5", "5+ files"], ["20", "20+ files"]], () => g.min, (v) => { g.min = v; draw(); }) : null,
    hasExit && D.arch.length ? chipRow([["hide", "Hide unrecorded links"], ["show", "Show unrecorded links"]], () => (g.gap ? "show" : "hide"), (v) => { g.gap = v === "show"; draw(); }) : null].filter(Boolean));
  const fbtn = el("button", { type: "button", class: "btn ghost", "aria-expanded": "false", onClick: () => { controls.hidden = !controls.hidden; fbtn.setAttribute("aria-expanded", String(!controls.hidden)); } }, [icon("filter"), "Filters"]);
  const info = D.rules.length ? el("span", { class: "info-i", tabindex: "0", role: "img", title: D.rules.join(" · "), "aria-label": `Checks run: ${D.rules.join(" · ")}` }, icon("info")) : null;
  const c = card("Data movement", `${fmtN(D.total)} opened-file records.`, el("div", {}, [hasExit ? null : el("p", { class: "t-subhead c-2 flow-none" }, "No file left these folders by USB, archive or cloud in the records."), controls, body, legend]),
    el("div", { class: "flex gap2" }, [info, fbtn, seg([["sankey", "Flow"], ["graph", "Node graph"]], () => mode, (v) => { mode = v; draw(); }), tools.node]));
  draw();
  return c;
}
