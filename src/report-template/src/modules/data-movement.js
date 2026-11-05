// Data movement: where opened files lived, which archives sit between, and which volumes or clouds they reach.
// Sankey by default, node graph behind the segmented toggle; same model, same colours. Recorded links are solid, unrecorded ones dashed and labelled.
import { h, sv, tip, Card } from "./phone-viz-kit.js";
import { parseRules } from "./correlation-summary.js";
import { SER, ms, when, none, kv, dlab, drawer, pre, segTool, plural, base } from "./insight-kit.js";

const COL = { src: SER[0], arch: SER[1], exit: SER[2], usb: SER[3], cloud: SER[4] };
const ARCH = /\.(zip|7z|rar|tar|gz|tgz)$/i;
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
const short = (s) => String(s ?? "").replace(/ \(serial.*/, "");

export function buildFlow(facts) {
  const links = [], seen = new Set();
  for (const f of facts) {
    if (!/LNK|Jump ?List|^Recent Files \(XBEL\)$|^Recent Items \(MRU\)$/i.test(f.SubArtifact)) continue;
    const F = f.Fields ?? {}, t = F.target_path ?? F.path ?? (F.href ? safeDecode(String(F.href).replace(/^file:\/\//, "")) : null);
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    links.push({ t, vol: F.volume_label, ser: F.volume_serial_number, at: ms(F.accessed_utc) });
  }
  const usb = facts.filter((f) => f.SubArtifact === "USB Device History").map((f) => ({ dev: f.Fields?.physical_device || f.Fields?.device_name || f.Fields?.volume_name, serial: f.Fields?.serial_number, vol: f.Fields?.volume_name })).filter((u) => u.dev);
  const src = new Map(), arch = [], exits = new Map();
  for (const l of links) {
    const um = /^(?:[A-Za-z]:[\\/]Users|\/Users|\/home)[\\/][^\\/]+[\\/]([^\\/]+)[\\/]/i.exec(l.t);
    if (um) {
      const folder = ["Downloads", "Documents", "Desktop"].includes(um[1]) ? um[1] : "Other user folders";
      const s = src.get(folder) ?? src.set(folder, { name: folder, files: 0, ex: [] }).get(folder);
      s.files++; if (s.ex.length < 5) s.ex.push(l.t);
      if (ARCH.test(l.t)) arch.push({ ...l, folder });
    }
    const dm = /^([D-Za-z]):[\\/]/.exec(l.t), nx = /^\/(?:Volumes|mnt|media\/[^/]+|run\/media\/[^/]+)\/([^/]+)\//.exec(l.t);
    if ((dm && dm[1].toUpperCase() !== "C") || (nx && nx[1] !== "Macintosh HD")) {
      const drive = dm ? `${dm[1].toUpperCase()}:` : nx[1], vol = dm ? l.vol : nx[1];
      const k = `${drive}|${l.ser}`, e = exits.get(k) ?? exits.set(k, { drive, vol, ser: l.ser, files: 0, ex: [], last: null }).get(k);
      e.files++; if (e.ex.length < 4) e.ex.push(l.t); if (l.at && l.at > (e.last ?? 0)) e.last = l.at;
    }
  }
  const exitList = [...exits.values()].map((e) => ({ ...e, usb: usb.filter((u) => u.vol && e.vol && u.vol === e.vol) }));
  const archBy = {}; arch.forEach((a) => { archBy[a.folder] = (archBy[a.folder] ?? 0) + 1; });
  const cloud = facts.filter((f) => f.SubArtifact === "Cloud-Sync" && f.Fields?.record_type === "installed item").map((f) => f.Fields);
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  const rules = parseRules(cov).filter((r) => /USBOUT|USBRUN|ARCHIVESTAGE/.test(r.rule_id ?? "")).map((r) => `${r.rule_id}: ${String(r.status ?? "").split(";")[0]}`);
  return { sources: [...src.values()], arch, archBy, exits: exitList, onedrive: links.filter((l) => /[\\/](OneDrive|Dropbox|Google Drive|iCloud Drive|CloudStorage)[\\/]/i.test(l.t)).length, cloud, usb, rules, total: links.length };
}

function model(D, F) {
  const g = F.g;
  const srcs = D.sources.filter((x) => g.folder === "all" || x.name === g.folder).map((x) => ({ id: `s:${x.name}`, type: "src", label: x.name, v: x.files, raw: x, col: COL.src }));
  const archs = Object.entries(D.archBy).filter(([k]) => g.folder === "all" || k === g.folder).map(([k, n]) => ({ id: `a:${k}`, type: "arch", label: `Archives in ${k}`, v: n, folder: k, col: COL.arch, raw: { files: D.arch.filter((a) => a.folder === k).map((a) => a.t) } }));
  const ex = D.exits.filter((e) => e.files >= +g.min && (g.exit === "all" || (g.exit === "usb" ? e.usb.length > 0 : g.exit === "fixed" ? e.usb.length === 0 : false)));
  const exits = ex.map((e) => ({ id: `e:${e.drive}${e.ser}`, type: "exit", label: `${e.drive} ${e.vol || "unnamed volume"}`, sub: e.usb.length ? short(e.usb[0].dev) : "no matching USB history", v: e.files, col: COL.exit, raw: e }));
  if ((g.exit === "all" || g.exit === "cloud") && D.onedrive) exits.push({ id: "c:cloud", type: "cloud", label: "Cloud-sync folder", sub: "account not shown here", v: D.onedrive, col: COL.cloud, raw: { cloud: D.cloud } });
  const edges = [];
  archs.forEach((a) => { const sn = srcs.find((s) => s.label === a.folder); if (sn) edges.push({ a: sn.id, b: a.id, v: a.v, rec: true, tip: [`${plural(a.v, "archive")} seen in ${a.folder}`, [["Recorded", "yes: the user opened these archives"]]] }); });
  if (g.gap === "show") archs.forEach((a) => exits.forEach((e) => edges.push({ a: a.id, b: e.id, v: 0, rec: false, tip: [`Not recorded: ${a.label} to ${e.label}`, [["", "No copy from these archives to this place was recorded. The dashed link only marks where a copy would land."], ...D.rules.map((r) => ["Check", r])]] })));
  return { srcs, archs, exits, edges };
}
const nodeTip = (n) => [n.label, [...(n.sub ? [["", n.sub]] : []), [n.type === "arch" ? "Archives" : "Files seen opened", String(n.v)], ["", "Click for the details"]]];
function nodeDrawer(n) {
  if (n.type === "src") drawer("Your folders", n.label, [kv([["Files seen opened", n.v]]), dlab("Examples"), pre(n.raw.ex)]);
  else if (n.type === "arch") drawer("Archives", n.label, [kv([["Archives seen", n.v]]), pre(n.raw.files), h("p", { class: "iv-note" }, "These are archives the user opened. Their contents were not read.")]);
  else if (n.type === "exit") { const e = n.raw; drawer("Volume", n.label, [kv([["Drive", e.drive], ["Volume name", e.vol], ["Files seen opened from it", e.files], ["Last access", e.last ? when(e.last) : "no time recorded"]]), dlab("USB device with this volume name"), e.usb.length ? kv([["Device", short(e.usb[0].dev)], ["Serial", e.usb[0].serial]]) : none("No USB history matches"), dlab("Examples"), pre(e.ex)]); }
  else if (n.type === "usb") drawer("USB device", n.label, [kv([["Device", n.raw.dev], ["Serial", n.raw.serial]])]);
  else drawer("Cloud folder", n.label, [kv([["Files seen opened inside it", n.v]]), ...n.raw.cloud.map((c) => kv([["App", c.app ?? c.provider], ["Where", c.path ?? c.cloud_root]]))]);
}

function sankey(zi, M, c, D) {
  const W = 1180, TOP = 30, COLH = 480, X = [40, 560, 1080], NW = 16, kids = [];
  [["YOUR FOLDERS", X[0]], ["ARCHIVES", X[1]], ["EXITS: VOLUMES AND CLOUD", X[2] - 210]].forEach(([t, x]) => kids.push(sv("text", { x, y: 16, style: "letter-spacing:.5px;font-size:11px" }, t)));
  const lay = (nodes, minH) => { const tot = nodes.reduce((a, n) => a + Math.max(n.v, 1), 0), gap = 14, avail = COLH - gap * Math.max(0, nodes.length - 1); let y = TOP; nodes.forEach((n) => { n.h = Math.max(minH, (Math.max(n.v, 1) / tot) * avail); n.y = y; y += n.h + gap; }); };
  lay(M.srcs, 22); lay(M.archs, 40); lay(M.exits, 22);
  M.srcs.forEach((n) => { n.x = X[0]; }); M.archs.forEach((n) => { n.x = X[1]; }); M.exits.forEach((n) => { n.x = X[2] - NW; });
  const all = [...M.srcs, ...M.archs, ...M.exits], by = Object.fromEntries(all.map((n) => [n.id, n])), outc = {}, inc = {};
  M.edges.forEach((e) => {
    const a = by[e.a], b = by[e.b]; let t0, t1;
    if (e.rec) { t0 = Math.min(a.h, Math.max(6, (e.v / Math.max(a.v, 1)) * a.h * 3)); t1 = Math.min(b.h, Math.max(6, b.h)); }
    else { const kidsN = M.edges.filter((x) => x.a === e.a && !x.rec).length; t0 = Math.max(4, Math.min(a.h / kidsN, 18)); t1 = Math.min(b.h, 10); }
    const y0 = a.y + (outc[a.id] ?? 0), y1 = b.y + (inc[b.id] ?? 0); outc[a.id] = (outc[a.id] ?? 0) + t0; inc[b.id] = (inc[b.id] ?? 0) + t1;
    const x0 = a.x + NW, x1 = b.x, mx = (x0 + x1) / 2;
    kids.push(sv("path", { d: `M${x0} ${y0}C${mx} ${y0} ${mx} ${y1} ${x1} ${y1}L${x1} ${y1 + t1}C${mx} ${y1 + t1} ${mx} ${y0 + t0} ${x0} ${y0 + t0}Z`, fill: e.rec ? COL.arch : "none", stroke: e.rec ? "none" : "var(--color-text-muted)", "stroke-dasharray": e.rec ? null : "5 4", "fill-opacity": 0.4, tabindex: "0", class: "iv-edge", ...tip(...e.tip) }));
    if (!e.rec) kids.push(sv("text", { x: mx, y: (y0 + y1) / 2 + 3, "text-anchor": "middle", style: "font-size:10px;pointer-events:none" }, "not recorded"));
  });
  all.forEach((n) => {
    const left = n.type === "exit" || n.type === "cloud", tx = left ? n.x - 8 : n.x + NW + 8, anc = left ? "end" : "start";
    kids.push(sv("g", { "data-ent": n.id, tabindex: "0", role: "button", class: "iv-node", "aria-label": `${n.label}, ${n.v}` }, [
      sv("rect", { x: n.x, y: n.y, width: NW, height: n.h, rx: 3, fill: n.col }),
      sv("text", { x: tx, y: n.y + n.h / 2 + (n.sub ? -2 : 4), "text-anchor": anc, class: "lab" }, `${n.label} · ${n.v}`),
      n.sub ? sv("text", { x: tx, y: n.y + n.h / 2 + 13, "text-anchor": anc, style: "font-size:11px" }, n.sub.slice(0, 44)) : null,
    ]));
  });
  zi.replaceChildren(sv("svg", { class: "ch", viewBox: `0 0 ${W} ${COLH + TOP + 20}`, role: "img", "aria-label": "Data movement flow, left to right" }, kids));
}

function graph(zi, M, pos, c) {
  const W = 1180, H = 560, usbN = [];
  M.exits.forEach((e) => { if (e.raw?.usb?.length) { const u = e.raw.usb[0]; usbN.push({ id: `u:${u.serial}`, type: "usb", label: short(u.dev).split(" ").slice(0, 3).join(" "), v: 1, col: COL.usb, raw: u, link: e.id }); } });
  const nodes = [...M.srcs, ...M.archs, ...M.exits, ...usbN], cols = { src: 110, arch: 420, exit: 760, cloud: 760, usb: 1060 }, cnt = {};
  nodes.forEach((n) => { if (!pos[n.id]) { const k = (cnt[n.type] = (cnt[n.type] ?? 0) + 1); pos[n.id] = { x: cols[n.type], y: 70 + (k - 1) * (n.type === "src" ? 110 : n.type === "arch" ? 100 : 78) }; } });
  const edges = [...M.edges, ...usbN.map((u) => ({ a: u.link, b: u.id, rec: true, v: 1, tip: ["Joined by volume name", [["", "The USB history names the same volume."]]] }))];
  const by = Object.fromEntries(nodes.map((n) => [n.id, n])), R = (n) => (n.type === "arch" ? Math.max(18, 10 + n.v * 2) : Math.max(14, Math.min(46, 8 + Math.sqrt(n.v) * 3.2)));
  const kids = [], lines = edges.filter((e) => by[e.a] && by[e.b]).map((e) => { const l = sv("line", { stroke: "var(--color-text-muted)", "stroke-width": e.rec ? 2 : 1.2, "stroke-dasharray": e.rec ? null : "5 4", opacity: e.rec ? 0.8 : 0.55, class: "iv-edge", ...tip(...e.tip) }); kids.push(l); return { e, l }; });
  const upd = () => lines.forEach(({ e, l }) => { const a = pos[e.a], b = pos[e.b]; l.setAttribute("x1", a.x); l.setAttribute("y1", a.y); l.setAttribute("x2", b.x); l.setAttribute("y2", b.y); });
  const svgEl = sv("svg", { class: "ch iv-graph", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Data movement node graph. Drag a node; it stays where dropped.", style: "touch-action:none" }, []);
  [["YOUR FOLDERS", 110], ["ARCHIVES", 420], ["EXITS", 760], ["USB DEVICE", 1060]].forEach(([t, x]) => kids.push(sv("text", { x, y: 22, "text-anchor": "middle", style: "font-size:11px;letter-spacing:.5px" }, t)));
  nodes.forEach((n) => {
    const circle = sv("circle", { r: R(n), fill: n.col, "fill-opacity": 0.28, stroke: n.col, "stroke-width": 2 }), label = sv("text", { "text-anchor": "middle", class: "lab", style: "pointer-events:none" }, `${n.label}${n.type === "usb" ? "" : ` · ${n.v}`}`);
    const g = sv("g", { tabindex: "0", role: "button", class: "iv-node grab", ...tip(...(n.type === "usb" ? [n.label, [["Serial", n.raw.serial], ["", "Click for the details"]]] : nodeTip(n))) }, [circle, label]);
    const place = () => { const p = pos[n.id]; circle.setAttribute("cx", p.x); circle.setAttribute("cy", p.y); label.setAttribute("x", p.x); label.setAttribute("y", p.y + R(n) + 15); upd(); };
    kids.push(g); place();
    let drag = false, moved = false;
    g.addEventListener("pointerdown", (e) => { drag = true; moved = false; g.setPointerCapture(e.pointerId); e.stopPropagation(); });
    g.addEventListener("pointermove", (e) => { if (!drag) return; moved = true; const pt = svgEl.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY; const q = pt.matrixTransform(svgEl.getScreenCTM().inverse()); pos[n.id] = { x: Math.max(20, Math.min(W - 20, q.x)), y: Math.max(20, Math.min(H - 30, q.y)) }; place(); });
    g.addEventListener("pointerup", () => { drag = false; if (!moved) nodeDrawer(n); });
    g.addEventListener("keydown", (e) => { if (e.key === "Enter") nodeDrawer(n); });
  });
  kids.forEach((k) => svgEl.appendChild(k));
  zi.replaceChildren(svgEl);
}

export function renderDataMovement(host, facts) {
  const D = buildFlow(facts), pos = {}, NODES = new Map();
  const sw = segTool([["sankey", "Flow"], ["graph", "Node graph"]], "sankey", () => c.draw());
  const groups = [
    { key: "folder", label: "Folder", opts: [["all", "All"], ...D.sources.map((x) => [x.name, x.name])] },
    { key: "exit", label: "Exit", opts: [["all", "All"], ["usb", "USB match"], ["fixed", "No USB match"], ["cloud", "Cloud"]] },
    { key: "min", label: "Files", opts: [["0", "Any"], ["5", "5 or more"], ["20", "20 or more"]] },
    { key: "gap", label: "Unrecorded links", opts: [["show", "Show"], ["hide", "Hide"]] },
  ];
  const entity = { open: (id) => { const n = NODES.get(id); if (n) nodeDrawer(n); }, tip: (id) => nodeTip(NODES.get(id)) };
  const c = Card(host, { title: "Data movement", sub: D.total ? "Files seen opened, by where they lived and where they went. Solid links are recorded; dashed ones mark where a copy would land but none was recorded." : null, mode: "dom", cls: "iv iv-wide", tools: [sw.node], entity, flt: D.total ? { groups } : null,
    onReset: () => { Object.keys(pos).forEach((k) => delete pos[k]); c.draw(); },
    draw(zi, F) {
      if (!D.sources.length && !D.exits.length) return zi.replaceChildren(none("No opened-file records to follow"));
      const M = model(D, F); NODES.clear(); [...M.srcs, ...M.archs, ...M.exits].forEach((n) => NODES.set(n.id, n));
      if (!M.srcs.length && !M.exits.length) return zi.replaceChildren(none("Nothing matches these filters"));
      if (sw.get() === "graph") graph(zi, M, pos, c); else sankey(zi, M, c, D);
      zi.appendChild(h("div", { class: "iv-key" }, [h("span", {}, [h("i", { class: "ln solid" }), "Recorded"]), h("span", {}, [h("i", { class: "ln dash" }), "Not recorded"]), ...(D.rules.length ? [h("span", { class: "mut" }, D.rules.join(" · "))] : [])]));
    } });
  // no opened-file records at all: the card hides rather than keep an empty frame
  if (!D.sources.length && !D.exits.length) c.el.hidden = true;
  return c;
}
