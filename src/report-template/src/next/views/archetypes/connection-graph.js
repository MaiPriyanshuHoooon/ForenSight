// Connection graph: processes as hubs, remote hosts and listening ports around them. Laid out once; a drag moves only that node and it stays; edges curve and only the hovered one flows.
import { el, svg, icon, seg, chip, pickChip, tipBind, tipLine, sevPill, isScored } from "../ui.js";
import { opener, card, toolsFor, panZoom } from "../kit.js";
import "../../screens/graphs.css";

const W = 1000, H = 600;
const hostOf = (a) => String(a ?? "").replace(/:(\d+|\*)$/, "").replace(/^\[|\]$/g, "");
const portOf = (a) => (String(a ?? "").match(/:(\d+|\*)$/) ?? [])[1] ?? "";
const isLoop = (h) => /^(127\.|::1$|localhost)/.test(h);
export const viable = (facts) => facts.length >= 3 && facts.some((f) => f.Fields?.owner_command != null && (f.Fields?.remote_address || f.Fields?.local_address));

export function mount(host, app, ctx) {
  const open = opener(app);
  const nodes = new Map(), edges = new Map();
  const node = (id, kind, label) => { if (!nodes.has(id)) nodes.set(id, { id, kind, label, facts: [], x: W / 2 + (Math.random() - .5) * 300, y: H / 2 + (Math.random() - .5) * 300, vx: 0, vy: 0, fixed: false, deg: 0 }); return nodes.get(id); };
  for (const f of ctx.facts) {
    const x = f.Fields, who = x.owner_command ?? (x.pid != null ? `pid ${x.pid}` : "Owner not recorded"), p = node(`p:${who}`, "process", who); p.facts.push(f); // null pid/command must not print "pid null"
    const rem = x.remote_address && x.remote_address !== "*:*" ? x.remote_address : null;
    const t = rem ? node(`r:${hostOf(rem)}`, "remote", hostOf(rem)) : node(`l:${x.local_address}`, "listen", x.local_address);
    t.facts.push(f);
    const k = `${p.id}>${t.id}`; if (!edges.has(k)) edges.set(k, { a: p, b: t, facts: [], k }); edges.get(k).facts.push(f);
    p.deg++; t.deg++;
  }
  const N = [...nodes.values()], E = [...edges.values()];
  const st = { state: "all", proto: new Set(), q: "", loopback: true };

  // layout: repulsion + springs + centring; relaxed once, synchronously, and never run again
  const step = (alpha) => {
    for (let i = 0; i < N.length; i++) for (let j = i + 1; j < N.length; j++) {
      const a = N[i], b = N[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy || 1; const d = Math.sqrt(d2);
      const f = (a.kind === "process" && b.kind === "process" ? 5200 : 2200) / d2; dx /= d; dy /= d;
      if (!a.fixed) { a.vx += dx * f; a.vy += dy * f; } if (!b.fixed) { b.vx -= dx * f; b.vy -= dy * f; }
    }
    for (const e of E) {
      let dx = e.b.x - e.a.x, dy = e.b.y - e.a.y; const d = Math.sqrt(dx * dx + dy * dy) || 1, want = e.b.kind === "listen" ? 62 : 120, f = (d - want) * 0.045;
      dx /= d; dy /= d; if (!e.a.fixed) { e.a.vx += dx * f; e.a.vy += dy * f; } if (!e.b.fixed) { e.b.vx -= dx * f; e.b.vy -= dy * f; }
    }
    for (const n of N) { if (n.fixed) continue; n.vx += (W / 2 - n.x) * 0.006; n.vy += (H / 2 - n.y) * 0.006; n.vx *= 0.62; n.vy *= 0.62; n.x += n.vx * alpha; n.y += n.vy * alpha; }
  };
  for (let i = 0; i < 320; i++) step(1);

  const sv = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Connection graph", style: "height:min(62vh,600px);cursor:grab" });
  const layer = svg("g"), eg = svg("g"), ng = svg("g"); layer.append(eg, ng); sv.appendChild(layer);
  const pz = panZoom(sv, layer, { min: .3, max: 6 });
  const R = (n) => (n.kind === "process" ? 9 + Math.min(14, Math.sqrt(n.deg) * 3) : n.kind === "remote" ? 8 : 4.5);
  const colorOf = (n) => (n.kind === "process" ? "var(--tint)" : n.kind === "remote" ? "var(--sev-medium)" : "var(--label-3)");
  const eEls = new Map(), nEls = new Map();
  for (const e of E) {
    const l = svg("path", { class: "gv-edge", stroke: e.b.kind === "listen" ? "var(--hairline-strong)" : "var(--tint-edge)", "stroke-width": e.b.kind === "listen" ? 1 : 1.5 + Math.min(3, e.facts.length * 0.4), "data-node": "" });
    l.addEventListener("click", () => open(e.facts[0], e.facts, { title: `${e.a.label} to ${e.b.label}` }));
    tipBind(l, () => [el("div", { class: "tt" }, `${e.a.label} to ${e.b.label}`), tipLine("Connections", e.facts.length), tipLine("State", [...new Set(e.facts.map((f) => f.Fields.state))].filter(Boolean).join(", "))]);
    l.addEventListener("pointerenter", () => l.classList.add("gv-hot")); l.addEventListener("pointerleave", () => l.classList.remove("gv-hot"));
    eg.appendChild(l); eEls.set(e.k, l);
  }
  for (const n of N) {
    const g = svg("g", { "data-node": "", tabindex: "0", role: "button", "aria-label": `${n.kind} ${n.label}` });
    const c = svg("circle", { r: R(n), style: `fill:${colorOf(n)};fill-opacity:${n.kind === "listen" ? .55 : .9};stroke:var(--canvas);stroke-width:2` });
    g.appendChild(c);
    if (n.kind !== "listen") g.appendChild(svg("text", { y: R(n) + 13, "text-anchor": "middle", style: "paint-order:stroke;stroke:var(--canvas);stroke-width:3px" }, n.label.length > 24 ? n.label.slice(0, 23) + "…" : n.label));
    tipBind(g, () => [el("div", { class: "tt" }, n.label), tipLine("Kind", { process: "Process", remote: "Remote host", listen: "Listening address" }[n.kind]), tipLine("Connections", n.facts.length), n.kind === "process" ? tipLine("Process IDs", [...new Set(n.facts.map((f) => f.Fields.pid))].join(", ")) : null].filter(Boolean));
    let moved = false, sx = 0, sy = 0;
    g.addEventListener("pointerdown", (ev) => {
      ev.stopPropagation(); g.setPointerCapture(ev.pointerId); moved = false; n.fixed = true; sx = ev.clientX; sy = ev.clientY;
      const mv = (m) => { if (!moved && Math.hypot(m.clientX - sx, m.clientY - sy) < 4) return; const b = sv.getBoundingClientRect(), t = pz.get(); moved = true; n.x = ((m.clientX - b.left) * (W / b.width) - t.x) / t.k; n.y = ((m.clientY - b.top) * (H / b.height) - t.y) / t.k; paint(); };
      const up = () => { g.removeEventListener("pointermove", mv); g.removeEventListener("pointerup", up); if (!moved) open(n.facts[0], n.facts, { title: n.label, subtitle: `${n.facts.length} ${n.facts.length === 1 ? "connection" : "connections"}` }); };
      g.addEventListener("pointermove", mv); g.addEventListener("pointerup", up);
    });
    g.addEventListener("keydown", (e) => { if (e.key === "Enter") open(n.facts[0], n.facts, { title: n.label }); });
    ng.appendChild(g); nEls.set(n.id, g);
  }
  // a gentle arc from the process to the remote end, always bowing the same way
  const arc = (e) => { const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y, d = Math.hypot(dx, dy) || 1, bow = Math.min(30, d * 0.16); return `M${e.a.x} ${e.a.y}Q${(e.a.x + e.b.x) / 2 - (dy / d) * bow} ${(e.a.y + e.b.y) / 2 + (dx / d) * bow} ${e.b.x} ${e.b.y}`; };
  function paint() {
    for (const e of E) eEls.get(e.k).setAttribute("d", arc(e));
    for (const n of N) nEls.get(n.id).setAttribute("transform", `translate(${n.x} ${n.y})`);
  }
  function filter() {
    const okFact = (f) => (st.state === "all" || (st.state === "ESTABLISHED" ? f.Fields.state === "ESTABLISHED" : f.Fields.state !== "ESTABLISHED"))
      && (!st.proto.size || st.proto.has(f.Fields.protocol)) && (!st.q || JSON.stringify(f.Fields).toLowerCase().includes(st.q))
      && (st.loopback || !isLoop(hostOf(f.Fields.remote_address || f.Fields.local_address)));
    const vis = new Set();
    for (const e of E) { const on = e.facts.some(okFact); eEls.get(e.k).style.display = on ? "" : "none"; if (on) { vis.add(e.a.id); vis.add(e.b.id); } }
    for (const n of N) nEls.get(n.id).style.display = vis.has(n.id) ? "" : "none";
    count.textContent = `${vis.size} nodes`;
  }
  const count = el("span", { class: "vw-status" }, "");
  const states = [...new Set(ctx.facts.map((f) => f.Fields.state).filter(Boolean))];
  const protos = [...new Set(ctx.facts.map((f) => f.Fields.protocol).filter(Boolean))];
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search process or address", "aria-label": "Search connections" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); filter(); });
  host.appendChild(el("div", { class: "av-bar" }, [
    seg([{ key: "all", label: "All" }, { key: "ESTABLISHED", label: "Connected" }, { key: "LISTEN", label: "Listening or Other" }], "all", (k) => { st.state = k; filter(); }, "Connection state").node,
    ...protos.map((p) => pickChip(p, st.proto, p, () => { filter(); })),
    chip("Include Loopback", true, (on) => { st.loopback = on; filter(); }),
    el("span", { class: "grow" }), count, el("span", { class: "vw-search" }, [icon("search"), q])]));
  const c = card({ title: "Connection Graph", sub: "Processes are blue, remote hosts amber, listening addresses grey. Drag a node to move it. Scroll to zoom.", cls: "" });
  const fit = () => { const xs = N.map((n) => n.x), ys = N.map((n) => n.y), x0 = Math.min(...xs) - 50, x1 = Math.max(...xs) + 50, y0 = Math.min(...ys) - 40, y1 = Math.max(...ys) + 50, k = Math.min(W / (x1 - x0), H / (y1 - y0), 1.6); pz.set(k, (W - (x1 - x0) * k) / 2 - x0 * k, (H - (y1 - y0) * k) / 2 - y0 * k); };
  const tools = toolsFor(c.card, { ...pz, reset: fit }); c.card.querySelector(".vw-card-h").appendChild(tools);
  c.body.appendChild(sv);
  c.body.appendChild(el("div", { class: "av-legend" }, [el("span", {}, [el("i", { style: "background:var(--tint)" }), "Process"]), el("span", {}, [el("i", { style: "background:var(--sev-medium)" }), "Remote host"]), el("span", {}, [el("i", { style: "background:var(--label-3)" }), "Listening address"]), el("span", {}, `${ctx.facts.length} connections, ${nodes.size} nodes`)]));
  host.appendChild(c.card);
  paint(); filter(); fit();
  return { destroy() {} };
}
