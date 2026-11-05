import { hiddenChip, el, pick, bdi, famChips, facets, fld } from "./util.js";

const SUBS = ["Network Connections", "C2 Endpoint Match"]; // a real graph only where there are endpoints to draw
const FAM = [...SUBS, "Firewall", "External IP"];
const CROSS = ["C2 Endpoint Match"]; // analyzer finding, lives in another module
const C2_KEYS = ["remote_address", "endpoint", "address", "ip", "indicator_value"];
const RING = 80;
const NS = "http://www.w3.org/2000/svg";
const svg = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text != null) n.textContent = text; return n; };
// host part of "1.2.3.4:80", "[::1]:80", "host.example:443"
const hostOf = (a) => { const s = String(a ?? ""); const m = /^\[(.+)\]:\d+$/.exec(s); return m ? m[1] : /^[^:]+:\d+$/.test(s) ? s.slice(0, s.lastIndexOf(":")) : s; };
const NOISE = new Set(["", "0.0.0.0", "::", "*", "127.0.0.1", "::1"]);
const isolate = (s) => `⁨${s}⁩`;

export const view = {
  id: "connection-map",
  label: "Connection map",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family(FAM, { cross: CROSS });
    const all = fam.rows;
    const c2 = all.filter((f) => f.SubArtifact === "C2 Endpoint Match");
    const bad = new Set(c2.map((f) => hostOf(pick(f.Fields, C2_KEYS))));
    const conns = all.filter((f) => f.SubArtifact === "Network Connections");
    const extra = all.filter((f) => ["Firewall", "External IP"].includes(f.SubArtifact));
    const stat = el("div", { class: "bc-bar" });
    const fb = facets(conns, [fld("state"), fld("protocol")], () => draw());
    const stage = el("div");
    r.append(stat, ...(fb.node ? [fb.node] : []), stage);
    const draw = () => {
      const ep = new Map();
      let local = 0;
      for (const f of conns.filter(fb.pass)) {
        const host = hostOf(f.Fields?.remote_address);
        if (NOISE.has(host)) { local++; continue; }
        let e = ep.get(host); if (!e) ep.set(host, e = { host, n: 0, facts: [], bad: bad.has(host), procs: new Set() });
        e.n++; e.facts.push(f); if (f.Fields?.owner_command) e.procs.add(f.Fields.owner_command);
      }
      for (const b of bad) if (b && !ep.has(b)) ep.set(b, { host: b, n: 0, facts: c2.filter((f) => hostOf(pick(f.Fields, C2_KEYS)) === b), bad: true, procs: new Set() });
      const list = [...ep.values()].sort((a, b) => (b.bad - a.bad) || b.n - a.n);
      const shown = list.slice(0, RING);
      stat.replaceChildren(...[
        el("span", { class: "bc-chip" }, `${list.length} remote endpoints`),
        el("span", { class: "bc-chip" }, fam.pending ? "known-bad: pending" : `${list.filter((e) => e.bad).length} known-bad`),
        list.length > RING ? el("span", { class: "bc-chip" }, `showing ${RING} of ${list.length} endpoints, the table holds the rest`) : null,
        hiddenChip(local, "no remote or local address", "bc-chip"),
        ...extra.slice(0, 3).map((f) => el("span", { class: "bc-chip" }, [f.SubArtifact + ": ", bdi(pick(f.Fields, ["state", "ip", "external_ip", "address"]) || "recorded")])),
        ...famChips(fam, "bc-chip")].filter(Boolean));
      const W = 900, H = 520, cx = W / 2, cy = H / 2;
      const s = svg("svg", { class: "bc-svg", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Connection map" });
      const max = Math.max(1, ...shown.map((e) => e.n));
      shown.forEach((e, i) => {
        const ang = (i / shown.length) * Math.PI * 2, rad = 150 + (i % 2) * 70;
        const x = cx + Math.cos(ang) * rad * 1.55, y = cy + Math.sin(ang) * rad * 0.95;
        const col = e.bad ? "var(--color-critical-red)" : "var(--color-glow-blue-light)";
        const g = svg("g", { style: "cursor:pointer" });
        g.append(svg("line", { x1: cx, y1: cy, x2: x, y2: y, stroke: col, "stroke-opacity": 0.4 }), svg("circle", { cx: x, cy: y, r: 5 + 12 * Math.sqrt(e.n / max), fill: col, "fill-opacity": 0.75 }), svg("text", { x: x + 8, y: y - 8 }, `${isolate(e.host.slice(0, 32))} ×${e.n}`));
        g.addEventListener("click", () => ctx.openRecord(e.facts[0]));
        g.appendChild(svg("title", {}, `${e.host}: ${e.n} connection(s)${e.procs.size ? ", " + [...e.procs].join(", ") : ""}${e.bad ? " (known-bad)" : ""}`));
        s.appendChild(g);
      });
      s.append(svg("circle", { cx, cy, r: 20, fill: "var(--color-accent-cyan)" }), svg("text", { x: cx - 12, y: cy + 34 }, "this host"));
      stage.replaceChildren(s);
    };
    draw();
    return () => r.remove();
  },
};
