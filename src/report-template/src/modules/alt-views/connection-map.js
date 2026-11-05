import { el, pick, tsOf, fmtT, bdi, clickable, vlist, famChips, nameWarn } from "./util.js";

const SUBS = ["Network Connections", "C2 Endpoint Match", "Firewall", "External IP", "Wi-Fi Networks (Visible)", "Saved Wi-Fi Networks", "iPhone Wi-Fi Networks"];
const WIFI = new Set(["Wi-Fi Networks (Visible)", "Saved Wi-Fi Networks", "iPhone Wi-Fi Networks"]);
const CROSS = ["C2 Endpoint Match"]; // analyzer finding, lives in another module
const C2_KEYS = ["remote_address", "endpoint", "address", "ip", "indicator_value"];
const RING = 80;
const NS = "http://www.w3.org/2000/svg";
const svg = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text != null) n.textContent = text; return n; };
// host part of "1.2.3.4:80", "[::1]:80", "host.example:443"
const hostOf = (a) => { const s = String(a ?? ""); const m = /^\[(.+)\]:\d+$/.exec(s); return m ? m[1] : /^[^:]+:\d+$/.test(s) ? s.slice(0, s.lastIndexOf(":")) : s; };
const NOISE = new Set(["", "0.0.0.0", "::", "*", "127.0.0.1", "::1"]);
const isolate = (s) => `⁨${s}⁩`;

function ssidList(rows, ctx, r) {
  const g = new Map();
  for (const f of rows) {
    const F = f.Fields ?? {};
    const s = pick(F, ["ssid", "name", "network_name"]) || "(hidden)";
    const t = tsOf(F, ["first_seen_utc", "last_connected_utc", "last_seen_utc"]), t2 = tsOf(F, ["last_connected_utc", "last_seen_utc", "first_seen_utc"]);
    let e = g.get(s); if (!e) g.set(s, e = { s, n: 0, a: Infinity, b: -Infinity, f, sec: new Set() });
    e.n++; if (!Number.isNaN(t)) e.a = Math.min(e.a, t); if (!Number.isNaN(t2)) e.b = Math.max(e.b, t2);
    const sec = pick(F, ["security_type", "security"]); if (sec) e.sec.add(sec);
  }
  const items = [...g.values()].sort((a, b) => b.b - a.b);
  r.appendChild(el("div", { class: "bc-bar" }, el("span", { class: "bc-chip" }, `${items.length} networks`)));
  vlist(ctx, r, items, (e) => {
    const n = el("div", { class: "bc-item bc-mono" }, [el("b", {}, bdi(e.s)), nameWarn(e.f)]);
    n.append(el("span", { class: "bc-muted" }, ["  first ", e.a === Infinity ? "n/a" : bdi(fmtT(e.a)), "  last ", e.b === -Infinity ? "n/a" : bdi(fmtT(e.b)), `  ×${e.n}`, e.sec.size ? "  " : "", ...[...e.sec].map((x) => bdi(x))]));
    return clickable(n, ctx, e.f);
  });
}

export const view = {
  id: "connection-map",
  label: "Connection map",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    if (WIFI.has(ctx.subArtifact)) { ssidList(ctx.rows, ctx, r); return () => r.remove(); }
    const fam = ctx.family(SUBS.filter((s) => !WIFI.has(s)), { cross: CROSS });
    const all = fam.rows;
    const c2 = all.filter((f) => f.SubArtifact === "C2 Endpoint Match");
    const bad = new Set(c2.map((f) => hostOf(pick(f.Fields, C2_KEYS))));
    const ep = new Map();
    for (const f of all.filter((f) => f.SubArtifact === "Network Connections")) {
      const host = hostOf(f.Fields?.remote_address);
      if (NOISE.has(host)) continue;
      let e = ep.get(host); if (!e) ep.set(host, e = { host, n: 0, facts: [], bad: bad.has(host), procs: new Set() });
      e.n++; e.facts.push(f); if (f.Fields?.owner_command) e.procs.add(f.Fields.owner_command);
    }
    for (const b of bad) if (b && !ep.has(b)) ep.set(b, { host: b, n: 0, facts: c2.filter((f) => hostOf(pick(f.Fields, C2_KEYS)) === b), bad: true, procs: new Set() });
    const list = [...ep.values()].sort((a, b) => (b.bad - a.bad) || b.n - a.n);
    const extra = all.filter((f) => ["Firewall", "External IP"].includes(f.SubArtifact));
    const shown = list.slice(0, RING);
    r.appendChild(el("div", { class: "bc-bar" }, [
      el("span", { class: "bc-chip" }, `${list.length} remote endpoints`),
      el("span", { class: "bc-chip" }, fam.pending ? "known-bad: pending" : `${list.filter((e) => e.bad).length} known-bad`),
      list.length > RING ? el("span", { class: "bc-chip" }, `showing ${RING} of ${list.length} endpoints, the table holds the rest`) : null,
      ...extra.slice(0, 3).map((f) => el("span", { class: "bc-chip" }, [f.SubArtifact + ": ", bdi(pick(f.Fields, ["state", "ip", "external_ip", "address"]) || "recorded")])),
      ...famChips(fam, "bc-chip"),
    ]));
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
    r.appendChild(s);
    return () => r.remove();
  },
};
