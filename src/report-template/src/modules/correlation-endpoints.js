import { el, clear } from "./dom.js";
import { severityTier, severityBadge } from "./theme.js";
import { add, hover, showTip, SEV_VAR, TIER_RANK, TIER_LABEL, ABSENT, clip, cardHead, expandButton, pager, zoomable, resizableTable } from "./correlation-ui.js";
import { truncationsFor, truncationNote } from "./correlation-summary.js";
import { FONT_STACK } from "./font.js";

// Network endpoints (gateway correlation-engine.md §3.10): a program → remote connection map, then every connection fact
// as a sortable, filterable, paged table. Read from the live connection table only; nothing is ever contacted.

const LISTEN_REMOTE = /^(0\.0\.0\.0|\*|::|\[::\]|)(:(0|\*))?$/;
export const isListen = (F) => ABSENT(F.remote_address) || LISTEN_REMOTE.test(F.remote_address) || F.state === "LISTEN";
const portOf = (a) => String(a ?? "").split(":").pop();
export function hostOf(addr) {
  const s = String(addr);
  const parts = s.split(":");
  const host = s.startsWith("[") ? s.slice(1, s.indexOf("]")) : parts.length === 2 ? parts[0] : s.includes(".") ? parts.slice(0, -1).join(":") : s;
  return host.replace(/^::ffff:/i, ""); // an IPv4-mapped IPv6 address is its IPv4 host
}
export function placeOf(host) {
  if (/^127\.|^::1$|^localhost$/i.test(host)) return "This PC";
  if (/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^169\.254\.|^fe80:|^f[cd][0-9a-f]{2}:/i.test(host)) return "Local network";
  return "External";
}

/** Every Network Connections fact, plus the analyzer flags (Threat Signals / C2 matches) keyed by remote address. */
export function buildEndpoints(facts) {
  const conns = [], flags = new Map(), pairs = new Set();
  for (const f of facts) {
    const F = f.Fields;
    if (!F) continue;
    if (f.SubArtifact !== "Network Connections" && F.sourceSubArtifact === "Network Connections" && !ABSENT(F.remote_address)) {
      const t = severityTier(f), prev = flags.get(F.remote_address);
      if (!prev || TIER_RANK[t] > TIER_RANK[prev.tier]) flags.set(F.remote_address, { tier: t, what: f.SubArtifact });
      continue;
    }
    if (f.SubArtifact !== "Network Connections") continue;
    pairs.add(`${f.ModuleId}|${f.SubArtifact}`);
    conns.push(f);
  }
  return { conns, flags, pairs };
}

export const progOf = (F) => (ABSENT(F.owner_command) ? (ABSENT(F.pid) ? "owner not resolved" : `pid ${F.pid}`) : F.owner_command);

/** Threat match for one connection: an analyzer flag on its remote, else a finding that cites it. */
function matchOf(f, flags, findingById) {
  const flag = flags.get(f.Fields.remote_address);
  const fd = String(f.Fields.finding_refs ?? "").split(",").map((r) => findingById.get(r)).filter(Boolean).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier])[0];
  if (flag) return { tier: flag.tier, text: `${TIER_LABEL[flag.tier]} — ${flag.what}`, finding: fd };
  if (fd) return { tier: fd.tier, text: `In finding: ${fd.title}`, finding: fd };
  return null;
}

/** Map columns: programs left (most remotes first), remotes right in left order, one "listening" node per program. */
export function mapNodes(conns) {
  const progs = new Map();
  for (const f of conns) {
    const F = f.Fields, name = progOf(F);
    if (!progs.has(name)) progs.set(name, { name, facts: [], remotes: new Map(), listen: [] });
    const p = progs.get(name);
    p.facts.push(f);
    if (isListen(F)) p.listen.push(f);
    else { if (!p.remotes.has(F.remote_address)) p.remotes.set(F.remote_address, []); p.remotes.get(F.remote_address).push(f); }
  }
  const left = [...progs.values()].sort((a, b) => b.remotes.size - a.remotes.size || a.name.localeCompare(b.name));
  // right column follows the left order, so lines cross as little as possible
  const right = [], rightIdx = new Map();
  for (const p of left) {
    for (const [addr, fs] of p.remotes) {
      if (!rightIdx.has(addr)) { rightIdx.set(addr, right.length); right.push({ kind: "remote", addr, facts: [] }); }
      for (const f of fs) right[rightIdx.get(addr)].facts.push(f);
    }
    if (p.listen.length) { rightIdx.set(`listen|${p.name}`, right.length); right.push({ kind: "listen", prog: p.name, facts: p.listen }); }
  }
  return { left, right, rightIdx };
}

/** Program → remote map: one group per program (its pill beside its remote pills), groups wrapped into `cols` columns. Returns the node count. */
function drawMap(svg, endpoints, findingById, openRecord, cols = 1) {
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  const { left } = mapNodes(endpoints.conns);
  const RH = 30, lw = 190, gap = 36, rw = 270, pad = 12, colGap = 20, top = 30, groupGap = 14;
  const colW = pad + lw + gap + rw + pad;
  const rowsOf = (p) => p.remotes.size + (p.listen.length ? 1 : 0);
  const groupH = (p) => rowsOf(p) * RH + groupGap;
  // fill columns in reading order, moving on once a column holds its share
  const total = left.reduce((n, p) => n + groupH(p), 0), share = total / cols;
  const columns = [[]];
  let used = 0;
  for (const p of left) {
    if (used >= share && columns.length < cols) { columns.push([]); used = 0; }
    columns.at(-1).push(p);
    used += groupH(p);
  }
  const colH = columns.map((c) => c.reduce((n, p) => n + groupH(p), 0));
  const W = columns.length * colW + (columns.length - 1) * colGap, H = top + Math.max(...colH) + 4;
  svg.dataset.w = W;
  svg.dataset.h = H;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("font-family", FONT_STACK);
  const flagOf = (addr) => endpoints.flags.get(addr) ?? null;
  const tierOfFacts = (fs) => fs.map((f) => matchOf(f, endpoints.flags, findingById)).filter(Boolean).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier])[0];
  const tipRows = (fs) => [["Sockets", fs.length], ["States", [...new Set(fs.map((f) => f.Fields.state ?? "—"))].join(", ")], ["PIDs", [...new Set(fs.map((f) => f.Fields.pid ?? "—"))].join(", ")], ["Protocol", [...new Set(fs.map((f) => f.Fields.protocol ?? "—"))].join(", ")], ["Threat", tierOfFacts(fs)?.text]];
  const pill = (x, y, w, label, sub, col, dashed, fs, title) => {
    const g = add(svg, "g", { "data-opens-step": "", tabindex: "0", role: "button", "aria-label": `${title}. Open record` });
    add(g, "rect", { x, y: y - 12, width: w, height: 24, rx: 12, fill: "var(--color-bg-surface)", stroke: col ?? "var(--color-border-rest)", "stroke-width": col ? 1.6 : 1, "stroke-dasharray": dashed ? "4 3" : null });
    const t = add(g, "text", { x: x + 12, y: y + 4, fill: col ?? "var(--color-text-primary)", "font-size": 12, "font-family": FONT_STACK }, label);
    if (sub) add(t, "tspan", { fill: "var(--color-text-muted)", "font-family": FONT_STACK, "font-size": 11 }, `  ${sub}`);
    hover(g, (e) => showTip(e, title, tipRows(fs), col));
    g.addEventListener("click", () => openRecord(fs[0]));
    g.addEventListener("keydown", (e) => { if (e.key === "Enter") openRecord(fs[0]); });
  };
  const drawn = [];
  columns.forEach((group, ci) => {
    const x0 = ci * (colW + colGap), lx = x0 + pad, rx = x0 + pad + lw + gap;
    add(svg, "text", { x: lx, y: 16, fill: "var(--color-text-muted)", "font-size": 11, "letter-spacing": 1 }, "PROGRAM");
    add(svg, "text", { x: rx, y: 16, fill: "var(--color-text-muted)", "font-size": 11, "letter-spacing": 1 }, "TALKS TO, OR LISTENS ON");
    let y = top;
    for (const p of group) {
      const n = rowsOf(p), py = y + (n * RH) / 2;
      const targets = [...p.remotes].map(([addr, fs], i) => ({ y: y + (i + 0.5) * RH, fs, addr }));
      if (p.listen.length) targets.push({ y: y + (p.remotes.size + 0.5) * RH, fs: p.listen, listen: true });
      for (const t of targets) {
        const m = tierOfFacts(t.fs), x1 = lx + lw, x2 = rx, d = `M${x1} ${py}C${(x1 + x2) / 2} ${py},${(x1 + x2) / 2} ${t.y},${x2} ${t.y}`;
        add(svg, "path", { d, fill: "none", stroke: m ? SEV_VAR[m.tier] : "var(--color-glow-blue)", "stroke-opacity": m ? 0.9 : 0.45, "stroke-width": Math.min(5, 1.2 + Math.log2(t.fs.length)), "stroke-dasharray": t.listen ? "4 3" : null });
        const hit = add(svg, "path", { d, fill: "none", stroke: "transparent", "stroke-width": 10, "data-opens-step": "" });
        hover(hit, (e) => showTip(e, `${p.name} → ${t.listen ? "listening" : t.addr}`, tipRows(t.fs), m ? SEV_VAR[m.tier] : null));
        hit.addEventListener("click", () => openRecord(t.fs[0]));
      }
      drawn.push({ p, py, lx, rx, targets });
      y += groupH(p);
    }
  });
  // nodes on top of the lines
  for (const { p, py, lx, rx, targets } of drawn) {
    const t = tierOfFacts(p.facts);
    pill(lx, py, lw, clip(p.name, 18), `${p.facts.length}`, t ? SEV_VAR[t.tier] : null, false, p.facts, p.name);
    for (const n of targets) {
      if (n.listen) {
        const ports = [...new Set(n.fs.map((f) => portOf(f.Fields.local_address)))];
        pill(rx, n.y, rw, clip(`listening ${ports.slice(0, 5).map((x) => `:${x}`).join(" ")}${ports.length > 5 ? ` +${ports.length - 5}` : ""}`, 32), null, null, true, n.fs, `${p.name} listening on ${ports.map((x) => `:${x}`).join(" ")}`);
      } else {
        const fl = flagOf(n.addr) ?? tierOfFacts(n.fs);
        pill(rx, n.y, rw, clip(n.addr, 22), placeOf(hostOf(n.addr)), fl ? SEV_VAR[fl.tier] : null, false, n.fs, n.addr);
      }
    }
  }
  return left.length + drawn.reduce((n, g) => n + g.targets.length, 0);
}

let sortKey = "Program", sortDir = 1, stateFilter = null, onlyFlagged = false;

export function renderEndpoints(card, { endpoints, truncations, findingById, openRecord, expand }) {
  clear(card);
  card.appendChild(cardHead("Network endpoints", "Which program was talking to which address, or listening, at the moment of acquisition — read from the live connection table. ForenSight never connects anywhere. Live sockets have no history, so the date and account filters do not apply here."));
  const note = truncationNote(truncationsFor(truncations, endpoints.pairs));
  if (note) card.appendChild(note);
  if (endpoints.conns.length === 0) {
    card.appendChild(el("p", { class: "text-[13px] text-text-muted py-4" }, "No live connection rows are in this report (live triage off, or the connection table was empty)."));
    return;
  }
  // ---- map, with the same zoom controls as the Flow card --------------------------------------------
  const mapBox = el("div", { class: "cor-mapbox" });
  const wrap = el("div", { class: "cor-flowwrap cor-mapwrap", tabindex: "0", "aria-label": "Connection map; pinch or use + and − to zoom, drag to pan" });
  const svg = add(wrap, "svg", { class: "cor-flow", role: "img", "aria-label": "Programs and the addresses they connect to" });
  const body = el("div", { class: "cor-stagebody" }, wrap);
  const z = zoomable(wrap, svg);
  let big = false;
  const MAP_COL_W = 540, MAP_MAX_H = 720;
  // Columns follow the width available, the box height follows the laid-out content; zoom/pan only matter past MAP_MAX_H or on a narrow screen.
  function layout() {
    const cw = body.clientWidth || 1100;
    const nodes = drawMap(svg, endpoints, findingById, openRecord, Math.max(1, Math.floor((cw + 20) / MAP_COL_W)));
    card.dataset.mapNodes = nodes;
    mapBox.style.setProperty("--map-h", `${Math.min(MAP_MAX_H, +svg.dataset.h + 4)}px`);
    if (big) z.refit(1.6);
    else { z.set(1, 1); wrap.scrollTo(0, 0); }
  }
  const expandBtn = expandButton("Open the connection map full screen", () => {
    big = true;
    expandBtn.hidden = true;
    expand(mapBox, "Network endpoints — connection map", () => requestAnimationFrame(layout), () => { big = false; expandBtn.hidden = false; requestAnimationFrame(layout); });
  });
  mapBox.append(
    el("div", { class: "cor-stagebar no-print" }, [
      el("span", { class: "text-[12px] text-text-muted" }, `${endpoints.conns.length} sockets · solid line: connected · dashed: listening · colour: flagged by an analyzer or cited by a finding`),
      el("div", { class: "cor-gtools" }, [
        el("button", { type: "button", "aria-label": "Zoom in", onClick: () => z.zoom(1.25) }, "+"),
        el("button", { type: "button", "aria-label": "Zoom out", onClick: () => z.zoom(0.8) }, "−"),
        el("button", { type: "button", onClick: () => z.reset() }, "Reset zoom"),
        expandBtn,
      ]),
    ]),
    body,
  );
  card.appendChild(mapBox);
  card.dataset.mapNodes = drawMap(svg, endpoints, findingById, openRecord, 1);
  requestAnimationFrame(layout);
  card.refitMap = layout;

  // ---- every connection fact, sortable and filterable ----------------------------------------------
  const tableBox = el("div", { class: "cor-fixed mt-4" });
  card.appendChild(tableBox);
  const matches = new Map(endpoints.conns.map((f) => [f, matchOf(f, endpoints.flags, findingById)])); // once per connection, not per sort compare
  const states = [...new Set(endpoints.conns.map((f) => f.Fields.state ?? "—"))].sort();
  const cols = {
    Program: (f) => progOf(f.Fields).toLowerCase(),
    PID: (f) => Number(f.Fields.pid) || 0,
    "Local address": (f) => String(f.Fields.local_address ?? ""),
    "Remote address": (f) => String(f.Fields.remote_address ?? ""),
    State: (f) => String(f.Fields.state ?? ""),
    "Threat match": (f) => -(TIER_RANK[matches.get(f)?.tier] ?? -1),
  };
  let tableWidths = null, tableEl = null; // widths survive a sort or filter redraw
  const draw = () => {
    if (tableEl) tableWidths = tableEl.colWidths();
    clear(tableBox);
    const rows = endpoints.conns
      .filter((f) => (stateFilter == null || (f.Fields.state ?? "—") === stateFilter) && (!onlyFlagged || matches.get(f)))
      .sort((a, b) => { const x = cols[sortKey](a), y = cols[sortKey](b); return (x < y ? -1 : x > y ? 1 : 0) * sortDir; });
    tableBox.appendChild(el("div", { class: "no-print flex flex-wrap items-center gap-2 shrink-0" }, [
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mr-1" }, "State"),
      ...[null, ...states].map((st) => el("button", { type: "button", class: "filter-chip", "aria-pressed": String(stateFilter === st), onClick: () => { stateFilter = st; draw(); } }, st ?? "All")),
      el("button", { type: "button", class: "filter-chip ml-2", "aria-pressed": String(onlyFlagged), onClick: () => { onlyFlagged = !onlyFlagged; draw(); } }, "Only flagged"),
      el("span", { class: "text-[12px] text-text-muted ml-auto" }, `${rows.length} of ${endpoints.conns.length} connection facts`),
    ]));
    const head = el("tr", {}, Object.keys(cols).map((k) => el("th", { "aria-sort": sortKey === k ? (sortDir > 0 ? "ascending" : "descending") : "none" },
      el("button", { type: "button", class: "cor-sort", onClick: () => { sortDir = sortKey === k ? -sortDir : 1; sortKey = k; draw(); } }, `${k}${sortKey === k ? (sortDir > 0 ? " ▲" : " ▼") : ""}`))));
    const body = rows.map((f) => {
      const F = f.Fields, m = matches.get(f);
      return el("tr", { class: "cor-link", tabindex: "0", "data-opens-step": "", onClick: () => openRecord(f), onKeydown: (e) => { if (e.key === "Enter") openRecord(f); } }, [
        el("td", {}, el("code", {}, progOf(F))),
        el("td", { class: "tabular-nums" }, F.pid ?? "—"),
        el("td", {}, el("code", { class: "text-text-secondary" }, F.local_address ?? "—")),
        el("td", {}, el("code", { class: "text-text-secondary" }, F.remote_address ?? "—")),
        el("td", {}, F.state ?? "—"),
        el("td", {}, m ? el("span", { class: "inline-flex items-center gap-2" }, [severityBadge(m.tier), el("span", { class: "text-text-secondary" }, m.text)]) : "—"),
      ]);
    });
    const empty = [el("tr", {}, el("td", { colspan: "6", class: "text-text-muted" }, "No connection matches the filters."))];
    const table = resizableTable("cor-tbl", head, body.length ? body : empty, tableWidths);
    tableEl = table;
    const scroller = el("div", { class: "cor-tscroll" }, table);
    tableBox.appendChild(scroller);
    const controls = body.length ? pager(body, scroller) : null;
    if (controls) tableBox.appendChild(controls);
  };
  draw();
}
