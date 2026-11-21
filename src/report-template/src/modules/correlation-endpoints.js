import { severityTier } from "./theme.js";
import { TIER_RANK, ABSENT } from "./correlation-ui.js";

// Network endpoints (gateway correlation-engine.md §3.10): a program → remote connection map, then every connection fact
// as a sortable, filterable, paged table. Read from the live connection table only; nothing is ever contacted.

const LISTEN_REMOTE = /^(0\.0\.0\.0|\*|::|\[::\]|)(:(0|\*))?$/;
export const isListen = (F) => ABSENT(F.remote_address) || LISTEN_REMOTE.test(F.remote_address) || F.state === "LISTEN";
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

export const progOf = (F) => (ABSENT(F.owner_command) ? (ABSENT(F.pid) ? "Program not identified" : `Process ${F.pid}`) : F.owner_command);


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



