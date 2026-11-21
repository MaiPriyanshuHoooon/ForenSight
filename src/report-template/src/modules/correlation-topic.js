import { leaf } from "./correlation-ui.js";

// Topic links between merged cards: a shared name stem, hash, drop folder, download source or remote session joins cards into one topic.

const GENERIC = new Set(["setup", "update", "install", "installer", "helper", "tool", "file", "document", "notes", "invoice", "copy", "new", "data", "sync", "temp", "test", "config", "backup"]);
/** The name without extension, split on - _ . digits and spaces. */
export const stemTokens = (name) => leaf(name).replace(/(?<=.)\.[a-z][a-z0-9]{1,4}$/i, "").toLowerCase().split(/[-_.\s\d]+/).filter(Boolean);
const dirOf = (p) => String(p).replace(/\\/g, "/").replace(/\/[^/]*$/, "").toLowerCase();
const GENERIC_DIR = /(^|\/)(downloads|desktop|documents|temp|tmp|public)$|^(c:)?\/users\/[^/]+$|^\/home\/[^/]+$|^\/(var\/tmp|usr\/(local\/)?(s?bin)|s?bin|root)$|\/windows(\/system32)?$|\/program files( \(x86\))?$/;
const hostOf = (u) => /^[a-z][a-z0-9+.-]*:\/\/([^/\s]+)/i.exec(String(u ?? ""))?.[1]?.toLowerCase() ?? "";
const HASHES = ["sha256", "md5", "sha1"];

/** The trace keys of one card: [{ kind, key, show }]. name is the object's file name (null for an account or concealment card); path its full path; rows the artifacts citing it. */
export function traceKeys(name, path, rows) {
  const out = [];
  if (name) {
    const t = stemTokens(name);
    if (t[0] && t[0].length >= 4 && !GENERIC.has(t[0])) out.push({ kind: "name", key: `s:${t[0]}`, show: t[0] });
    if (t.length >= 2 && !GENERIC.has(t[0]) && !GENERIC.has(t[1]) && t[0].length < 4) out.push({ kind: "name", key: `p:${t[0]}-${t[1]}`, show: /^[^-_.\s]+[-_.\s][^-_.\s]+/.exec(leaf(name))?.[0] ?? `${t[0]}-${t[1]}` });
    const d = path ? dirOf(path) : "";
    if (d && !GENERIC_DIR.test(d)) out.push({ kind: "folder", key: `d:${d}`, show: String(path).replace(/[\\/][^\\/]*$/, "") });
  }
  for (const r of rows) {
    const F = r.Fields ?? {};
    for (const h of HASHES) { const v = String(F[h] ?? "").toLowerCase(); if (v.length >= 32 && !/^0+$/.test(v)) out.push({ kind: "hash", key: `h:${v}`, show: v }); }
    const host = hostOf(F.source_url);
    if (host && !/^(localhost|127\.|\[?::1\]?)/.test(host)) out.push({ kind: "source", key: `u:${host}`, show: host });
    if (/^RDP Sessions$/i.test(r.SubArtifact ?? "") && F.data_SessionID) out.push({ kind: "session", key: `r:${F.user_account}|${F.data_Address}|${F.data_SessionID}`, show: String(F.user_account ?? "") });
  }
  return out;
}

/** Union-find over cards: keysOf(card) gives trace keys. Returns groups (arrays of card indices, list order) with the links that joined them. */
export function topicGroups(cards, keysOf) {
  const parent = cards.map((_, i) => i), find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const seen = new Map(), links = [];
  cards.forEach((c, i) => {
    for (const k of keysOf(c, i)) {
      const at = seen.get(k.key);
      if (at == null) { seen.set(k.key, i); continue; }
      if (at !== i) { parent[find(i)] = find(at); links.push({ a: at, b: i, kind: k.kind, show: k.show }); }
    }
  });
  const by = new Map();
  cards.forEach((_, i) => { const r = find(i); by.set(r, [...(by.get(r) ?? []), i]); });
  return [...by.values()].filter((g) => g.length > 1).map((g) => ({ idx: g, links: links.filter((l) => g.includes(l.a)) }));
}
