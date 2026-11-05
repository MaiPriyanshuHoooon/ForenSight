// Pure chat model: threads and conversations from message facts. No DOM, so node tests can import it.

const DIGITS = /\D/g;

/** Stable identity of a phone number (last 10 digits) or id string; used to join calls to 1:1 chats. */
export function peerKey(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  const d = s.replace(DIGITS, "");
  return d.length >= 7 && !/[A-Za-z]/.test(s) ? `N:${d.slice(-10)}` : `S:${s.toLowerCase()}`;
}

const OUTBOUND = new Set(["outgoing", "draft", "failed", "queued"]);
export const isOutbound = (f) => OUTBOUND.has(f.direction);
export const isDeleted = (f) => f.deleted === "true" || /^deleted/i.test(f.message_type ?? "");
export const isGroup = (f) => f.chat_type === "group";
const filled = (v) => v != null && v !== "";

/** A fact the analyzers cited or scored (finding_refs is how a table row links to its findings). */
export function hasHit(fact) {
  return filled(fact.Fields?.finding_refs) || filled(fact.Severity);
}

/** Who said it, for a group's incoming bubbles. */
export function senderOf(f) {
  return f.counterpart_name || f.sender_chosen_name || f.counterpart || f.whatsapp_id || "";
}

/** What kind of bubble this message is. */
export function bubbleKind(f) {
  if (isDeleted(f)) return "deleted";
  if (/call/i.test(f.message_type ?? "")) return "call";
  if (filled(f.gps_latitude) && filled(f.gps_longitude)) return "location";
  if (filled(f.attachment_names) || filled(f.attachment_type) || filled(f.media_title) || filled(f.attachment_count)) return "attach";
  return "text";
}

/** The searchable text of one message, lowercased once and cached on the item. */
export function textOf(f) {
  return [f.body, f.attachment_names, f.media_title, f.shared_contact].filter(filled).join(" ");
}

function previewOf(f) {
  if (isDeleted(f)) return "This message was deleted";
  if (filled(f.body)) return f.body;
  return f.message_type ?? f.attachment_names ?? "";
}

/** Threads from the (already filtered) table rows: one pass, no sorting of messages yet. */
export function buildThreads(entries) {
  const map = new Map();
  for (const entry of entries) {
    const f = entry.fact.Fields ?? {};
    const key = filled(f.thread_id) ? `${entry.fact.ModuleId}:${f.thread_id}` : `${entry.fact.ModuleId}:c:${peerKey(f.counterpart) || f.chat_name || "?"}`;
    let t = map.get(key);
    if (!t) {
      t = { key, group: false, name: "", chatName: "", peer: "", warn: "", n: 0, del: 0, hits: 0, lastTs: -Infinity, preview: "", items: [] };
      map.set(key, t);
    }
    t.items.push(entry);
    t.n++;
    if (isDeleted(f)) t.del++;
    if (hasHit(entry.fact)) t.hits++;
    if (isGroup(f)) t.group = true;
    if (!t.chatName && filled(f.chat_name)) t.chatName = f.chat_name;
    if (!t.warn && filled(f.name_warning)) t.warn = f.name_warning;
    if (!t.name && filled(f.counterpart_name)) t.name = f.counterpart_name;
    if (!t.peer && filled(f.counterpart) && !isGroup(f)) t.peer = f.counterpart;
    const ts = entry.ts ?? 0;
    if (ts >= t.lastTs) { t.lastTs = ts; t.preview = previewOf(f); }
  }
  const list = [...map.values()];
  for (const t of list) {
    t.title = t.group ? t.chatName || "(unnamed group)" : t.chatName || t.name || t.peer || "(unknown)";
    t.subtitle = t.group ? "group chat" : t.peer;
    t.peerKey = t.group ? "" : peerKey(t.peer);
    t.haystack = `${t.title} ${t.subtitle} ${t.name}`.toLowerCase();
  }
  return list.sort((a, b) => b.lastTs - a.lastTs);
}

/** Events by thread key and 1:1 calls by peer key, from the sibling sub-artifacts. */
export function indexSiblings(events, calls) {
  const ev = new Map(), cl = new Map();
  for (const fact of events) {
    const f = fact.Fields ?? {};
    if (!filled(f.thread_id)) continue;
    const k = `${fact.ModuleId}:${f.thread_id}`;
    (ev.get(k) ?? ev.set(k, []).get(k)).push(fact);
  }
  for (const fact of calls) {
    const f = fact.Fields ?? {};
    if (f.group_call === "true") continue;
    const k = peerKey(f.counterpart || f.whatsapp_id);
    if (k) (cl.get(k) ?? cl.set(k, []).get(k)).push(fact);
  }
  return { ev, cl };
}

const tsOf = (fact) => { const t = Date.parse(fact.Fields?.timestamp_utc ?? ""); return Number.isNaN(t) ? 0 : t; };

/** A thread's chronological item list: messages, its group events and its calls, with day dividers. dayOf(ms) names the display-zone day. */
export function buildConversation(thread, siblings, dayOf) {
  const raw = thread.items.map((e) => ({ k: "m", ts: e.ts ?? tsOf(e.fact), fact: e.fact }));
  for (const fact of siblings?.ev.get(thread.key) ?? []) raw.push({ k: "e", ts: tsOf(fact), fact });
  if (thread.peerKey) for (const fact of siblings?.cl.get(thread.peerKey) ?? []) raw.push({ k: "c", ts: tsOf(fact), fact });
  raw.sort((a, b) => a.ts - b.ts);
  const out = [];
  let day = null, di = 0;
  for (const it of raw) {
    const d = it.ts ? dayOf(it.ts) : "";
    if (d !== day) { di = out.length; out.push({ k: "d", ts: it.ts, day: d, di }); day = d; }
    it.di = di;
    out.push(it);
  }
  return out;
}

/** Thread-list filter chips. */
export const CHIPS = [
  ["all", "All", () => true],
  ["one", "1:1", (t) => !t.group],
  ["grp", "Groups", (t) => t.group],
  ["del", "Has deleted", (t) => t.del > 0],
  ["hit", "Has hits", (t) => t.hits > 0],
];
