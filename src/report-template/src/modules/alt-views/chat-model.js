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

