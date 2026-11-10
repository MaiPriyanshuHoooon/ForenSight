// Display sanitiser for free text out of seized data: C0 controls (except tab and newline) are dropped, a NUL shows as a middle dot, runs collapse. Display only; exports keep the raw value.
const NUL_RUN = /\u0000+/g;
const CTRL = /[\u0001-\u0008\u000B-\u001F\u007F]+/g;
export function cleanText(s) {
  if (s == null) return s;
  const t = String(s);
  return t.replace(NUL_RUN, "·").replace(CTRL, "").replace(/(?:·\s*){2,}/g, "· ");
}
