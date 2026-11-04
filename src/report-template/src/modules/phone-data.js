// One person-keyed dataset for the phone visualisations, computed from the injected facts (port of the approved demo's udata.py / prep_base.py).
// People are labelled by saved name, else the raw number. Money is NOT per person: it belongs to the sender of a bank/UPI text.
import { toLocal } from "./correlation-ui.js";

export const DAYS = 86400;
const CH_ORDER = ["Phone", "WhatsApp", "Instagram", "FaceTime"];
const DIRS = { incoming: 0, outgoing: 1, missed: 2, rejected: 2, blocked: 2 };

const OTP_RE = /\bOTP\b|one[- ]time|verification code|passcode|\bcode\b.{0,20}\b\d{4,8}\b|\b\d{4,8}\b.{0,25}\b(code|otp)\b/i;
const AMT_RE = /(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)/i;
const DEBIT_RE = /\b(debited|spent|paid|sent|withdrawn|purchase|payment of|txn of)\b/i;
const CREDIT_RE = /\b(credited|received|deposited|refund(?:ed)?)\b/i;
const ACCT_RE = /\b(a\/c|acct|account|upi|card|bank|vpa|neft|imps)\b/i;
const PROMO_RE = /\b(offer|off on|discount|cashback|pre-?approved|loan|apply|limit|win|click|download|reward|emi|due|bill|statement|min(?:imum)? amt|recharge|valid)\b/i;
const PAYEE_RES = [
  /\bto\s+(?!your\b|a\/c\b|account\b)([A-Za-z0-9][\w .&@-]{2,30}?)\s+(?:on|ref|upi|via|txn)\b/i,
  /\bat\s+(?!\d)([A-Za-z][\w .&@-]{2,30}?)\s+(?:on|ref|upi|via|using|\.|avl|bal)/i,
  /\bVPA\s+([\w.-]+@\w+)/i,
  /\b(?:trf|transfer(?:red)?|paid|sent)\s+to\s+([A-Za-z0-9][A-Za-z0-9 .&_-]{2,28}?)(?=\s+(?:on|Ref|UPI|via|from|using|\.|,|-)|[.,]|$)/i,
  /\b(?:at|to|from|by)\s+([A-Za-z0-9][A-Za-z0-9 .&_@-]{2,28}?)(?=\s+(?:on|Ref|UPI|via|using|Avl|Avbl|Bal|\.|,)|[.,]|$)/i,
  /\bInfo[:\- ]+(?:UPI\/)?(?:[A-Za-z]+\/)?(?:\d+\/)?([A-Za-z0-9 .&_@-]{3,28})/i,
];

const digits = (s) => String(s ?? "").replace(/\D/g, "");
const hasAlpha = (s) => /[A-Za-z]/.test(s);

/** Stable identity of a number or sender id: last 10 digits, or the upper-cased sender id. */
export function pkey(raw) {
  if (hasAlpha(raw) && !/^[\d+\-\s()]+$/.test(raw)) return `S:${raw.trim().toUpperCase()}`;
  const d = digits(raw);
  return d.length >= 7 ? `N:${d.slice(-10)}` : `R:${raw.trim()}`;
}

/** "VK-HDFCBK-S" -> "HDFCBK": the bank behind a sender id, operator prefix and suffix dropped. */
export function senderLabel(c) {
  return String(c ?? "").replace(/^[A-Za-z]{2}-/, "").replace(/-[A-Za-z]$/, "").toUpperCase();
}

/** Money read from one bank/UPI text, or null when it is an OTP, a promotion or has no amount. */
export function parseMoney(body) {
  if (OTP_RE.test(body)) return null;
  const m = AMT_RE.exec(body);
  if (!m || !ACCT_RE.test(body)) return null;
  const deb = DEBIT_RE.exec(body), cre = CREDIT_RE.exec(body);
  if (!deb && !cre) return null;
  if (PROMO_RE.test(body) && !/\b(debited|credited)\b/i.test(body)) return null;
  const kind = deb && (!cre || deb.index < cre.index) ? "debit" : "credit";
  let payee = "";
  for (const r of PAYEE_RES) {
    const pm = r.exec(body);
    if (pm) { payee = pm[1].trim().replace(/^[ .\-_]+|[ .\-_]+$/g, ""); break; }
  }
  return { kind, amt: parseFloat(m[1].replace(/,/g, "")), payee: payee.slice(0, 30) };
}

const epoch = (s) => { const t = Date.parse(s ?? ""); return Number.isNaN(t) ? null : Math.floor(t / 1000); };

/** Local-time facets of an epoch second in the report's display zone (re-run when the zone flips). */
export function localize(ds) {
  const f = (t) => {
    const l = Math.floor(toLocal(t * 1000) / 1000), dn = Math.floor(l / DAYS);
    return { dn, hr: Math.floor((l % DAYS) / 3600), wd: (dn + 3) % 7, mi: new Date(l * 1000).getUTCFullYear() * 12 + new Date(l * 1000).getUTCMonth() };
  };
  for (const e of ds.EV) Object.assign(e, f(e.t));
  for (const x of ds.TX) Object.assign(x, f(x.t));
}

let memo = null;
/** The dataset for this exhibit's facts, built once and shared by every phone view. */
export function phoneDataset(facts) {
  if (memo?.facts !== facts) memo = { facts, ds: buildPhoneDataset(facts) };
  return memo.ds;
}

/** Builds the dataset from every fact; `{ empty: true }` when the scan holds no phone calls or messages. */
export function buildPhoneDataset(facts) {
  const mob = facts.filter((f) => f.ModuleId?.startsWith("mobile."));
  const of = (name) => mob.filter((f) => f.SubArtifact === name).map((f) => f.Fields ?? {});
  const callRows = [...of("Call Log"), ...of("WhatsApp Calls")], msgRows = [...of("Messages"), ...of("WhatsApp Messages")];
  if (!callRows.length && !msgRows.length) return { empty: true, P: [], C: [], M: [], EV: [], TX: [], CH: [], cor: null };

  const contacts = new Map();
  for (const k of of("Contacts"))
    for (const x of String(k.phone_numbers ?? "").split(/[;,|\n]/))
      if (digits(x).length >= 7 && k.name && !contacts.has(pkey(x))) contacts.set(pkey(x), k.name);

  const apps = new Map();
  for (const c of callRows) if (c.app) apps.set(c.app, (apps.get(c.app) ?? 0) + 1);
  const CH = [...CH_ORDER.filter((a) => apps.has(a) || a === "Phone"), ...[...apps].filter(([a]) => !CH_ORDER.includes(a)).sort((a, b) => b[1] - a[1]).map(([a]) => a)];

  const P = [], idx = new Map();
  const pid = (raw, name) => {
    const key = pkey(raw);
    if (!idx.has(key)) { idx.set(key, P.length); P.push({ key, raw, name: "" }); }
    const p = P[idx.get(key)], nm = name || contacts.get(key) || "";
    if (nm && !p.name) p.name = nm;
    return idx.get(key);
  };

  const ts = (a, b) => (a.t - b.t);
  const calls = callRows.map((c) => ({ t: epoch(c.timestamp_utc), c })).filter((x) => x.t != null && (x.c.counterpart ?? "").trim()).sort(ts);
  const C = calls.map(({ t, c }) => ({ t, p: pid(c.counterpart.trim(), c.counterpart_name), ch: Math.max(0, CH.indexOf(c.app)), d: DIRS[c.direction] ?? 0, u: Math.trunc(Number(c.duration_seconds) || 0) }));

  const hitList = facts.filter((f) => f.ModuleId === "analyzers.keywordhash" && (f.Fields?.sourceSubArtifact === "Messages" || f.Fields?.sourceSubArtifact === "WhatsApp Messages") && f.Fields?.matchedValue)
    .map((f) => [f.Fields.matchedValue, f.Fields.entityType || "REGEX", f.Severity]);
  const msgs = msgRows.map((m) => ({ t: epoch(m.timestamp_utc), m })).filter((x) => x.t != null).sort(ts);
  const M = [], TX = [], seen = [];
  for (const { t, m } of msgs) {
    const body = m.body ?? "", raw = (m.counterpart ?? "").trim();
    if (hasAlpha(raw)) {
      const mon = parseMoney(body);
      if (!mon) continue;
      let payee = mon.payee.replace(/\s+for\s+.*$/i, "");
      if (/^(Rs\.?|INR)/i.test(payee)) payee = "";
      const x = { t, k: mon.kind === "debit" ? "o" : "i", a: mon.amt, p: payee, b: senderLabel(raw) };
      if (seen.some((y) => y.k === x.k && y.a === x.a && y.b === x.b && x.t - y.t >= 0 && x.t - y.t < 900)) { seen.push(x); continue; }
      seen.push(x); TX.push(x);
    } else if (raw) {
      M.push({ t, p: pid(raw, null), o: m.direction === "outgoing" ? 1 : 0, b: body, h: hitList.filter(([v]) => body.includes(v)) });
    }
  }
  for (const p of P) p.k = p.name ? "s" : hasAlpha(p.raw) ? "b" : "u";

  const SMS = CH.length;
  const EV = [...C.map((c) => ({ ...c, m: 0 })), ...M.map((m) => ({ t: m.t, p: m.p, ch: SMS, d: m.o, u: 0, m: 1, b: m.b, h: m.h }))].sort(ts);
  if (!EV.length) return { empty: true, P: [], C: [], M: [], EV: [], TX: [], CH: [], cor: null };
  const PP = P.map((p, i) => ({ id: i, l: p.name || p.raw, name: p.name, raw: p.raw, k: p.k, saved: !!p.name }));
  const ds = { empty: false, CH, SMS, PP, EV, CALLS: EV.filter((e) => !e.m), PEV: PP.map(() => []), TX, cor: coverage(facts) };
  ds.EV.forEach((e) => ds.PEV[e.p].push(e));
  localize(ds);
  ds.ST = stats(ds);
  return ds;
}

/** Re-derives the local-time facets and per-person totals after the display zone flips. */
export function relocalize(ds) { localize(ds); ds.ST = stats(ds); }

function stats(ds) {
  const ST = ds.PP.map(() => ({ ci: 0, co: 0, cm: 0, talk: 0, long: 0, conn: 0, mi: 0, mo: 0, first: 1e12, last: 0, ch: {}, h: new Array(24).fill(0), night: 0, n: 0, mon: {} }));
  const name = (i) => (i === ds.SMS ? "SMS" : ds.CH[i]);
  for (const e of ds.EV) {
    const s = ST[e.p];
    s.n++; s.first = Math.min(s.first, e.t); s.last = Math.max(s.last, e.t);
    s.ch[name(e.ch)] = (s.ch[name(e.ch)] ?? 0) + 1; s.h[e.hr]++; s.mon[e.mi] = (s.mon[e.mi] ?? 0) + 1;
    if (e.m) { if (e.d) s.mo++; else s.mi++; continue; }
    if (e.d === 0) s.ci++; else if (e.d === 1) s.co++; else s.cm++;
    if (e.hr < 6) s.night++;
    if (e.u > 0) { s.conn++; s.talk += e.u; s.long = Math.max(s.long, e.u); }
  }
  return ST;
}

/** Phone correlation rules (COR-PH*) from the coverage record: how many had data, how many did not. */
function coverage(facts) {
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  if (!cov) return null;
  let rules = [];
  try { rules = JSON.parse(cov.Fields.rules ?? "[]"); } catch { rules = []; }
  const R = rules.filter((r) => /^COR-PH/.test(r.rule_id ?? "")).map((r) => ({ n: r.name, ok: !/\b0 rows|not evaluable|did not run/.test(r.status ?? ""), why: r.checked ?? "", found: Number(r.found) || 0 }));
  const F = cov.Fields;
  return { R, acts: Number(F.dated_acts_counted) || 0, span: F.checked_span ?? "", src: F.checked_sources ?? "", linked: Number(F.linked_findings) || 0, unlinked: Number(F.unlinked_signals) || 0 };
}
