// Phone dashboard pieces: the findings hero without a verdict, the order-of-work tiles from the phone's findings, and the Money, Calls and Messages cards. Same components as the laptop dashboard.
import { el, fmtN } from "../../modules/dom.js";
import { indicatorCheck } from "../../modules/phone.js";
import { severityTier } from "../../modules/theme.js";
import { uniqueFindings, tierCounts } from "../screens/critical.js";
import { icon } from "../shell/icons.js";
import { card } from "../shell/ui.js";
import { mrow, group } from "./flow.js";
import { openPerson } from "../screens/device.js";
import { storeNames } from "../views/archetypes/people.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const NAME = { "credentials-secrets": "Credentials and secrets", "identity-documents": "Identity documents", "social-handles": "Social handles", IMEI: "Device-identifier patterns (IMEI)", JWT: "Session tokens (JWT)", API_KEY: "Access keys and API tokens", CLOUD_ACCESS_KEY: "Access keys and API tokens", CREDIT_CARD: "Card numbers", IN_AADHAAR: "Aadhaar numbers", IN_PAN: "PAN numbers", IN_UPI_ID: "UPI IDs", PHONE_NUMBER: "Phone numbers", EMAIL_ADDRESS: "Email addresses", PASSPORT_NUMBER: "Passport numbers", SOCIAL_MEDIA_HANDLE: "Social-media handles", TELEGRAM_HANDLE: "Telegram handles", CRYPTO: "Crypto wallet addresses", BANK_ACCOUNT_NUMBER: "Bank account numbers", PAYMENT_GATEWAY_LINK: "Payment links", MAC_ADDRESS: "MAC addresses", GPS_COORDINATES: "GPS coordinates", IP_ADDRESS: "IP addresses", SIM_ICCID: "SIM card serial numbers (ICCID)" };
const inr = (n) => `₹${Math.round(n).toLocaleString("en-IN")}`;
const hm = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : `${Math.floor(s / 60)}m`);
const stat = (n, label) => el("span", { class: "chip" }, [el("b", { class: "num" }, typeof n === "number" ? fmtN(n) : n), label]);
const goBtn = (href, label, app) => el("button", { type: "button", class: "btn ghost", title: label, "aria-label": label, onClick: () => app.go(href) }, ["Open", icon("chevron")]);
/** A dashboard card: title and an Open link on one row, the subtitle on its own full-width line below. */
const tcard = (title, sub, body, right) => {
  const c = card(title, null, el("div", {}, [sub ? el("p", { class: "sub t-subhead c-3", style: "margin:calc(var(--s2) * -1) 0 var(--s4)" }, sub) : null, body]), right);
  c.querySelector("h3").style.whiteSpace = "nowrap";
  return c;
};

/** Findings of the scan: the analyzers' keyword and pattern hits plus correlated findings, by severity. */
export function findingsOf(facts, os) {
  const uniq = new Set(uniqueFindings(facts, os)), hits = facts.filter((f) => f.ModuleId === "analyzers.keywordhash" && f.Severity && uniq.has(f)), corr = facts.filter((f) => f.SubArtifact === "Correlated Finding" && f.Severity);
  const by = { critical: 0, high: 0, medium: 0, low: 0 }; hits.forEach((f) => by[severityTier(f)]++);
  return { hits, corr, by };
}

/** counts for buildVerdict's no-verdict hero, from real findings only. */
export function heroCounts(app, facts, nCorr) {
  const os = app.meta?.HostOs, { corr } = findingsOf(facts, os), by = tierCounts(facts, os), all = by.critical + by.high + by.medium + by.low, chk = indicatorCheck(app.footprint, facts);
  const crit = by.critical; // unique findings, encryption and live-indicator items included
  const device = app.meta.EvidenceSource?.Kind === "iPhone" ? "iPhone" : "Android phone";
  const findings = nCorr ?? corr.length;
  return { critical: crit, findings, noVerdict: { device, critical: crit, findings, line: "", check: chk ? { clean: `Spyware indicator check: no match${chk.factsChecked ? ` in ${fmtN(chk.factsChecked)} artifacts` : ""}.`, hit: `Spyware indicator check: ${fmtN(chk.hits.length)} indicator ${chk.hits.length === 1 ? "match" : "matches"}.`, "not-run": "Spyware indicator check: not run." }[chk.state] : null,
    meters: ["critical", "high", "medium", "low"].map((t) => ({ name: `${t[0].toUpperCase()}${t.slice(1)} findings`, n: by[t], of: all, tier: t, go: "#/critical" })) } };
}

/** The numbered tiles of "What needs a look first": High and Medium findings grouped by what they found, worst and largest first. */
export function lookFirst(app, facts, nCorr) {
  const { hits, corr } = findingsOf(facts, app.meta?.HostOs), g = new Map();
  const when = (f) => { for (const v of Object.values(f.Fields ?? {})) if (typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v)) { const t = Date.parse(v); if (!Number.isNaN(t)) return t; } return 0; };   // newest dated field, 0 when undated
  for (const f of hits) {
    const t = severityTier(f); if (RANK[t] < 1) continue;
    const k = NAME[f.Fields?.entityType ?? f.Fields?.listName] ?? String(f.Fields?.entityType ?? f.Fields?.listName ?? f.SubArtifact), o = g.get(k) ?? { k, n: 0, t, src: new Map(), f, items: [] };
    o.items.push(f); o.n++; if (RANK[t] > RANK[o.t]) { o.t = t; o.f = f; } const sa = f.Fields?.sourceSubArtifact ?? f.SubArtifact; o.src.set(sa, (o.src.get(sa) ?? 0) + 1); g.set(k, o);
  }
  const tiles = [...g.values()].sort((a, b) => RANK[b.t] - RANK[a.t] || b.n - a.n).map((o) => ({ title: o.k, why: `${fmtN(o.n)} ${o.t[0].toUpperCase()}${o.t.slice(1)} in ${[...o.src].sort((a, b) => b[1] - a[1])[0][0]}`, go: () => { const l = o.items.sort((a, b) => RANK[severityTier(b)] - RANK[severityTier(a)] || when(b) - when(a)); app.openRecord(l[0], { title: l[0].SubArtifact, siblings: l }); }, t: o.t }));   // the drawer steps through every item the count counts
  const m = nCorr === 0 ? [] : corr.filter((f) => RANK[severityTier(f)] >= 1);
  if (m.length) { const kinds = new Set(m.map((f) => String(f.Fields?.title ?? "").replace(/:.*/, ""))); tiles.push({ title: [...kinds][0] || "Correlated Findings", why: `${fmtN(m.length)} correlated finding${m.length === 1 ? "" : "s"} to review`, go: () => app.go("#/correlation"), t: "medium" }); }
  tiles.sort((a, b) => RANK[b.t] - RANK[a.t]);
  const rows = tiles.slice(0, 8);
  return { counts: tierCounts(facts, app.meta?.HostOs), list: rows.length ? el("ol", { class: "order", style: "margin:0;padding:0" }, rows.map((a, i) => el("li", {}, el("button", { type: "button", class: "otile", onClick: a.go }, [el("span", { class: "n" }, String(i + 1)), el("b", {}, a.title), el("span", { class: "d" }, a.why)])))) : null };
}

const noNum = (row) => { row.querySelector("b.num")?.remove(); return row; };
const foot = (t) => el("p", { class: "t-footnote c-3", style: "margin:var(--s3) var(--s4) 0" }, t);
const sub = (f, name) => `#/m/${encodeURIComponent(f.find((x) => x.SubArtifact === name)?.ModuleId ?? "mobile.ios")}/${encodeURIComponent(name)}`;

/** Money in and out, Calls and Messages in the laptop's card style. */
export function trio(app, facts, ds) {
  const out = [];
  const TX = ds.empty ? [] : ds.TX, o = TX.filter((x) => x.k === "o"), i = TX.filter((x) => x.k === "i"), sum = (l) => l.reduce((s, x) => s + x.a, 0);
  if (TX.length) {
    const by = new Map(); o.forEach((x) => { const r = by.get(x.b) ?? { b: x.b, n: 0, a: 0 }; r.n++; r.a += x.a; by.set(x.b, r); });
    const top = [...by.values()].sort((a, b) => b.a - a.a).slice(0, 4), mx = Math.max(1, ...top.map((r) => r.a)), ipo = i.filter((x) => /IPO/i.test(x.b));
    out.push(tcard("Financial Activity", `${fmtN(TX.length)} transactions`, el("div", {}, [el("div", { class: "acal-notes" }, [stat(inr(sum(o)), "out"), stat(inr(sum(i)), "in"), stat(o.length, "debits"), stat(i.length, "credits")]),
      group("Money Out by Sender", top.map((r) => mrow(r.b, `${inr(r.a)} out`, r.n, () => app.go("#/money"), r.a / mx))),
      ipo.length ? foot(`${fmtN(ipo.length)} of the ${fmtN(i.length)} credits are IPO notices (${inr(sum(ipo))}).`) : null].filter(Boolean)), goBtn("#/money", "Open Financial Activity", app)));
  }
  if (!ds.empty && ds.CALLS.length) {
    const per = new Map(); for (const e of ds.CALLS) { const r = per.get(e.p) ?? { p: e.p, n: 0, m: 0, t: 0 }; r.n++; r.t += e.u; if (e.d === 2) r.m++; per.set(e.p, r); }
    const top = [...per.values()].sort((a, b) => b.n - a.n).slice(0, 4), mx = top[0].n, miss = ds.CALLS.filter((e) => e.d === 2).length, uns = [...per.values()].filter((r) => !ds.PP[r.p].saved);
    out.push(tcard("Call Logs", `${fmtN(ds.CALLS.length)} calls, ${fmtN(per.size)} people`, el("div", {}, [el("div", { class: "acal-notes" }, [stat(ds.CALLS.length - miss, "answered or made"), stat(miss, "missed"), stat(hm(ds.CALLS.reduce((s, e) => s + e.u, 0)), "talk time"), stat(uns.length, "not in contacts")]),
      group("Most Frequent", top.map((r) => mrow(ds.PP[r.p].l, [`${fmtN(r.m)} missed`, r.t >= 60 ? `${hm(r.t)} talk` : null].filter(Boolean).join(" · "), r.n, () => openPerson(app, ds, r.p), r.n / mx)))]), goBtn("#/calls", "Open Call Logs", app)));
  }
  // the report may carry only the newest rows of a big table; the true total is in the truncation list
  const real = (name, n) => app.truncations?.find((t) => t.SubArtifact === name)?.Total ?? n;
  const wa = facts.filter((f) => f.SubArtifact === "WhatsApp Messages"), sms = facts.filter((f) => f.SubArtifact === "Messages");
  if (wa.length || sms.length) {
    // chats rank WhatsApp when there is any, else the SMS threads (an Android phone with no WhatsApp)
    const lead = wa.length ? "WhatsApp Messages" : "Messages", src = wa.length ? wa : sms, ch = new Map(); src.forEach((f) => { const k = f.Fields?.chat_name || f.Fields?.counterpart_name || f.Fields?.counterpart; if (k) ch.set(k, (ch.get(k) ?? 0) + 1); });
    const top = [...ch].sort((a, b) => b[1] - a[1]).slice(0, 4), mx = top[0]?.[1] ?? 1, groups = facts.filter((f) => f.SubArtifact === "WhatsApp Group Summary").length, kept = src.length, all = real(lead, kept);
    const stats = wa.length ? [stat(real("WhatsApp Messages", wa.length), "WhatsApp"), stat(ch.size, "chats"), stat(groups, "groups"), stat(real("Messages", sms.length), "SMS")] : [stat(ch.size, "senders and chats")];
    out.push(tcard("Messages", wa.length ? `${fmtN(real("WhatsApp Messages", wa.length) + real("Messages", sms.length))} messages` : `${fmtN(real("Messages", sms.length))} SMS messages`, el("div", {}, [el("div", { class: "acal-notes" }, stats),
      group(wa.length ? "Busiest WhatsApp chats" : "Busiest SMS senders and chats", top.map(([k, n]) => mrow(k, null, n, () => app.go(sub(facts, lead)), n / mx)))].filter(Boolean)), goBtn(sub(facts, lead), wa.length ? "Open WhatsApp Messages" : "Open Messages", app)));
  }
  return out;
}

/** Apps, pictures and address book as a second row of cards; only for sub-artifacts the phone really has (Android names). */
export function trio2(app, facts) {
  const out = [], of = (n) => facts.filter((f) => f.SubArtifact === n), ms = (v) => Date.parse(v ?? "");
  const use = of("App Usage"), media = of("Media"), con = of("Contacts"), real = (name, n) => app.truncations?.find((t) => t.SubArtifact === name)?.Total ?? n;
  if (use.length) {
    const by = new Map(); for (const f of use) { const k = f.Fields?.application || f.Fields?.package; if (!k) continue; const r = by.get(k) ?? { k, n: 0, s: 0 }; r.n++; r.s += Number(f.Fields.duration_seconds) || 0; by.set(k, r); }
    const top = [...by.values()].sort((a, b) => b.s - a.s).slice(0, 4), mx = Math.max(1, top[0]?.s ?? 1);
    out.push(tcard("App Usage", `${fmtN(real("App Usage", use.length))} sessions`, el("div", {}, [el("div", { class: "acal-notes" }, [stat(hm(use.reduce((x, f) => x + (Number(f.Fields?.duration_seconds) || 0), 0)), "in foreground"), stat(by.size, "apps")]),
      group("Most Time in Foreground", top.map((r) => noNum(mrow(r.k, `${hm(r.s)} · ${fmtN(r.n)} sessions`, 0, () => app.go(sub(facts, "App Usage")), r.s / mx))))]), goBtn(sub(facts, "App Usage"), "Open App Usage", app)));
  }
  if (media.length) {
    const by = new Map(); for (const f of media) { const k = f.Fields?.album || "No album"; by.set(k, (by.get(k) ?? 0) + 1); }
    const top = [...by].sort((a, b) => b[1] - a[1]).slice(0, 4), mx = top[0][1], vid = media.filter((f) => /^video/i.test(f.Fields?.mime_type ?? "")).length, shot = media.filter((f) => /screenshot/i.test(f.Fields?.album ?? "")).length;
    out.push(tcard("Media", `${fmtN(real("Media", media.length))} pictures and videos`, el("div", {}, [el("div", { class: "acal-notes" }, [stat(media.length - vid, "pictures"), stat(vid, "videos"), stat(shot, "screenshots")]),
      group("Largest Albums", top.map(([k, n]) => mrow(k, null, n, () => app.go(sub(facts, "Media")), n / mx)))]), goBtn(sub(facts, "Media"), "Open Media", app)));
  }
  if (con.length && out.length) { // iPhone keeps its own layout: contacts only join the apps and media row
    const num = con.filter((f) => f.Fields?.phone_numbers).length, star = con.filter((f) => f.Fields?.starred === "true").length, by = new Map(); con.forEach((f) => { for (const k of storeNames(f.Fields?.account_type || "Unknown")) by.set(k, (by.get(k) ?? 0) + 1); });
    const top = [...by].sort((a, b) => b[1] - a[1]).slice(0, 4), mx = top[0][1];
    out.push(tcard("Contacts", `${fmtN(real("Contacts", con.length))} contacts`, el("div", {}, [el("div", { class: "acal-notes" }, [stat(num, "with a number"), stat(star, "starred")]),
      group("Saved In", top.map(([k, n]) => mrow(k, null, n, () => app.go(sub(facts, "Contacts")), n / mx)))]), goBtn(sub(facts, "Contacts"), "Open Contacts", app)));
  }
  return out;
}
