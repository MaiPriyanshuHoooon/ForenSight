// Critical Findings: every High or Critical finding. Critical splits into encryption (solid pill, lock) and live indicator (outlined, target).
import { loading } from "../shell/motion.js";
import { moduleLabel } from "../shell/names.js";
import { el, clear, ico, seg, chip, emptyState, fmt, plural, ct, lbl, sevPill } from "./evkit.js";
import "./dossier.css";
import "./critical.css";
import { severityTier } from "../../modules/theme.js";
import { icon } from "../shell/icons.js";
import { inPlace } from "../shell/ui.js";
import { thumbSrc } from "../views/ui.js";
import { volumeLabel } from "../../modules/mac-volumes.js";
import { landOn } from "../shell/kit.js";
let hostOs; // set by mount, read by the headline builder

let lightbox = null;
const baseName = (p) => String(p ?? "").split(/[\\/]/).filter(Boolean).pop() ?? "";
/** Photo lightbox for a finding; closes on Esc, the close button or a backdrop click, and focus returns to the opener. */
function open(src, f, opener) {
  const F = f.Fields ?? {}, path = F.path ?? F.file_path ?? "", kind = [f.SubArtifact, F.matchKind ?? F.entityType].filter(Boolean).join(" · "), matched = F.matchedValue ?? F.excerpt ?? "";
  if (!lightbox) {
    const img = el("img", { class: "lb-img", alt: "" }), cap = el("figcaption", { class: "lb-cap" });
    const x = el("button", { type: "button", class: "btn round lb-x", "aria-label": "Close Preview", onClick: () => lightbox.close() }, ico("close", 18));
    const d = el("dialog", { class: "lightbox", "aria-label": "Photo Preview" }, el("figure", { class: "lb-fig" }, [img, cap, x]));
    d.addEventListener("click", (e) => { if (e.target === d) d.close(); });
    d.addEventListener("close", () => d._opener?.focus?.({ preventScroll: true }));
    img.addEventListener("load", () => { const k = Math.min((Math.min(innerWidth * .88, 1100)) / img.naturalWidth, innerHeight * .7 / img.naturalHeight, 4); img.style.width = `${Math.round(img.naturalWidth * k)}px`; img.style.height = `${Math.round(img.naturalHeight * k)}px`; });
    document.body.appendChild(d); lightbox = Object.assign(d, { _img: img, _cap: cap });
  }
  lightbox._opener = opener; lightbox._img.removeAttribute("style"); lightbox._img.src = src; lightbox._img.alt = `Preview of ${baseName(path) || f.SubArtifact}`;
  lightbox._cap.replaceChildren(el("div", { class: "lb-name" }, ct(baseName(path)) || ct(f.SubArtifact) || "Image"), path ? el("div", { class: "lb-path mono" }, ct(String(path))) : null,
    el("div", { class: "lb-kind" }, [kind, matched ? ` · ${ct(String(matched)).slice(0, 160)}` : ""]));
  lightbox.showModal();
}
/** Thumbnail button, a sibling of the row's main button (never nested inside it); null when the finding has no decodable image. */
function thumb(f) {
  const F = f.Fields ?? {};
  const src = thumbSrc(F); // inline base64, else the thumbs/ file
  if (!src) return null;
  const img = el("img", { class: "thumb", src, alt: "" });
  const b = el("button", { type: "button", class: "thumb-btn", "aria-label": `Open a larger preview of ${baseName(F.path ?? F.file_path) || f.SubArtifact}`, onClick: () => open(src, f, b) }, img);
  img.addEventListener("error", () => b.remove(), { once: true });
  return b;
}

const ENTITY = { CREDIT_CARD: "Card number", IN_AADHAAR: "Aadhaar number", API_KEY: "API key", CRYPTO_SEED_PHRASE: "Seed phrase", CRYPTO: "Crypto address", "credentials-secrets": "Password or secret", IBAN_CODE: "Bank account (IBAN)", IN_GSTIN: "GST number", PAYMENT_GATEWAY_KEY: "Payment gateway key", IMEI: "Device IMEI", SIM_ICCID: "SIM number" };
const SECRET = /password|secret|token|api_?key|credential|private_?key|gateway_key|jwt|bearer/i, SEED = /seed|mnemonic|wallet|crypto/i;
const GROUPS = [["enc", "Encryption"], ["live", "Live Indicators"], ["secret", "Secrets and Passwords"], ["seed", "Seed Phrases and Wallets"], ["watch", "Indicator Matches"], ["pii", "Personal Data"], ["grant", "Access Grants"], ["corr", "Correlated Findings"], ["other", "Other Findings"]];
const TIERS = { low: 0, medium: 1, high: 2, critical: 3 };
/** The kind of finding, from its analyzer and sub-artifact. */
function groupOf(f) {
  const s = f.SubArtifact, e = f.Fields?.entityType ?? "";
  if (f.Severity === "CriticalFde" || f.ModuleId === "analyzers.encryption") return "enc";
  if (f.Severity === "CriticalIoc" || f.ModuleId === "analyzers.liveioc") return "live";
  if (s === "PII Hit") return SECRET.test(e) ? "secret" : SEED.test(e) ? "seed" : "pii";
  if (s === "Crypto Address Watchlist Hit") return "watch";
  if (s === "Hash Match" || s === "Regex Hit" || s === "Keyword Hit") return SECRET.test(f.Fields?.listName ?? "") ? "secret" : "watch";
  if (s === "Privacy Grant Risk") return "grant";
  if (s === "Correlated Finding") return "corr";
  return "other";
}
const LIST = { "credentials-secrets": "Password", "financial-crime-terms": "Financial crime term", "identity-documents": "Identity document", "social-handles": "Social media handle" };
const listName = (n) => LIST[n] ?? lbl(String(n));
const pick = (F, ...k) => { for (const x of k) if (F[x] != null && F[x] !== "" && F[x] !== "None") return String(F[x]); return ""; };
const val = (v) => String(v).replace(/\s+/g, " ").trim();
const dirOf = (p) => String(p).replace(/[\\/][^\\/]*$/, "") || String(p);
// the first path in a command line, quoted or bare; a cron schedule field like */17 is not a path
const pathIn = (s) => /"([^"]+)"/.exec(s)?.[1] ?? /(?<![^\s"'])((?:[A-Za-z]:\\|\/)[^\s"']+)/.exec(s)?.[1] ?? "";
const home = (p) => String(p).replace(/^\/Users\/[^/]+|^\/home\/[^/]+|^[A-Za-z]:\\Users\\[^\\]+/, "~");
/** One line as [before, matched value, after]: what it is, the value found, and where. The value is shown as stored, like main's tables. */
function headParts(f) {
  const F = f.Fields ?? {}, path = F.path ?? F.file_path, file = baseName(path), at = path ? ` found in ${home(path)}` : "", v = pick(F, "matchedValue", "excerpt");
  switch (f.SubArtifact) {
    case "PII Hit": return [`${ENTITY[F.entityType] ?? lbl(F.entityType ?? "Personal data")} `, v && val(v), v ? at : path ? ` in ${home(path)}` : ""];
    case "Regex Hit": return [v && F.listName && v.toLowerCase().startsWith(listName(F.listName).toLowerCase()) ? "" : `${F.listName ? listName(F.listName) : "Pattern match"} `, v && val(v), v ? at : path ? ` in ${home(path)}` : ""];
    case "Hash Match": return [`${file || "A file"} matches a known-bad hash list${F.listOrSet ? ` (${F.listOrSet})` : ""}`, "", path ? ` — ${home(dirOf(path))}` : ""];
    case "Keyword Hit": return ["Keyword ", pick(F, "matchedValue") && val(pick(F, "matchedValue")), `${F.listName ? ` (${listName(F.listName)})` : ""}${path ? ` found in ${home(path)}` : ""}`];
    case "Persistence Path Evasion": { const s = pick(F, "subject"), t = pathIn(s); return [t ? `${baseName(t)} set to start from ${dirOf(t)}` : `Startup entry in an unusual folder: ${val(s)}`, "", ""]; }
    case "Suspicious Command Behaviour": { const cmd = String(F.subject ?? "").split("\n").map((l) => l.trim()).find((l) => l && !l.startsWith("#")); return ["Suspicious startup command ", cmd ? val(cmd) : "", ""]; }
    case "C2 Endpoint Match": return [pick(F, "owner_command") ? `${pick(F, "owner_command")} connected to a known command server ` : "Connection to a known command server ", pick(F, "remote_address"), ""];
    case "Crypto Address Watchlist Hit": return [`${F.chain ? `${F.chain} address ` : "Address "}`, pick(F, "address") && val(pick(F, "address")), " matches the loaded address list"];
    case "Privacy Grant Risk": return [`${baseName(pick(F, "client_app", "client")) || "An app"} can use ${pick(F, "capability_granted", "service").split(" — ")[0] || "a protected resource"}`, "", ""];
    case "Active Full-Disk Encryption": return [`Full-disk encryption is active${F.volume ? ` on ${volumeLabel(F.volume, hostOs)}` : ""}`, "", ""];
    case "Correlated Finding": return [pick(F, "title", "label") || "Correlated finding", "", ""];
    case "Machine Posture": return [`System posture: ${pick(F, "verdict") || "flagged"}`, "", ""];
  }
  return [pick(F, "subject", "process_name", "remote_address", "path", "note") ? `${f.SubArtifact}: ${pick(F, "subject", "process_name", "remote_address", "path", "note")}` : f.SubArtifact, "", ""];
}
const headline = (f) => headParts(f).join("");
const basis = (f) => (f.SubArtifact === "Privacy Grant Risk" ? pick(f.Fields ?? {}, "reach", "scope") : "");

/** Every unique High and Critical finding in the screen's own order (Critical first), with the heading the list shows and its index (position among the unique High and Critical findings, the Critical Findings rows) for #/critical/<index>. */
export function criticalItems(facts, os) {
  return uniqueFindings(facts, os).filter((f) => TIERS[severityTier(f)] >= 2).map((f, i) => ({ f, i, tier: severityTier(f), title: headline(f) })).sort((a, b) => TIERS[b.tier] - TIERS[a.tier] || a.i - b.i);
}

/** Unique findings: High and Critical always, Medium and Low when scored; identical heading, kind and tier merge. The one count every severity figure uses. */
export function uniqueFindings(facts, os) {
  hostOs = os ?? hostOs; const seen = new Set(), out = [];
  for (const f of facts) { const t = severityTier(f); if (!f.Severity && TIERS[t] < 2) continue; const k = `${f.SubArtifact}|${t}|${headline(f)}`; if (!seen.has(k)) { seen.add(k); out.push(f); } }
  return out;
}
/** Unique-finding count per tier. */
export function tierCounts(facts, os) {
  const by = { critical: 0, high: 0, medium: 0, low: 0 }; uniqueFindings(facts, os).forEach((f) => by[severityTier(f)]++); return by;
}

const printing = () => !!document.documentElement.dataset.printMode || printNow;
let printNow = false;

export function mount(host, app, { args = [] } = {}) {
  hostOs = app.meta?.HostOs;
  let alive = true, redraw = null;
  // print shows every hit, not 5 per group
  const before = () => { printNow = true; redraw?.(); }, after = () => { printNow = false; redraw?.(); };
  window.addEventListener("beforeprint", before); window.addEventListener("afterprint", after);
  clear(host);
  host.appendChild(loading("Loading findings…"));
  app.allFacts().then((facts) => { if (alive) build(facts); });
  function build(facts) {
    clear(host);
    const hits = uniqueFindings(facts, app.meta?.HostOs).filter((f) => TIERS[severityTier(f)] >= 2), names = { get: moduleLabel };
    const listWrap = el("div", {});
    host.appendChild(el("div", { class: "page-head", style: "display:flex;align-items:flex-end;justify-content:space-between;gap:var(--s5);flex-wrap:wrap" }, [el("div", {}, [el("h1", {}, "Critical Findings"), el("p", { id: "cf-sub" })])]));
    if (!hits.length) { host.appendChild(emptyState("No High or Critical findings recorded.", "Scan Integrity lists what the scan covered.")); return; }
    const nC = hits.filter((f) => severityTier(f) === "critical").length;
    host.querySelector("#cf-sub").textContent = `${fmt(hits.length)} ${hits.length === 1 ? "finding" : "findings"}${nC ? `: ${fmt(nC)} Critical, ${fmt(hits.length - nC)} High` : " rated High"}.`;
    const rows = hits.map((f, i) => ({ f, i, g: groupOf(f), t: severityTier(f) })), st = { sev: "all", grp: null }, open = new Set();
    const nCrit = rows.filter((r) => r.t === "critical").length, gcount = (id) => rows.filter((r) => r.g === id).length, used = GROUPS.filter(([id]) => gcount(id));
    const list = el("div", { class: "stack gap4" });
    const row = ({ f, t, i }, siblings, ph) => { const th = thumb(f), b = basis(f), F = f.Fields ?? {};
      return el("div", { class: "crow dz-irow", "data-hi": String(i) }, [th ?? (ph ? el("span", { class: "thumb-ph" }) : null),
        el("button", { type: "button", class: "dz-ins", "aria-label": `${headline(f)}, ${t}. ${f.SubArtifact === "Correlated Finding" ? "Open in Correlated Findings" : "Open Details"}.`, onClick: () => (f.SubArtifact === "Correlated Finding" && F.finding_id ? app.go(`#/correlation/${encodeURIComponent(F.finding_id)}`) : app.openRecord(f, { title: f.SubArtifact, siblings })) }, [
          el("span", { style: "min-width:0" }, [el("div", { class: "t", title: ct(headline(f)) }, headParts(f).map((x, i) => (i === 1 && x ? el("code", { class: "mv" }, ct(x)) : ct(x)))),
            el("div", { class: "why" }, ct(b || (f.SubArtifact === "Correlated Finding" ? "Correlated Finding" : "") || F.sourceSubArtifact || names.get(f.ModuleId) || f.ModuleId || ""))]),
          sevPill(f)])]); };
    function render() {
      clear(list);
      for (const [id, title] of GROUPS) {
        if (st.grp && st.grp !== id) continue;
        const rs = rows.filter((r) => r.g === id && (st.sev === "all" || r.t === st.sev)).sort((a, b) => TIERS[b.t] - TIERS[a.t]);
        if (!rs.length) continue;
        const lim = open.has(id) || printing() ? rs.length : 5, sib = rs.map((r) => r.f);
        list.appendChild(el("section", { class: "card gcard dz-igroup", "aria-label": title }, [
          el("div", { class: "ghead" }, [el("h3", { class: "t-headline", style: "margin:0" }, title), el("span", { class: "c-3 t-subhead num" }, fmt(rs.length))]),
          el("div", {}, rs.slice(0, lim).map((r) => row(r, sib, false))),
          rs.length > lim ? el("div", { style: "padding:var(--s2) var(--s3) 0" }, el("button", { class: "btn ghost", onClick: () => inPlace(() => { open.add(id); render(); }) }, [`Show ${fmt(rs.length - lim)} More`, icon("chevron")])) : null]));
      }
      if (!list.children.length) list.appendChild(emptyState("No findings match these filters."));
    }
    const sevs = [{ key: "all", label: "All", n: rows.length }, ...(nCrit ? [{ key: "critical", label: "Critical", n: nCrit, dot: "critical" }] : []), { key: "high", label: "High", n: rows.length - nCrit, dot: "high" }].filter((x) => x.n);
    const chips = el("div", { class: "flex gap2", style: "flex-wrap:wrap" }, used.length > 1 ? used.map(([id, t]) => { const c = chip(t, false, (on) => { st.grp = on ? id : null; chips.querySelectorAll(".chip").forEach((x) => { if (x !== c) x.setAttribute("aria-pressed", "false"); }); render(); }, gcount(id)); return c; }) : []);
    listWrap.append(el("div", { class: "filters crit-filters" }, [sevs.length > 2 ? seg(sevs, "all", (k) => { st.sev = k; render(); }, "Severity").node : null, chips]), list);
    host.append(listWrap);
    const want = rows.find((r) => String(r.i) === args[0]); if (want) open.add(want.g);   // the group of a finding opened from the Evidence Map shows in full
    render(); redraw = render;
    if (want) setTimeout(() => landOn(host.querySelector(`[data-hi="${want.i}"]`)), 120);
  }
  return { unmount() { alive = false; window.removeEventListener("beforeprint", before); window.removeEventListener("afterprint", after); } };
}
