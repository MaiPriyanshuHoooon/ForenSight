// Critical hits: every High or Critical finding. Critical splits into encryption (solid pill, lock) and live indicator (outlined, target).
import { el, clear, ico, seg, chip, emptyState, fmt, plural, ct, lbl } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";
import { icon } from "../shell/icons.js";

let lightbox = null;
const baseName = (p) => String(p ?? "").split(/[\\/]/).filter(Boolean).pop() ?? "";
/** Photo lightbox for a finding; closes on Esc, the close button or a backdrop click, and focus returns to the opener. */
function open(src, f, opener) {
  const F = f.Fields ?? {}, path = F.path ?? F.file_path ?? "", kind = [f.SubArtifact, F.matchKind ?? F.entityType].filter(Boolean).join(" · "), matched = F.matchedValue ?? F.excerpt ?? "";
  if (!lightbox) {
    const img = el("img", { class: "lb-img", alt: "" }), cap = el("figcaption", { class: "lb-cap" });
    const x = el("button", { type: "button", class: "btn round lb-x", "aria-label": "Close preview", onClick: () => lightbox.close() }, ico("close", 18));
    const d = el("dialog", { class: "lightbox", "aria-label": "Photo preview" }, el("figure", { class: "lb-fig" }, [img, cap, x]));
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
  if (!F.ThumbnailBase64 || !F.ThumbnailMime) return null;
  const src = `data:${F.ThumbnailMime};base64,${F.ThumbnailBase64}`, img = el("img", { class: "thumb", src, alt: "" });
  const b = el("button", { type: "button", class: "thumb-btn", "aria-label": `Open a larger preview of ${baseName(F.path ?? F.file_path) || f.SubArtifact}`, onClick: () => open(src, f, b) }, img);
  img.addEventListener("error", () => b.remove(), { once: true });
  return b;
}

const ENTITY = { CREDIT_CARD: "Card number", IN_AADHAAR: "Aadhaar number", API_KEY: "API key", CRYPTO_SEED_PHRASE: "Seed phrase", CRYPTO: "Crypto address", "credentials-secrets": "Password or secret", IBAN_CODE: "Bank account (IBAN)", IN_GSTIN: "GST number", PAYMENT_GATEWAY_KEY: "Payment gateway key", IMEI: "Device IMEI", SIM_ICCID: "SIM number" };
const SECRET = /password|secret|token|api_?key|credential|private_?key|gateway_key|jwt|bearer/i, SEED = /seed|mnemonic|wallet|crypto/i;
const GROUPS = [["enc", "Encryption"], ["live", "Live indicators"], ["secret", "Secrets and passwords"], ["seed", "Seed phrases and wallets"], ["watch", "Watchlist matches"], ["pii", "Personal data"], ["grant", "Access grants"], ["corr", "Correlation"], ["other", "Other findings"]];
const TIERS = { low: 0, medium: 1, high: 2, critical: 3 };
/** The kind of finding, from its analyzer and sub-artifact. */
function groupOf(f) {
  const s = f.SubArtifact, e = f.Fields?.entityType ?? "";
  if (f.Severity === "CriticalFde" || f.ModuleId === "analyzers.encryption") return "enc";
  if (f.Severity === "CriticalIoc" || f.ModuleId === "analyzers.liveioc") return "live";
  if (s === "PII Hit") return SECRET.test(e) ? "secret" : SEED.test(e) ? "seed" : "pii";
  if (s === "Crypto Address Watchlist Hit") return "watch";
  if (s === "Hash Match" || s === "Regex Hit") return SECRET.test(f.Fields?.listName ?? "") ? "secret" : "watch";
  if (s === "Privacy Grant Risk") return "grant";
  if (s === "Correlated Finding") return "corr";
  return "other";
}
const pick = (F, ...k) => { for (const x of k) if (F[x] != null && F[x] !== "" && F[x] !== "None") return String(F[x]); return ""; };
/** One short line: what it is and where. */
function headline(f) {
  const F = f.Fields ?? {}, file = baseName(F.path ?? F.file_path), at = file ? ` in ${file}` : "";
  switch (f.SubArtifact) {
    case "PII Hit": return `${ENTITY[F.entityType] ?? lbl(F.entityType ?? "Personal data")}${at}`;
    case "Regex Hit": return `Match on ${F.listName ? `“${F.listName}”` : "a pattern"}${at}`;
    case "Hash Match": return `Known file${file ? `: ${file}` : ""}`;
    case "Crypto Address Watchlist Hit": return `${F.chain ? `${F.chain} address` : "Address"} on a watchlist`;
    case "Privacy Grant Risk": return `${baseName(pick(F, "client_app", "client")) || "An app"} can use ${pick(F, "capability_granted", "service").split(" — ")[0] || "a protected resource"}`;
    case "Active Full-Disk Encryption": return `Full-disk encryption is active${F.volume ? ` on ${F.volume}` : ""}`;
    case "Correlated Finding": return pick(F, "title", "label") || "Correlated finding";
    case "Machine Posture": return `Machine posture: ${pick(F, "verdict") || "flagged"}`;
  }
  return pick(F, "subject", "process_name", "remote_address", "path", "note") ? `${f.SubArtifact}: ${pick(F, "subject", "process_name", "remote_address", "path", "note")}` : f.SubArtifact;
}
const basis = (f) => { const F = f.Fields ?? {}; return pick(F, "severity_basis") || (f.SubArtifact === "Privacy Grant Risk" ? pick(F, "reach", "scope") : "") || pick(F, "listName", "listOrSet", "findingClass"); };

const printing = () => !!document.documentElement.dataset.printMode || printNow;
let printNow = false;

export function mount(host, app) {
  let alive = true, redraw = null;
  // print shows every hit, not 5 per group
  const before = () => { printNow = true; redraw?.(); }, after = () => { printNow = false; redraw?.(); };
  window.addEventListener("beforeprint", before); window.addEventListener("afterprint", after);
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Collecting the High and Critical findings…"));
  app.allFacts().then((facts) => { if (alive) build(facts); });
  function build(facts) {
    clear(host);
    const hits = facts.filter((f) => TIERS[severityTier(f)] >= 2), names = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
    host.appendChild(el("div", { class: "page-head" }, el("div", {}, el("h1", {}, "Critical hits"))));
    if (!hits.length) { host.appendChild(emptyState("No High or Critical severity findings this scan.", "This reflects what the scan collected and scored; the Scan Integrity page states what was and was not examined.")); return; }
    const rows = hits.map((f) => ({ f, g: groupOf(f), t: severityTier(f) })), st = { sev: "all", grp: null }, open = new Set();
    const nCrit = rows.filter((r) => r.t === "critical").length, gcount = (id) => rows.filter((r) => r.g === id).length, used = GROUPS.filter(([id]) => gcount(id));
    const list = el("div", { class: "stack" });
    const row = ({ f, t }, siblings, ph) => { const th = thumb(f), b = basis(f);
      return el("div", { class: "crow" }, [th ?? (ph ? el("span", { class: "thumb-ph" }) : null),
        el("button", { type: "button", class: "crow-main", "aria-label": `${headline(f)}, ${t}. Open details.`, onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings }) }, [
          el("span", { class: "gly" }, el("span", { class: `sevdot ${t}`, role: "img", "aria-label": t, title: f.Severity === "CriticalFde" ? "Critical: encryption" : f.Severity === "CriticalIoc" ? "Critical: live indicator" : t })),
          el("span", { style: "min-width:0" }, [el("span", { class: "ftitle" }, ct(headline(f))), el("span", { class: "fchain" }, [b ? el("span", { class: "why", title: `Why ${t}: ${b}` }, ct(b)) : ct(names.get(f.ModuleId) ?? f.ModuleId ?? "")])]),
          icon("chevron", "chev")])]); };
    function render() {
      clear(list);
      for (const [id, title] of GROUPS) {
        if (st.grp && st.grp !== id) continue;
        const rs = rows.filter((r) => r.g === id && (st.sev === "all" || r.t === st.sev)).sort((a, b) => TIERS[b.t] - TIERS[a.t]);
        if (!rs.length) continue;
        const lim = open.has(id) || printing() ? rs.length : 5, sib = rs.slice(0, 50).map((r) => r.f);
        list.appendChild(el("section", { class: "card gcard", "aria-label": title }, [
          el("div", { class: "ghead" }, [el("h3", { class: "t-headline", style: "margin:0" }, title), el("span", { class: "c-3 t-subhead num" }, fmt(rs.length))]),
          el("div", {}, rs.slice(0, lim).map((r) => row(r, sib, rs.slice(0, lim).some((x) => x.f.Fields?.ThumbnailBase64)))),
          rs.length > lim ? el("div", { style: "padding:var(--s2) var(--s3) 0" }, el("button", { class: "btn ghost", onClick: () => { open.add(id); render(); } }, [`Show ${fmt(rs.length - lim)} more`, icon("chevron")])) : null]));
      }
      if (!list.children.length) list.appendChild(emptyState("No findings match these filters."));
    }
    const sevs = [{ key: "all", label: "All", n: rows.length }, ...(nCrit ? [{ key: "critical", label: "Critical", n: nCrit, dot: "critical" }] : []), { key: "high", label: "High", n: rows.length - nCrit, dot: "high" }].filter((x) => x.n);
    const chips = el("div", { class: "flex gap2", style: "flex-wrap:wrap" }, used.length > 1 ? used.map(([id, t]) => { const c = chip(t, false, (on) => { st.grp = on ? id : null; chips.querySelectorAll(".chip").forEach((x) => { if (x !== c) x.setAttribute("aria-pressed", "false"); }); render(); }, gcount(id)); return c; }) : []);
    host.appendChild(el("div", { class: "filters crit-filters" }, [sevs.length > 2 ? seg(sevs, "all", (k) => { st.sev = k; render(); }, "Severity").node : null, chips]));
    host.appendChild(list); render(); redraw = render;
  }
  return { unmount() { alive = false; window.removeEventListener("beforeprint", before); window.removeEventListener("afterprint", after); } };
}
