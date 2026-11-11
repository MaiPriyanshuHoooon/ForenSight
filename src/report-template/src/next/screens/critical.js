// Critical hits: every High or Critical finding. Critical splits into encryption (solid pill, lock) and live indicator (outlined, target).
import { el, clear, ico, sevPill, seg, btn, chip, emptyState, fmt, plural, ct, lbl, val } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";

const PRIORITY = ["path", "volume", "matchedValue", "excerpt", "remote_address", "note", "ruleName"];
const LATE = ["sourceModuleId", "sourceSubArtifact", "ThumbnailBase64", "ThumbnailMime"];
const LABEL = { path: "File", volume: "Volume", matchedValue: "Matched", excerpt: "Excerpt", remote_address: "Remote address", note: "Note", ruleName: "Rule", matchKind: "Match type", sha256: "SHA-256", md5: "MD5", listOrSet: "List", entityType: "Kind" };
const label = (k) => LABEL[k] ?? lbl(k);
const kindOf = (f) => (f.Severity === "CriticalFde" ? "fde" : f.Severity === "CriticalIoc" ? "ioc" : severityTier(f));

/** The most useful three fields first, in plain words. */
function keyFields(f) {
  const e = Object.entries(f.Fields ?? {}).filter(([k, v]) => v != null && v !== "" && !LATE.includes(k));
  const by = new Map(e);
  const ordered = [...PRIORITY.filter((k) => by.has(k)).map((k) => [k, by.get(k)]), ...e.filter(([k]) => !PRIORITY.includes(k))];
  return ordered.slice(0, 3).map(([k, v]) => [label(k), ct(String(val(k, v))).slice(0, 300)]);
}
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

export function mount(host, app) {
  let alive = true;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Collecting the High and Critical findings…"));
  app.allFacts().then((facts) => { if (alive) build(facts); });
  function build(facts) {
    clear(host);
    const hits = facts.filter((f) => ["high", "critical"].includes(severityTier(f)));
    const n = { fde: 0, ioc: 0, high: 0 };
    for (const f of hits) { const k = kindOf(f); if (k === "fde") n.fde++; else if (k === "ioc") n.ioc++; else if (k === "critical") n.ioc++; else n.high++; }
    const names = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
    let filter = "all", sub = null, q = ""; const blobs = new Map(); const blob = (f) => { let b = blobs.get(f); if (b == null) blobs.set(f, (b = Object.values(f.Fields ?? {}).filter((v) => v != null).join(" ").toLowerCase())); return b; }; const lim = { fde: 100, ioc: 100, high: 100 };
    const list = el("div", { class: "stack" });
    const sections = [["fde", "Active encryption", "Full-disk encryption that is on, or a running encryptor. The data may be unreadable after shutdown."], ["ioc", "Live indicators", "A known-bad image running, or an established connection to a known-bad address."], ["high", "High severity", "Hash and keyword matches, hidden or deleted data, and other analyzer findings scored High."]];
    function render() {
      clear(list);
      for (const [key, title, blurb] of sections) {
        if (filter !== "all" && filter !== key) continue;
        const rows = hits.filter((f) => (!sub || f.SubArtifact === sub) && (!q || blob(f).includes(q))).filter((f) => { const k = kindOf(f); return key === "high" ? k === "high" : key === "ioc" ? k === "ioc" || k === "critical" : k === "fde"; });
        if (!rows.length) continue;
        list.appendChild(el("section", { class: "card gcard" }, [
          el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, title), el("span", { class: "c-3 t-subhead num" }, plural(rows.length, "finding"))]),
          el("p", { class: "t-subhead c-3", style: "margin:0 var(--s4) var(--s2)" }, blurb),
          el("div", {}, rows.slice(0, lim[key]).map((f) => { const th = thumb(f); return el("div", { class: `hit${th ? "" : " nothumb"}` }, [
            th,
            el("button", { type: "button", class: "hit-main", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: rows.slice(0, 50) }) }, [el("span", { class: "head" }, [sevPill(f, true), el("span", { class: "title" }, ct(f.SubArtifact) ?? "—"), el("span", { class: "c-3 t-footnote" }, names.get(f.ModuleId) ?? f.ModuleId ?? "")]),
              el("span", { class: "kvs" }, keyFields(f).map(([k, v]) => el("span", {}, [el("b", {}, k), el("span", { class: "mono" }, v)])))]),
          ]); })),
          rows.length > lim[key] ? el("div", { style: "padding:var(--s3) var(--s4)" }, btn(`Show ${Math.min(200, rows.length - lim[key])} more of ${fmt(rows.length - lim[key])} not shown`, "chevD", () => { lim[key] += 200; render(); }, "")) : null,
        ]));
      }
      if (!list.children.length) list.appendChild(emptyState("No findings match these filters."));
    }
    host.appendChild(el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Critical hits"), el("p", {}, `Every High or Critical finding, surfaced automatically: hash and keyword matches, active encryption, and live indicators. ${fmt(hits.length)} of ${fmt(facts.length)} records. A thumbnail shows when the finding is a file that decodes as an image.`)])]));
    if (!hits.length) { host.appendChild(emptyState("No High or Critical severity findings this scan.", "This reflects what the scan collected and scored; the Scan Integrity page states what was and was not examined.")); return; }
    host.appendChild(el("div", { class: "filters" }, seg([{ key: "all", label: "All", n: hits.length }, ...(n.fde ? [{ key: "fde", label: "Encryption", n: n.fde }] : []), ...(n.ioc ? [{ key: "ioc", label: "Live indicator", n: n.ioc }] : []), ...(n.high ? [{ key: "high", label: "High", n: n.high }] : [])], "all", (k) => { filter = k; render(); }, "Finding class").node));
    const subs = [...hits.reduce((m, f) => m.set(f.SubArtifact, (m.get(f.SubArtifact) ?? 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);
    const chips = el("div", { class: "filters", style: "margin-top:calc(var(--s3) * -1)" }, subs.length > 1 ? subs.map(([name, n]) => { const c = chip(name, false, (on) => { sub = on ? name : null; chips.querySelectorAll(".chip").forEach((x) => { if (x !== c) x.setAttribute("aria-pressed", "false"); }); lim.fde = lim.ioc = lim.high = 100; render(); }, n); return c; }) : []);
    host.appendChild(el("div", { class: "filters" }, [el("input", { type: "search", class: "ev-input", style: "height:34px;font-size:var(--fs-subhead);max-width:420px", placeholder: "Filter these findings by any value", "aria-label": "Filter findings", onInput: (e) => { q = e.target.value.trim().toLowerCase(); lim.fde = lim.ioc = lim.high = 100; render(); } })]));
    host.appendChild(chips);
    host.appendChild(list); render();
  }
  return { unmount() { alive = false; } };
}
