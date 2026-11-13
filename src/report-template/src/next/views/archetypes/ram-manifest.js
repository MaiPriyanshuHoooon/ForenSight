// RAM Capture Manifest: the one structured record of a memory acquisition, as a status header, labelled rows, the image's hashes and a download link.
import { el } from "../ui.js";
import { fmtDateTimeUtc, fmtDuration } from "../../../modules/dom.js";
import { fmtBytes, relativeHref } from "../../../modules/ram-manifest.js";

export const viable = () => true;
const yn = (v) => (v === "true" ? "Yes" : v === "false" ? "No" : null);
const row = (k, v, mono) => (v == null || v === "" ? null : [el("dt", {}, k), el("dd", { class: mono ? "mono" : "", style: "overflow-wrap:anywhere" }, v)]);
const group = (title, rows) => el("section", { class: "vw-card ss-card" }, [el("h3", {}, title), el("dl", { class: "ss-kv" }, rows.filter(Boolean).flat())]);
const pill = (t, tone) => el("span", { class: `ss-tf ${tone}` }, t);

function mk(fact) {
  const f = fact.Fields ?? {}, degraded = f.degraded === "true", loaded = f.driver_or_module_loaded === "true";
  const partial = f.partial_dumps ? f.partial_dumps.split("; ").filter(Boolean) : [];
  const fallback = (f.physical_ram_source ?? "").includes("FALLBACK");
  const mech = (f.mechanism ?? "").split("\n").filter(Boolean), kvMech = mech.length > 1 && mech.every((l) => l.includes(": "));
  return el("div", { class: "ss-rec", style: "display:grid;gap:var(--s4)" }, [
    el("section", { class: "vw-card ss-card" }, [
      el("div", { style: "display:flex;flex-wrap:wrap;align-items:center;gap:var(--s3)" }, [el("h2", { style: "margin:0;font-size:var(--fs-title3)" }, "RAM Capture Manifest"), degraded ? pill("Degraded / unsupported", "off") : pill("Captured", "on"), loaded ? pill("Kernel code loaded", "off") : null]),
      degraded ? el("div", { class: "vw-note warn", style: "margin-top:var(--s4)" }, [el("div", {}, [el("b", {}, "No full physical RAM image was produced. "), f.degraded_reason || "Reason not recorded."])]) : null,
      partial.length ? el("div", { style: "margin-top:var(--s4)" }, [el("h3", {}, "Partial process minidumps, NOT full physical RAM"), el("ul", { style: "margin:0;padding-left:var(--s5)" }, partial.map((d) => el("li", { class: "mono", style: "overflow-wrap:anywhere" }, d)))]) : null,
    ]),
    group("Acquisition", [
      row("Host OS", f.os), row("Format", f.format),
      row(fallback ? "RAM size on host (lower-bound estimate)" : "Physical RAM on host", f.physical_ram_bytes ? fmtBytes(f.physical_ram_bytes) : null),
      row("RAM size probe", f.physical_ram_source, true), row("Elevated at capture time", yn(f.elevated)), row("Kernel driver or module loaded", yn(f.driver_or_module_loaded)),
      row("Acquire start (UTC)", f.acquire_start_utc ? fmtDateTimeUtc(f.acquire_start_utc) : null), row("Acquire end (UTC)", f.acquire_end_utc ? fmtDateTimeUtc(f.acquire_end_utc) : null), row("Duration", f.acquire_start_utc && f.acquire_end_utc ? fmtDuration(f.acquire_start_utc, f.acquire_end_utc) : null),
      kvMech ? null : row("Mechanism", f.mechanism),
    ]),
    kvMech ? group("Mechanism", mech.map((l) => { const i = l.indexOf(": "); return row(l.slice(0, i), l.slice(i + 2)); })) : null,
    degraded ? null : group("Image", [
      row("Filename", f.filename, true), row("Byte size", f.byte_count ? fmtBytes(f.byte_count) : null), row("SHA-256", f.sha256, true), row("MD5", f.md5, true),
      row("Destination path (absolute, source of truth)", f.destination_path, true), row("Relative path (from this report's folder)", f.relative_path, true),
    ]),
    !degraded && f.relative_path ? el("div", {}, [el("a", { class: "vw-btn primary", href: relativeHref(f.relative_path), download: f.filename || "" }, `Download memory image (${f.filename ?? f.relative_path})`),
      el("p", { class: "ss-prose", style: "margin:var(--s2) 0 0;color:var(--label-3)" }, "Resolves against this report's own folder, so it works when report.html and the image sit together. On different media the link may not open; the absolute path above is the source of truth.")]) : null,
    el("section", { class: "vw-card ss-card" }, [el("h3", {}, "Footprint disclosure"), el("p", { class: "ss-prose", style: "margin:0" }, f.footprint_disclosure || "No disclosure recorded.")]),
  ].filter(Boolean));
}

export function mount(host, app, ctx) {
  host.appendChild(el("div", { style: "display:grid;gap:var(--s5)" }, ctx.facts.map(mk)));
  return { destroy() {} };
}
