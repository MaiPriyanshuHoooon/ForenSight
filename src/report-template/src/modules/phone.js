// Phone triage views (Gateways #26/#27, docs/mobile/mockup-report-communications.png):
// the device card that stands in for the machine header, the Device summary that stands in for the
// Machine Summary, and the Communications view — conversation threads as chat bubbles beside a call
// log. Every value comes from facts in the shared vocabulary (docs/schema/common-fields.md), so the
// same code reads an Android and an iPhone report.
import { el, clear, fmtInstant, slug } from "./dom.js";
import { statTile } from "./widgets.js";

const PHONE_KINDS = new Set(["AndroidPhone", "iPhone"]);

/** True when the report describes a phone rather than a computer (ScanMetadata.EvidenceSource). */
export function isPhoneReport(meta) {
  return PHONE_KINDS.has(meta?.EvidenceSource?.Kind);
}

function isPhoneModule(id) {
  return typeof id === "string" && id.startsWith("mobile.");
}

/** The device card: what was examined, how, and that it is a logical extraction. Metadata only, so it
 * paints with the Dashboard before any facts island is decoded. */
export function deviceCard(meta) {
  const src = meta?.EvidenceSource ?? {};
  const isIphone = src.Kind === "iPhone";
  const label = (k, v) =>
    el("div", { class: "min-w-0" }, [
      el("p", { class: "text-[12px] text-text-muted" }, k),
      el("p", { class: "text-[13px] text-text-primary mono break-all" }, v || "—"),
    ]);
  return el("div", { class: "glass-card p-5 mb-5 flex items-start gap-4", dataset: { role: "device-card" } }, [
    el("div", { class: "w-14 h-14 shrink-0 rounded-xl flex items-center justify-center text-[28px] bg-accent-cyan/15", "aria-hidden": "true" }, isIphone ? "📱" : "🤖"),
    el("div", { class: "min-w-0 flex-1" }, [
      el("div", { class: "flex items-center gap-3 flex-wrap mb-3" }, [
        el("h2", { class: "text-[20px] font-semibold text-text-primary" }, src.Model || (isIphone ? "iPhone" : "Android phone")),
        el("span", { class: "text-[11px] px-2 py-0.5 rounded-md border border-border-rest text-text-secondary" }, `${src.ExtractionType || "Logical"} extraction`),
      ]),
      el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" }, [
        label("OS", src.OsVersion),
        label(isIphone ? "UDID" : "Serial", src.Identifier),
        label("Collected via", src.ConnectedVia),
        label("Manufacturer", src.Manufacturer),
      ]),
    ]),
  ]);
}

/** Reads the indicator analyzer's footprint lines into one verdict: what was checked and whether anything matched. */
export function indicatorCheck(footprintEntries, facts) {
  const lines = (footprintEntries ?? []).map((e) => e.Detail ?? "").filter((d) => d.startsWith("Phone indicators"));
  const summary = lines.find((d) => /^Phone indicators: (No |\d|[\d,]+ known)/.test(d));
  if (!summary) return null;
  const num = (s) => Number(String(s).replace(/,/g, ""));
  const m = summary.match(/\(([\d,]+) indicators from (\d+) files checked against ([\d,]+) facts\)/);
  const hits = facts.filter((f) => f.SubArtifact === "Phone Indicator Match");
  const files = lines.map((d) => d.match(/^Phone indicators: '([^']+)' - (.*?); \d+ malformed/)).filter(Boolean)
    .map(([, name, types]) => ({ name, total: [...types.matchAll(/=(\d+)/g)].reduce((n, x) => n + num(x[1]), 0) }));
  const state = /No indicator files supplied|0 usable indicators/.test(summary) ? "not-run" : hits.length > 0 || /known-indicator match/.test(summary) ? "hit" : "clean";
  return { state, summary, hits, files, indicators: m ? num(m[1]) : 0, fileCount: m ? num(m[2]) : 0, factsChecked: m ? num(m[3]) : 0 };
}

/** The spyware / stalkerware check as a card: a clean result must be as visible as a hit, never buried in the footprint. */
export function indicatorCard(check) {
  const tone = {
    clean: ["text-success-emerald", "border-success-emerald/40", "bg-success-emerald/10", "✓", "No known spyware or stalkerware indicators found"],
    hit: ["text-critical-red", "border-critical-red/60", "bg-critical-red/10", "!", `${check.hits.length.toLocaleString()} known-indicator match(es)`],
    "not-run": ["text-warning-amber", "border-warning-amber/40", "bg-warning-amber/10", "–", "Indicator check not run"],
  }[check.state];
  const [text, border, wash, glyph, headline] = tone;
  const stat = (k, v) => el("div", {}, [
    el("p", { class: "text-[20px] font-semibold text-text-primary mono" }, v.toLocaleString()),
    el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted" }, k),
  ]);
  return el("div", { class: `glass-card p-5 mb-5 border ${border}`, dataset: { role: "indicator-check" } }, [
    el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mb-3" }, "Known spyware & stalkerware indicators"),
    el("div", { class: "flex items-center gap-3 mb-4" }, [
      el("span", { class: `w-9 h-9 shrink-0 rounded-full flex items-center justify-center text-[18px] font-semibold ${text} ${wash}`, "aria-hidden": "true" }, glyph),
      el("h3", { class: `text-[17px] font-semibold ${text}` }, headline),
    ]),
    check.state === "not-run"
      ? el("p", { class: "text-[13px] text-text-secondary" }, check.summary.replace(/^Phone indicators: /, ""))
      : el("div", { class: "grid grid-cols-3 gap-4 mb-4" }, [
          stat("indicators checked", check.indicators),
          stat("indicator files", check.fileCount),
          stat("phone records compared", check.factsChecked),
        ]),
    ...check.hits.slice(0, 10).map((f) =>
      el("p", { class: "text-[13px] text-text-primary mono break-all" },
        `${f.Fields?.malwareName ?? "Indicator"} — ${f.Fields?.matchedValue ?? ""} (${f.Fields?.sourceSubArtifact ?? f.SubArtifact})`)),
    check.files.length > 0
      ? el("div", { class: "flex flex-wrap gap-2 mb-3" }, check.files.map((x) =>
          el("span", { class: "text-[11px] px-2 py-0.5 rounded-md border border-border-rest text-text-secondary mono" },
            `${x.name.replace(/\.stix2$/, "")} · ${x.total.toLocaleString()}`)))
      : null,
    check.state === "clean"
      ? el("p", { class: "text-[12px] text-text-muted" },
          "Offline Amnesty MVT indicator bundles (STIX 2.1) compared with this phone's apps, processes, URLs, domains, e-mail addresses and attachment hashes. A clean result means none of these known indicators appeared in what was collected — it is not proof the phone is uncompromised. Coverage per indicator type is in Scan Integrity.")
      : null,
  ].filter(Boolean));
}

/** Device summary: the phone's own Device record, its accounts, and what each artifact yielded. */
export function renderDeviceSummary(container, { scanMetadata, facts, footprintEntries }) {
  clear(container);
  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Device"));
  container.appendChild(
    el("p", { class: "text-[13px] text-text-secondary mb-5" },
      "The phone this report describes, read over USB. Logical extraction: what the phone's own interfaces return — no deleted-data recovery, no app sandboxes.")
  );
  container.appendChild(deviceCard(scanMetadata));
  const check = indicatorCheck(footprintEntries, facts);
  if (check) container.appendChild(indicatorCard(check));

  const phoneFacts = facts.filter((f) => isPhoneModule(f.ModuleId));
  const device = phoneFacts.find((f) => f.SubArtifact === "Device");
  if (device) {
    const rows = Object.entries(device.Fields ?? {}).filter(([, v]) => v != null && v !== "");
    container.appendChild(
      el("div", { class: "glass-card p-5 mb-5" }, [
        el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mb-3" }, "Device record"),
        el("dl", { class: "grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-2" },
          rows.flatMap(([k, v]) => [
            el("dt", { class: "text-[12px] text-text-muted" }, k.replace(/_/g, " ")),
            el("dd", { class: "text-[13px] text-text-primary mono break-all" }, String(v)),
          ])),
      ])
    );
  }

  const accounts = phoneFacts.filter((f) => f.SubArtifact === "Accounts");
  if (accounts.length > 0)
    container.appendChild(
      el("div", { class: "glass-card p-5 mb-5" }, [
        el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mb-3" }, `Accounts on the phone · ${accounts.length}`),
        el("ul", { class: "space-y-1" }, accounts.map((a) =>
          el("li", { class: "text-[13px] text-text-primary" }, [
            el("span", { class: "mono" }, a.Fields?.account_name ?? "—"),
            el("span", { class: "text-text-muted" }, ` · ${a.Fields?.application ?? a.Fields?.account_type ?? ""}`),
          ]))),
      ])
    );

  const counts = new Map();
  for (const f of phoneFacts) counts.set(f.SubArtifact, (counts.get(f.SubArtifact) ?? 0) + 1);
  container.appendChild(
    el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" },
      [...counts].sort((a, b) => b[1] - a[1]).map(([sub, n]) => statTile(sub, n.toLocaleString())))
  );
}
