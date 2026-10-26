// Phone triage views (Gateways #26/#27, docs/mobile/mockup-report-communications.png):
// the device card that stands in for the machine header, the Device summary that stands in for the
// Machine Summary, and the Communications view — conversation threads as chat bubbles beside a call
// log. Every value comes from facts in the shared vocabulary (docs/schema/common-fields.md), so the
// same code reads an Android and an iPhone report.
import { el, clear, fmtInstant } from "./dom.js";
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

/** Device summary: the phone's own Device record, its accounts, and what each artifact yielded. */
export function renderDeviceSummary(container, { scanMetadata, facts }) {
  clear(container);
  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Device"));
  container.appendChild(
    el("p", { class: "text-[13px] text-text-secondary mb-5" },
      "The phone this report describes, read over USB. Logical extraction: what the phone's own interfaces return — no deleted-data recovery, no app sandboxes.")
  );
  container.appendChild(deviceCard(scanMetadata));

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

// ---- Communications ---------------------------------------------------------------------------

const DIRECTION_WORD = { incoming: "received", outgoing: "sent", draft: "draft", failed: "failed", queued: "queued" };

/** Analyzer hits found inside phone messages: matched text → highest severity, for in-bubble highlighting. */
export function messageHitIndex(facts) {
  const rank = { Low: 0, Medium: 1, High: 2, CriticalFde: 3, CriticalIoc: 3 };
  const map = new Map();
  for (const f of facts) {
    const x = f.Fields ?? {};
    if (!x.matchKind || !isPhoneModule(x.sourceModuleId) || x.sourceSubArtifact !== "Messages" || !x.matchedValue) continue;
    const prev = map.get(x.matchedValue);
    if (!prev || (rank[f.Severity] ?? 0) > (rank[prev.severity] ?? 0))
      map.set(x.matchedValue, { severity: f.Severity ?? "Low", kind: x.entityType ?? x.listName ?? x.matchKind });
  }
  return map;
}

/** Messages grouped into conversations, newest conversation first; each thread's messages oldest first. */
export function groupThreads(messages) {
  const threads = new Map();
  for (const m of messages) {
    const f = m.Fields ?? {};
    const key = f.thread_id ? `${m.ModuleId}:${f.thread_id}` : `${m.ModuleId}:${f.counterpart ?? "?"}`;
    if (!threads.has(key)) threads.set(key, { key, messages: [] });
    threads.get(key).messages.push(m);
  }
  const ts = (m) => Date.parse(m.Fields?.timestamp_utc ?? "") || 0;
  const list = [...threads.values()];
  for (const t of list) {
    t.messages.sort((a, b) => ts(a) - ts(b));
    const last = t.messages[t.messages.length - 1];
    const named = t.messages.find((m) => m.Fields?.counterpart_name);
    t.title = named?.Fields?.counterpart_name ?? t.messages.find((m) => m.Fields?.chat_name)?.Fields?.chat_name ?? last.Fields?.counterpart ?? "(unknown)";
    t.number = last.Fields?.counterpart ?? "";
    t.app = last.Fields?.app ?? "";
    t.lastAt = ts(last);
    t.preview = last.Fields?.body ?? (last.Fields?.attachment_names ? `📎 ${last.Fields.attachment_names}` : "");
  }
  return list.sort((a, b) => b.lastAt - a.lastAt);
}

const SEVERITY_MARK = {
  Low: "bg-low-slate/40",
  Medium: "bg-warning-amber/30 text-text-primary",
  High: "bg-high-rose/30 text-text-primary",
  CriticalFde: "bg-critical-red/40 text-text-primary",
  CriticalIoc: "bg-critical-red/40 text-text-primary",
};

/** Body text with every analyzer-matched value wrapped in a severity-coloured mark (text nodes only — never innerHTML). */
function highlightedBody(text, hits) {
  if (!text) return [];
  const needles = [...hits.keys()].filter((k) => k.length >= 3 && text.includes(k)).sort((a, b) => b.length - a.length);
  if (needles.length === 0) return [text];
  const out = [];
  let i = 0;
  while (i < text.length) {
    let best = null;
    let at = -1;
    for (const n of needles) {
      const p = text.indexOf(n, i);
      if (p >= 0 && (at < 0 || p < at)) { at = p; best = n; }
    }
    if (at < 0) { out.push(text.slice(i)); break; }
    if (at > i) out.push(text.slice(i, at));
    const h = hits.get(best);
    out.push(el("mark", { class: `rounded px-0.5 ${SEVERITY_MARK[h.severity] ?? SEVERITY_MARK.Low}`, title: `${h.kind} (${h.severity})` }, best));
    i = at + best.length;
  }
  return out;
}

function bubble(m, hits) {
  const f = m.Fields ?? {};
  const out = f.direction === "outgoing";
  const found = [...hits.keys()].filter((k) => (f.body ?? "").includes(k)).map((k) => `${hits.get(k).kind} (${hits.get(k).severity})`);
  const meta = [fmtInstant(f.timestamp_utc) || "time unknown", DIRECTION_WORD[f.direction] ?? f.direction, f.app, ...found].filter(Boolean).join(" · ");
  return el("div", { class: `flex ${out ? "justify-end" : "justify-start"}` }, [
    el("div", { class: `max-w-[75%] rounded-xl px-3.5 py-2.5 ${out ? "bg-accent-cyan/15 border border-accent-cyan/30" : "bg-bg-tertiary/60 border border-border-rest"}` }, [
      el("p", { class: "text-[14px] text-text-primary whitespace-pre-wrap break-words" }, highlightedBody(f.body ?? "", hits)),
      f.attachment_names ? el("p", { class: "text-[12px] text-text-secondary mt-1" }, `📎 ${f.attachment_names}`) : null,
      el("p", { class: "text-[11px] text-text-muted mt-1" }, meta),
    ].filter(Boolean)),
  ]);
}

function fmtDurationSeconds(s) {
  const n = Number(s);
  if (!Number.isFinite(n) || n <= 0) return "—";
  const m = Math.floor(n / 60);
  return m > 0 ? `${m} min ${String(Math.round(n % 60)).padStart(2, "0")} s` : `${Math.round(n)} s`;
}

/** The Communications view: stat tiles, conversations beside the open thread, then the call log. */
export function renderCommunications(container, { facts }) {
  clear(container);
  const phoneFacts = facts.filter((f) => isPhoneModule(f.ModuleId));
  const messages = phoneFacts.filter((f) => f.SubArtifact === "Messages");
  const calls = phoneFacts.filter((f) => f.SubArtifact === "Call Log");
  const hits = messageHitIndex(facts);
  const phoneHits = facts.filter((f) => f.Fields?.matchKind && isPhoneModule(f.Fields?.sourceModuleId));
  const high = phoneHits.filter((f) => ["High", "CriticalFde", "CriticalIoc"].includes(f.Severity)).length;

  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Communications"));
  container.appendChild(
    el("p", { class: "text-[13px] text-text-secondary mb-5" },
      "Messages grouped into conversations, and the call log. Highlighted text is a keyword, PII or wallet hit the analyzers scored; hover it for the rule and severity.")
  );
  container.appendChild(
    el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4 mb-5" }, [
      statTile("Messages", messages.length.toLocaleString()),
      statTile("Calls", calls.length.toLocaleString()),
      statTile("Keyword / PII hits", phoneHits.length.toLocaleString()),
      statTile("High-severity findings", high.toLocaleString(), high > 0 ? "text-high-rose" : "text-text-primary"),
    ])
  );

  const threads = groupThreads(messages);
  const threadPane = el("div", { class: "glass-card p-4 min-h-[320px]" });
  const listPane = el("div", { class: "glass-card p-3 max-h-[640px] overflow-y-auto" });
  let selected = null;

  function showThread(t) {
    selected = t;
    clear(threadPane);
    const sevCounts = { High: 0, Medium: 0 };
    for (const m of t.messages)
      for (const k of hits.keys())
        if ((m.Fields?.body ?? "").includes(k)) {
          const s = hits.get(k).severity;
          if (s === "Medium") sevCounts.Medium++;
          else if (s !== "Low") sevCounts.High++;
        }
    threadPane.appendChild(
      el("div", { class: "flex items-center justify-between mb-3 gap-3" }, [
        el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted" }, `${t.number} · ${t.app} · ${t.messages.length} message(s)`),
        el("div", { class: "flex gap-2" }, [
          sevCounts.High ? el("span", { class: "severity-pill severity-high text-[11px] px-2 py-0.5 rounded-md bg-high-rose/20 text-high-rose" }, `${sevCounts.High} High`) : null,
          sevCounts.Medium ? el("span", { class: "severity-pill severity-medium text-[11px] px-2 py-0.5 rounded-md bg-warning-amber/20 text-warning-amber" }, `${sevCounts.Medium} Medium`) : null,
        ].filter(Boolean)),
      ])
    );
    threadPane.appendChild(el("div", { class: "space-y-3" }, t.messages.map((m) => bubble(m, hits))));
    for (const row of listPane.children) row.classList.toggle("bg-accent-cyan/10", row.dataset.key === t.key);
  }

  listPane.appendChild(el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted px-2 pb-2" }, `Conversations · ${threads.length}`));
  for (const t of threads) {
    listPane.appendChild(
      el("button", {
        type: "button",
        class: "w-full text-left rounded-lg px-3 py-2.5 hover-glow block",
        dataset: { key: t.key },
        onClick: () => showThread(t),
      }, [
        el("div", { class: "flex justify-between gap-2" }, [
          el("span", { class: "text-[14px] font-semibold text-text-primary truncate" }, t.title),
          el("span", { class: "text-[11px] text-text-muted shrink-0" }, t.lastAt ? fmtInstant(new Date(t.lastAt).toISOString()) : ""),
        ]),
        el("p", { class: "text-[13px] text-text-secondary truncate" }, t.preview),
      ])
    );
  }

  if (threads.length === 0) threadPane.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No messages were collected from this phone."));
  container.appendChild(el("div", { class: "grid grid-cols-1 lg:grid-cols-[minmax(240px,1fr)_2fr] gap-4 mb-5" }, [listPane, threadPane]));
  if (threads.length > 0) showThread(threads[0]);

  // Call log, newest first. The complete, searchable table is the "Call Log" sub-artifact view.
  const ts = (c) => Date.parse(c.Fields?.timestamp_utc ?? "") || 0;
  const shown = [...calls].sort((a, b) => ts(b) - ts(a)).slice(0, 50);
  const th = (t) => el("th", { class: "text-left text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium py-2 pr-4" }, t);
  const td = (v, cls = "") => el("td", { class: `py-2 pr-4 text-[13px] text-text-primary ${cls}` }, v);
  container.appendChild(
    el("div", { class: "glass-card p-4" }, [
      el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mb-2" },
        calls.length > shown.length ? `Call log · latest ${shown.length} of ${calls.length.toLocaleString()} (all of them are in the Call Log view)` : `Call log · ${calls.length}`),
      el("table", { class: "w-full" }, [
        el("thead", {}, [el("tr", { class: "border-b border-border-rest" }, [th("Time"), th("Direction"), th("Number / contact"), th("Duration"), th("App")])]),
        el("tbody", {}, shown.map((c) => {
          const f = c.Fields ?? {};
          return el("tr", { class: "border-b border-border-rest/50" }, [
            td(fmtInstant(f.timestamp_utc) || "—", "mono"),
            td((f.direction ?? "").replace(/^./, (x) => x.toUpperCase())),
            td(f.counterpart_name ? `${f.counterpart_name} (${f.counterpart})` : f.counterpart ?? "—"),
            td(fmtDurationSeconds(f.duration_seconds)),
            td(f.app && f.app !== "Phone" ? el("span", { class: "text-[11px] px-2 py-0.5 rounded-md bg-success-emerald/15 text-success-emerald" }, f.app) : f.app ?? "—"),
          ]);
        })),
      ]),
    ])
  );
  return selected;
}
