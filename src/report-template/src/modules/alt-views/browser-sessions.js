import "./alt-views-batch-c.css";
import { pick, tsOf, fmtT, dayOf, h, family, clickable, vlist, root } from "./batch-c-util.js";

const SUBS = ["Browsing History", "Search Terms", "Downloads", "Bookmarks", "Top Sites", "Open Tabs / Sessions", "Executable Download", "Download Provenance (Quarantine)"];
const GAP = 30 * 60 * 1000;
const KIND = { "Browsing History": "visit", "Search Terms": "search", Downloads: "download", "Executable Download": "download", "Download Provenance (Quarantine)": "download", Bookmarks: "bookmark", "Top Sites": "site", "Open Tabs / Sessions": "tab" };
const GLYPH = { visit: "→", search: "?", download: "↓", bookmark: "★", site: "◆", tab: "▭" };
const EXE = /\.(exe|msi|dmg|pkg|app|sh|bat|cmd|ps1|jar|apk|deb|rpm|crx|scr|dll|appimage)$/i;

function toEvent(f) {
  const F = f.Fields ?? {};
  const kind = KIND[f.SubArtifact] ?? "visit";
  const t = tsOf(F, ["visit_time_utc", "searched_at_utc", "quarantined_utc", "download_time_utc", "date_added_utc", "last_visit_utc", "last_accessed_utc"]);
  const file = pick(F, ["file_name", "target_path", "filename"]);
  const label = kind === "search" ? F.term : kind === "download" ? file || pick(F, ["downloaded_from_url", "url"]) : pick(F, ["title", "name", "url"]) || F.url;
  const exe = f.SubArtifact === "Executable Download" || (kind === "download" && (EXE.test(String(file)) || /executable|installer|script/i.test(String(F.file_type ?? ""))));
  return { f, kind, t, browser: String(pick(F, ["browser", "responsible_app", "downloaded_by"]) || "(unknown)"), label: String(label ?? ""), url: String(pick(F, ["url", "downloaded_from_url"])), exe };
}

export const view = {
  id: "browser-sessions",
  label: "Browser sessions",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const ev = family(ctx, SUBS).map(toEvent);
    const timed = ev.filter((e) => !Number.isNaN(e.t)).sort((a, b) => a.t - b.t);
    const undated = ev.filter((e) => Number.isNaN(e.t));
    const byBrowser = new Map();
    for (const e of timed) { if (!byBrowser.has(e.browser)) byBrowser.set(e.browser, []); byBrowser.get(e.browser).push(e); }
    // sessions per browser: gap > 30 min starts a new one
    const sessions = [];
    for (const [b, list] of byBrowser) {
      let cur = null;
      for (const e of list) {
        if (!cur || e.t - cur.end > GAP) { cur = { b, start: e.t, end: e.t, ev: [] }; sessions.push(cur); }
        cur.ev.push(e); cur.end = e.t;
      }
    }
    sessions.sort((a, b) => b.start - a.start);
    const items = [];
    let day = "";
    for (const s of sessions) {
      const d = dayOf(s.start);
      if (d !== day) { items.push({ day: d }); day = d; }
      const n = (k) => s.ev.filter((e) => e.kind === k).length;
      items.push({ ses: `${s.b} · ${fmtT(s.start).slice(11)}–${fmtT(s.end).slice(11)} · ${n("visit")} visits, ${n("search")} searches, ${n("download")} downloads` });
      s.ev.forEach((e) => items.push(e));
    }
    if (undated.length) { items.push({ day: "No timestamp" }); undated.forEach((e) => items.push(e)); }
    r.appendChild(h("div", "bc-bar")).append(h("span", "bc-chip", `${ev.length} events`), h("span", "bc-chip", `${sessions.length} sessions`), h("span", "bc-chip", `${ev.filter((e) => e.exe).length} executable downloads`));
    vlist(ctx, r, items, (it) => {
      if (it.day) return h("div", "bc-hd", it.day);
      if (it.ses) return h("div", "bc-hd bc-muted", it.ses);
      const n = h("div", "bc-item bc-mono");
      n.append(h("span", "bc-muted", (Number.isNaN(it.t) ? "--:--:--" : fmtT(it.t).slice(11)) + " "), h("span", it.kind === "search" ? "bc-prompt" : "", GLYPH[it.kind] + " "), document.createTextNode(it.label || it.url || "(untitled)"));
      if (it.exe) n.appendChild(h("span", "bc-tag rose", "executable"));
      if (it.kind !== "visit") n.appendChild(h("span", "bc-tag", it.kind));
      return clickable(n, ctx, it.f);
    }, "", 24);
    return () => r.remove();
  },
};
