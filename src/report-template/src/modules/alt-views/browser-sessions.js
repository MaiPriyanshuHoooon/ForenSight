import { el, pick, tsOf, clock, dayOf, bdi, clickable, vlist, famChips, sevTone } from "./util.js";

const SUBS = ["Browsing History", "Search Terms", "Downloads", "Bookmarks", "Top Sites", "Open Tabs / Sessions", "Executable Download", "Download Provenance (Quarantine)"];
const GAP = 30 * 60 * 1000;
const KIND = { "Browsing History": "visit", "Search Terms": "search", Downloads: "download", "Executable Download": "download", "Download Provenance (Quarantine)": "download", Bookmarks: "bookmark", "Top Sites": "site", "Open Tabs / Sessions": "tab" };
const GLYPH = { visit: "→", search: "?", download: "↓", bookmark: "★", site: "◆", tab: "▭" };
const TIME = ["visit_time_utc", "searched_at_utc", "quarantined_utc", "download_time_utc", "start_utc", "date_added_utc", "last_visit_utc", "last_accessed_utc"];

function toEvent(f) {
  const F = f.Fields ?? {};
  const kind = KIND[f.SubArtifact] ?? "visit";
  const file = pick(F, ["file_name", "target_path", "filename"]);
  const url = pick(F, ["url", "downloaded_from_url", "source_url"]);
  const label = kind === "search" ? F.term : kind === "download" ? file || url : pick(F, ["title", "name", "url"]);
  return { f, kind, t: tsOf(F, TIME), browser: pick(F, ["browser", "responsible_app", "downloaded_by"]) || "(unknown)", label: String(label ?? ""), url, exe: f.SubArtifact === "Executable Download" };
}

export const view = {
  id: "browser-sessions",
  label: "Browser sessions",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family(SUBS);
    const ev = fam.rows.map(toEvent);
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
      items.push({ ses: s, text: ` · ${clock(s.start, true)}–${clock(s.end, true)} · ${n("visit")} visits, ${n("search")} searches, ${n("download")} downloads` });
      s.ev.forEach((e) => items.push(e));
    }
    if (undated.length) { items.push({ day: "No timestamp" }); undated.forEach((e) => items.push(e)); }
    r.appendChild(el("div", { class: "bc-bar" }, [el("span", { class: "bc-chip" }, `${ev.length} events`), el("span", { class: "bc-chip" }, `${sessions.length} sessions`), el("span", { class: "bc-chip" }, `${ev.filter((e) => e.exe).length} executable downloads`), ...famChips(fam, "bc-chip")]));
    vlist(ctx, r, items, (it) => {
      if (it.day) return el("div", { class: "bc-hd" }, it.day);
      if (it.ses) return el("div", { class: "bc-hd bc-muted" }, [bdi(it.ses.b), it.text]);
      const n = el("div", { class: "bc-item bc-mono" }, [el("span", { class: "bc-muted" }, (Number.isNaN(it.t) ? "--:--:--" : clock(it.t, true)) + " "), el("span", { class: it.kind === "search" ? "bc-prompt" : "" }, GLYPH[it.kind] + " "), bdi(it.label || it.url || "(untitled)")]);
      if (it.exe) n.append(el("span", { class: "bc-tag " + sevTone(it.f.Severity) }, "executable"));
      if (it.kind !== "visit") n.append(el("span", { class: "bc-tag" }, it.kind));
      return clickable(n, ctx, it.f);
    }, "", 24);
    return () => r.remove();
  },
};
