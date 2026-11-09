import { el, pick, tsOf, clock, dayOf, bdi, clickable, vlist, famChips, sevTone, facets } from "./util.js";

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

const hostOf = (u) => { try { return new URL(u).host; } catch { return ""; } };
const PLURAL = { visit: "visits", search: "searches", download: "downloads", bookmark: "bookmarks", site: "top sites", tab: "open tabs" };
const KIND_LABEL = { visit: "Visit", search: "Search", download: "Download", bookmark: "Bookmark", site: "Top site", tab: "Open tab" };

export const view = {
  id: "browser-sessions",
  label: "Browser sessions",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root bs" });
    container.replaceChildren(r);
    const fam = ctx.family([ctx.subArtifact]); // only the open sub-artifact's rows, never its siblings
    const ev = fam.rows.map(toEvent);
    const stat = el("div", { class: "bc-bar" });
    const fb = facets(ev, [["Browser", (e) => e.browser], ["Type", (e) => KIND_LABEL[e.kind]]], () => draw());
    const holder = el("div", { class: "bs-holder" });
    r.append(stat, ...(fb.node ? [fb.node] : []), holder);
    const draw = () => {
      holder.replaceChildren();
      const shown = ev.filter(fb.pass);
      const timed = shown.filter((e) => !Number.isNaN(e.t)).sort((a, b) => a.t - b.t);
      const undated = shown.filter((e) => Number.isNaN(e.t));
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
        const mix = Object.keys(PLURAL).filter((k) => n(k)).map((k) => `${n(k)} ${PLURAL[k]}`).join(", ");
        items.push({ ses: s, text: `${clock(s.start, true)} to ${clock(s.end, true)}  ·  ${s.ev.length} item(s): ${mix}` });
        s.ev.forEach((e) => items.push(e));
      }
      if (undated.length) { items.push({ day: "No timestamp" }); undated.forEach((e) => items.push(e)); }
      stat.replaceChildren(el("span", { class: "bc-chip" }, `${shown.length} events`), el("span", { class: "bc-chip" }, `${sessions.length} sessions (a 30 minute gap starts a new one)`), el("span", { class: "bc-chip" }, `${shown.filter((e) => e.exe).length} executable downloads`), ...famChips(fam, "bc-chip"));
      vlist(ctx, holder, items, (it) => {
        if (it.day) return el("div", { class: "bs-day" }, it.day);
        if (it.ses) return el("div", { class: "bs-ses" }, [el("b", {}, bdi(it.ses.b)), el("span", { class: "bc-muted" }, it.text)]);
        const host = hostOf(it.url);
        const n = el("div", { class: "bs-ev" }, [
          el("span", { class: "bs-t" }, Number.isNaN(it.t) ? "--:--:--" : clock(it.t, true)),
          el("span", { class: "bs-dot " + it.kind, "aria-hidden": "true" }, GLYPH[it.kind]),
          el("span", { class: "bs-main" }, [el("span", { class: "bs-title" }, bdi(it.label || it.url || "(untitled)")), host && host !== it.label ? el("span", { class: "bs-host" }, bdi(host)) : null]),
          it.kind !== "visit" ? el("span", { class: "bc-tag" }, KIND_LABEL[it.kind]) : null,
          it.exe ? el("span", { class: "bc-tag " + sevTone(it.f.Severity) }, "executable") : null,
        ]);
        return clickable(n, ctx, it.f);
      }, "bs-list", (it) => (it.day ? 52 : it.ses ? 40 : 56));
    };
    draw();
    return () => r.remove();
  },
};
