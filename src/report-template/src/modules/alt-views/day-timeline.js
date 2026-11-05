import { displayParts, displayZoneName, isZoneTimeDisplay } from "../dom.js";
import { hiddenChip, el, ACT, actTimes, pick, clock, bdi, clickable, vlist, famChips, facets } from "./util.js";

// Sub-artifacts with an explicit act-time key and real data; a Prefetch run list gives one entry per run time.
const SUBS = ["Prefetch", "BAM/DAM", "UserAssist", "Amcache", "Process Execution", "Interactive Sessions", "RDP Sessions", "System Journal (journald)", "Unified Logs", "App Usage", "Process Activity"].filter((s) => ACT[s]);
const TITLE = ["executable", "image_path", "name_rot13_decoded", "data_NewProcessName", "process_name", "app", "summary", "message", "path", "user_account", "event", "script_text"];
const SUB = ["bundle_id", "user_account", "data_Address", "vendor", "run_count", "syslog_identifier", "logging_process", "product_name"];
const cut = (s, n) => (s.length > n ? s.slice(0, n) + "…" : s);

export const view = {
  id: "day-timeline",
  label: "Timeline",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root vt" });
    container.replaceChildren(r);
    const fam = ctx.family(SUBS);
    const events = [], dayCount = new Map();
    for (const f of fam.rows) for (const t of actTimes(f)) { const day = displayParts(t).day; events.push({ t, f, day }); dayCount.set(day, (dayCount.get(day) ?? 0) + 1); }
    const days = [...dayCount.keys()].sort();
    const noTime = hiddenChip(fam.rows.filter((f) => !actTimes(f).length).length, "no time", "bc-chip");
    const bar = el("div", { class: "bc-bar" });
    r.appendChild(bar);
    if (!days.length) { bar.append(el("span", { class: "bc-chip" }, "No timestamped events in these sub-artifacts"), ...(noTime ? [noTime] : []), ...famChips(fam, "bc-chip")); return () => r.remove(); }
    const sel = el("select", { "aria-label": "Day" }, days.slice().reverse().map((d) => el("option", { value: d }, `${d} (${dayCount.get(d)})`)));
    sel.value = [...dayCount].sort((a, b) => b[1] - a[1])[0][0]; // busiest day first
    const fb = facets(events, [["Source", (e) => e.f.SubArtifact]], () => draw());
    const holder = el("div", { class: "vt-holder" });
    r.append(...(fb.node ? [fb.node] : []), holder);
    bar.append(sel, el("span", { class: "bc-chip" }, `${days.length} days`), el("span", { class: "bc-chip" }, `times in ${isZoneTimeDisplay() ? displayZoneName() : "UTC"}`), ...(noTime ? [noTime] : []), ...famChips(fam, "bc-chip"));
    const draw = () => {
      holder.replaceChildren();
      const day = events.filter((e) => e.day === sel.value && fb.pass(e)).sort((a, b) => a.t - b.t);
      const items = [];
      let hour = -1;
      for (const e of day) {
        const h = displayParts(e.t).hour;
        if (h !== hour) { hour = h; items.push({ head: `${String(h).padStart(2, "0")}:00`, n: day.filter((x) => displayParts(x.t).hour === h).length }); }
        items.push(e);
      }
      if (!items.length) { holder.append(el("div", { class: "abb-empty" }, "No events on this day for the chosen source.")); return; }
      vlist(ctx, holder, items, (it) => {
        if (it.head) return el("div", { class: "vt-hour" }, [it.head, el("span", { class: "bc-muted" }, `  ${it.n} event(s)`)]);
        const F = it.f.Fields ?? {};
        const title = pick(F, TITLE) || it.f.SubArtifact, sub = pick(F, SUB);
        return clickable(el("div", { class: "vt-ev" }, [
          el("span", { class: "vt-t" }, clock(it.t, true)),
          el("span", { class: "vt-rail", "aria-hidden": "true" }, el("i")),
          el("span", { class: "vt-main" }, [el("span", { class: "vt-title" }, bdi(cut(title, 140))), el("span", { class: "vt-sub" }, [it.f.SubArtifact, sub ? " · " : "", sub ? bdi(cut(sub, 80)) : ""])]),
        ]), ctx, it.f);
      }, "vt-list", (it) => (it.head ? 40 : 58));
    };
    sel.addEventListener("change", draw);
    draw();
    return () => r.remove();
  },
};
