import { displayParts, displayZoneName, isZoneTimeDisplay } from "../dom.js";
import { onThemeChange } from "../theme.js";
import { el, ACT, actTimes, famChips } from "./util.js";

const SUBS = Object.keys(ACT); // only sub-artifacts with an explicit act-time key; each Prefetch run time is its own mark
let redraw = null; // the mounted view's canvas painter, for theme changes
onThemeChange(() => redraw?.());

export const view = {
  id: "day-timeline",
  label: "Day timeline",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const fam = ctx.family(SUBS);
    // one pass: lane -> display-zone day -> 1440 minute bins {n, f}
    const lanes = new Map(), dayCount = new Map();
    for (const f of fam.rows) {
      for (const t of actTimes(f)) {
        const p = displayParts(t);
        let lane = lanes.get(f.SubArtifact); if (!lane) lanes.set(f.SubArtifact, lane = new Map());
        let bins = lane.get(p.day); if (!bins) lane.set(p.day, bins = new Array(1440));
        const m = p.hour * 60 + p.minute;
        const b = bins[m]; if (b) b.n++; else bins[m] = { n: 1, f };
        dayCount.set(p.day, (dayCount.get(p.day) ?? 0) + 1);
      }
    }
    const days = [...dayCount.keys()].sort();
    const bar = el("div", { class: "bc-bar" });
    r.appendChild(bar);
    if (!days.length) { bar.append(el("span", { class: "bc-chip" }, "No timestamped events in these sub-artifacts"), ...famChips(fam, "bc-chip")); return () => r.remove(); }
    const sel = el("select", { "aria-label": "Day" }, days.map((d) => el("option", { value: d }, `${d} (${dayCount.get(d)})`)));
    sel.value = [...dayCount].sort((a, b) => b[1] - a[1])[0][0]; // busiest day first
    bar.append(sel, el("span", { class: "bc-chip" }, `${days.length} days`), el("span", { class: "bc-chip" }, `times in ${isZoneTimeDisplay() ? displayZoneName() : "UTC"}, one tick per minute, brighter = more events`), ...famChips(fam, "bc-chip"));
    const body = el("div");
    r.appendChild(body);
    const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim() || "#06b6d4";
    const draw = () => {
      body.replaceChildren();
      const d = sel.value;
      body.appendChild(el("div", { class: "bc-lane" }, [el("span", { class: "bc-lane-l" }), el("span", { class: "bc-mono bc-muted" }, "00:00      04:00      08:00      12:00      16:00      20:00      24:00")]));
      const col = css("--color-accent-cyan"), ink = css("--color-text-muted");
      for (const [name, lane] of lanes) {
        const bins = lane.get(d);
        if (!bins) continue;
        const cv = el("canvas", { width: 1440, height: 26, role: "img", "aria-label": name + " on " + d });
        const g = cv.getContext("2d");
        g.strokeStyle = ink; g.globalAlpha = 0.25;
        for (let hr = 0; hr <= 24; hr += 4) { g.beginPath(); g.moveTo(hr * 60, 0); g.lineTo(hr * 60, 26); g.stroke(); }
        g.fillStyle = col;
        let total = 0;
        for (let m = 0; m < 1440; m++) { const b = bins[m]; if (!b) continue; total += b.n; g.globalAlpha = Math.min(1, 0.45 + Math.log2(b.n) / 6); g.fillRect(m, 3, 2, 20); }
        cv.addEventListener("click", (e) => {
          const rc = cv.getBoundingClientRect(), m0 = Math.floor(((e.clientX - rc.left) / rc.width) * 1440);
          for (let k = 0; k < 6; k++) for (const m of [m0 - k, m0 + k]) if (bins[m]) { ctx.openRecord(bins[m].f); return; }
        });
        cv.addEventListener("mousemove", (e) => {
          const rc = cv.getBoundingClientRect(), m = Math.floor(((e.clientX - rc.left) / rc.width) * 1440), b = bins[m];
          cv.title = b ? `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")} · ${b.n} event(s)` : "";
        });
        body.appendChild(el("div", { class: "bc-lane" }, [el("span", { class: "bc-lane-l", title: name }, name), cv, el("span", { class: "bc-chip" }, total)]));
      }
    };
    sel.addEventListener("change", draw);
    draw();
    redraw = draw;
    return () => { if (redraw === draw) redraw = null; r.remove(); };
  },
};
