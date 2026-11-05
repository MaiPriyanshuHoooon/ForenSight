import "./alt-views-batch-c.css";
import { tsOf, dayOf, fmtT, h, root } from "./batch-c-util.js";

const SUBS = ["Process Execution", "Prefetch", "UserAssist", "BAM/DAM", "Amcache", "Logon Events", "Interactive Sessions", "RDP Sessions", "System Journal (journald)", "Unified Logs", "App Usage", "Unusual-Hours Activity", "Process Activity", "iPhone Unified Log Events", "Android Log Events", "Logged Process Starts"];

export const view = {
  id: "day-timeline",
  label: "Day timeline",
  subArtifacts: SUBS,
  render(container, ctx) {
    const r = root(container);
    const set = new Set(SUBS);
    // one pass: lane -> day -> 1440 minute bins {n, f}
    const lanes = new Map(), dayCount = new Map();
    const src = ctx.allFacts ?? ctx.rows;
    for (const f of src) {
      if (!set.has(f.SubArtifact)) continue;
      const t = tsOf(f.Fields);
      if (Number.isNaN(t)) continue;
      const d = dayOf(t);
      let lane = lanes.get(f.SubArtifact); if (!lane) lanes.set(f.SubArtifact, lane = new Map());
      let bins = lane.get(d); if (!bins) lane.set(d, bins = new Array(1440));
      const m = Math.floor((t % 86400000) / 60000);
      const b = bins[m]; if (b) b.n++; else bins[m] = { n: 1, f };
      dayCount.set(d, (dayCount.get(d) ?? 0) + 1);
    }
    const days = [...dayCount.keys()].sort();
    const bar = h("div", "bc-bar"); r.appendChild(bar);
    if (!days.length) { bar.appendChild(h("span", "bc-chip", "No timestamped events in these sub-artifacts")); return () => r.remove(); }
    const sel = h("select"); sel.setAttribute("aria-label", "Day");
    days.forEach((d) => { const o = h("option", null, `${d} (${dayCount.get(d)})`); o.value = d; sel.appendChild(o); });
    sel.value = [...dayCount].sort((a, b) => b[1] - a[1])[0][0]; // busiest day first
    bar.append(sel, h("span", "bc-chip", `${days.length} days`), h("span", "bc-chip", "one tick per minute, brighter = more events"));
    const body = h("div"); r.appendChild(body);
    const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim() || "#06b6d4";
    const draw = () => {
      body.textContent = "";
      const d = sel.value;
      const axis = h("div", "bc-lane"); axis.append(h("span", "bc-lane-l"), h("span", "bc-mono bc-muted", "00:00      04:00      08:00      12:00      16:00      20:00      24:00"));
      body.appendChild(axis);
      const col = css("--color-accent-cyan"), ink = css("--color-text-muted");
      for (const [name, lane] of lanes) {
        const bins = lane.get(d); if (!bins) continue;
        const row = h("div", "bc-lane"), lab = h("span", "bc-lane-l", name); lab.title = name;
        const cv = document.createElement("canvas"); cv.width = 1440; cv.height = 26; cv.setAttribute("role", "img"); cv.setAttribute("aria-label", name + " on " + d);
        const g = cv.getContext("2d");
        g.strokeStyle = ink; g.globalAlpha = 0.25; for (let hr = 0; hr <= 24; hr += 4) { g.beginPath(); g.moveTo(hr * 60, 0); g.lineTo(hr * 60, 26); g.stroke(); }
        g.fillStyle = col;
        let total = 0;
        for (let m = 0; m < 1440; m++) { const b = bins[m]; if (!b) continue; total += b.n; g.globalAlpha = Math.min(1, 0.45 + Math.log2(b.n) / 6); g.fillRect(m, 3, 2, 20); }
        cv.addEventListener("click", (e) => {
          const rc = cv.getBoundingClientRect(); const m0 = Math.floor(((e.clientX - rc.left) / rc.width) * 1440);
          for (let k = 0; k < 6; k++) for (const m of [m0 - k, m0 + k]) if (bins[m]) { ctx.openRecord(bins[m].f); return; }
        });
        cv.addEventListener("mousemove", (e) => {
          const rc = cv.getBoundingClientRect(); const m = Math.floor(((e.clientX - rc.left) / rc.width) * 1440); const b = bins[m];
          cv.title = b ? `${fmtT(Date.parse(d + "T00:00:00Z") + m * 60000).slice(11, 16)} · ${b.n} event(s)` : "";
        });
        row.append(lab, cv, h("span", "bc-chip", total));
        body.appendChild(row);
      }
    };
    sel.addEventListener("change", draw); draw();
    return () => r.remove();
  },
};
