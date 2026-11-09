/* Story: one timeline you can read at two scales, then the same events told as three chapters. */
(function () {
  const I = FS.icon, { F, LANES, sev, esc } = D;
  const hover = window.VARIANT === "hover";
  const HOLD = { high: "var(--sev-high)", medium: "var(--sev-medium)" };
  const t2s = (t) => { const p = t.slice(11, 19).split(":"); return +p[0] * 3600 + +p[1] * 60 + +p[2]; };

  /* overview strip: events per day across the scan period */
  const OW = 1144, OH = 76, N = 52, obw = OW / N;
  const per = Array(N).fill(0); per[0] = 3; per[8] = 1; per[49] = 17; per[51] = 2;
  const ov = per.map((v, i) => v ? `<rect x="${i * obw + 2}" y="${OH - 22 - Math.max(5, v / 17 * (OH - 30))}" width="${obw - 4}" height="${Math.max(5, v / 17 * (OH - 30))}" rx="3" fill="${i === 49 ? "var(--tint)" : "rgba(255,255,255,.34)"}"/>` : `<rect x="${i * obw + obw / 2 - 1}" y="${OH - 24}" width="2" height="2" fill="rgba(255,255,255,.14)"/>`).join("");
  const ovNums = per.map((v, i) => v ? `<text x="${i * obw + obw / 2}" y="${OH - 22 - Math.max(5, v / 17 * (OH - 30)) - 5}" text-anchor="middle" style="fill:var(--label-2)">${v}</text>` : "").join("");
  const ovTicks = [[0, "31 Aug"], [7, "7 Sep"], [14, "14 Sep"], [21, "21 Sep"], [28, "28 Sep"], [35, "5 Oct"], [42, "12 Oct"], [49, "19 Oct"]].map(([i, t]) => `<text x="${i * obw + obw / 2}" y="${OH - 4}" text-anchor="middle">${t}</text>`).join("");
  const bx = 49 * obw - 6, bwid = obw + 12;
  const brush = `<rect x="${bx}" y="2" width="${bwid}" height="${OH - 26}" rx="8" fill="rgba(110,168,255,.14)" stroke="var(--tint)" stroke-width="1.5"/>`;

  /* focus lanes: 19 Oct 21:06 to 21:16 */
  const LW = 1144, L0 = 112, LR = 20, T0 = t2s("2026-10-19T21:07:00"), T1 = t2s("2026-10-19T21:14:00"), RH = 46, TOP = 34;
  const X = (s) => L0 + (s - T0) / (T1 - T0) * (LW - L0 - LR);
  const ev = F.filter((f) => f.t.startsWith("2026-10-19") && t2s(f.t) >= T0 && t2s(f.t) <= T1);
  let lanes = "", dots = "", tipAt = null;
  LANES.forEach((ln, li) => {
    const y = TOP + li * RH + RH / 2;
    lanes += `<line class="grid-line" x1="${L0}" x2="${LW - LR}" y1="${y}" y2="${y}"/><text x="0" y="${y + 4}" style="fill:var(--label-2);font-size:12.5px">${ln}</text>`;
    const list = ev.filter((f) => f.lane === ln).sort((a, b) => t2s(a.t) - t2s(b.t)), cl = [];
    list.forEach((f) => { const c = cl[cl.length - 1]; if (c && t2s(f.t) - t2s(c[c.length - 1].t) <= 8) c.push(f); else cl.push([f]); });
    cl.forEach((c) => {
      const x = X(c.reduce((a, f) => a + t2s(f.t), 0) / c.length), w = c.some((f) => f.sev === "high") ? "high" : "medium", sel = c.some((f) => f.i === 6);
      if (sel) tipAt = [x, y];
      dots += `<g>${sel && hover ? `<circle cx="${x}" cy="${y}" r="17" fill="none" stroke="var(--tint)" stroke-width="2"/>` : ""}<circle cx="${x}" cy="${y}" r="${c.length > 1 ? 12 : 8}" fill="${HOLD[w]}" stroke="var(--canvas)" stroke-width="2.5"/>${c.length > 1 ? `<text x="${x}" y="${y + 4}" text-anchor="middle" style="fill:#1a1204;font-weight:650;font-size:11.5px">${c.length}</text>` : ""}</g>`;
    });
  });
  let ticks = ""; for (let m = 6; m <= 16; m++) { const x = X(m * 60 - 21 * 3600 + 21 * 3600 + 0) ; }
  for (let m = 0; m <= 7; m++) { const x = L0 + m / 7 * (LW - L0 - LR); ticks += `<line class="grid-line" x1="${x}" x2="${x}" y1="${TOP}" y2="${TOP + 7 * RH}" stroke-dasharray="2 5"/><text x="${x}" y="14" text-anchor="middle">21:${String(7 + m).padStart(2, "0")}</text>`; }
  const FH = TOP + 7 * RH + (hover ? 120 : 14);

  const tip = hover && tipAt ? `<div class="tip" style="left:${tipAt[0] + 22}px;top:${tipAt[1] + 22}px;width:290px"><div style="display:flex;gap:8px;align-items:center;margin-bottom:6px">${sev("high")}<span class="c-3 t-footnote num">21:08:17 UTC</span></div><div class="tt" style="font-weight:600">A new account, p2-admin, was created and made an administrator</div><div class="t-footnote c-3" style="margin-top:6px">Priyanshu. 4 steps. Click to open the chain.</div></div>` : "";

  const ch = (when, head, lead, items, more, n) => { const W = items.some((x) => x[2]) ? 176 : 96; return `<section class="card" style="display:grid;grid-template-columns:300px 1fr;gap:40px;padding:32px">
    <div><div class="t-subhead c-3 num">${when}</div><h3 class="t-title3" style="margin:6px 0 10px">${head}</h3><p class="t-subhead c-2" style="margin:0;line-height:20px">${lead}</p><div class="t-footnote c-3" style="margin-top:14px">${n} events in this chapter</div></div>
    <div class="rows">${items.map((x) => `<a class="row ${hover && x[4] ? "selected" : ""}" href="#" style="align-items:flex-start;padding:12px 14px"><span class="t-footnote c-3 num" style="width:92px;padding-top:2px;flex:none">${x[0]}</span><span style="width:${W}px;flex:none">${sev(x[1], x[2])}</span><div class="grow"><div class="t-body w5" style="white-space:normal">${x[3]}</div></div></a>`).join("")}${more ? `<div style="padding:6px 8px"><button class="btn ghost">Show ${more} more${I("chevron")}</button></div>` : ""}</div></section>`; };

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Story</h1><p>What happened on this machine, in the order it happened. Read the timeline first, then the chapters.</p></div>
    <div class="seg" role="group" aria-label="Whose activity"><button aria-pressed="true">Everyone <span class="n">23</span></button><button aria-pressed="false">Priyanshu <span class="n">18</span></button><button aria-pressed="false">p2-admin <span class="n">3</span></button><button aria-pressed="false">System <span class="n">2</span></button></div></div>

  <div class="card"><div class="card-head"><div><h3>Timeline</h3><p class="sub">The strip shows the whole scan period. The lanes below zoom into the busiest seven minutes.</p></div>
    <div class="viz-tools">${["zoomIn:Zoom in", "zoomOut:Zoom out", "reset:Reset view", "expand:Expand"].map((t) => `<button aria-label="${t.split(":")[1]}">${I(t.split(":")[0])}</button>`).join("")}</div></div>
    <svg class="chart" viewBox="0 0 ${OW} ${OH}" role="img" aria-label="Events per day, 31 August to 21 October; 17 fall on 19 October">${ov}${ovNums}${brush}${ovTicks}</svg>
    <div style="display:flex;justify-content:space-between;align-items:center;margin:20px 0 14px"><div class="t-headline" style="font-size:15px">19 Oct 2026, 21:07 to 21:14 UTC</div><div class="legend"><span><i class="fill-high" style="border-radius:50%"></i>High</span><span><i class="fill-medium" style="border-radius:50%"></i>Medium</span><span class="c-3">A number means several events within 8 seconds</span></div></div>
    <div style="position:relative"><svg class="chart" viewBox="0 0 ${LW} ${FH}" role="img" aria-label="Seven lanes of events between 21:07 and 21:14 on 19 October">${ticks}${lanes}${dots}</svg>${tip}</div>
    <div class="t-footnote c-3" style="margin-top:6px">Connected: nothing in this window, 2 events on 21 Oct. One more Ran event at 21:59 is outside this view.</div></div>

  <div class="section-h"><h2>In three chapters</h2><span class="aside">23 findings, oldest first</span></div>
  <div style="display:flex;flex-direction:column;gap:20px">
  ${ch("31 Aug to 8 Sep 2026", "Programs were set to start automatically", "Three programs named like Windows components were put in place weeks before anything else happened. Each was set to start on boot.", [["31 Aug, 22:10", "high", "", "svchost-update.exe was set to start automatically, then ran"], ["31 Aug, 22:12", "high", "", "SQLITE3.EXE ran, arrived, started automatically, then was hidden"], ["31 Aug, 22:10", "medium", "", "A new service runs from a user folder: SeedOutsideSvc"], ["8 Sep, 04:27", "high", "", "svchost-helper.exe ran, then was set to start automatically"]], 0, 4)}
  ${ch("19 Oct 2026, 21:08 to 21:59", "Six minutes of cleanup, a new account and new tools", "Priyanshu cleared two event logs, created an administrator account, and brought in Tor, VeraCrypt and a file already on the flagged list.", [["21:08:14", "medium", "", "The Security and Application event logs were cleared"], ["21:08:17", "high", "", "A new account, p2-admin, was created and made an administrator", 1], ["21:09:58", "medium", "", "A possible malware dropper arrived: p2-invoice-viewer.exe"], ["21:10:02", "high", "", "A flagged file arrived from the internet and was opened: p2-flagged-tool.exe"], ["21:10:31", "medium", "", "VeraCrypt was run, a way to keep data hidden"]], 11, 17)}
  ${ch("21 Oct 2026, 12:27 to 12:44", "Remote access, two days later", "The new account was used from another session, and one of the planted programs is talking to a flagged address as the scan ran.", [["12:27:16", "medium", "", "A remote session ran new programs as p2-admin"], ["12:44:09", "high", "", "A live connection to a flagged address: 203.0.113.50:443 from svchost-update.exe"], ["12:44:09", "critical", "ioc", "svchost-update.exe is connected to the address right now"]], 0, 2)}
  </div>`;
  FS.mount({ page: "story" });
  window.__ready = true;
})();
