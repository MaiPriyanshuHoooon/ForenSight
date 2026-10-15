// Activity: a one-year calendar, a date range, and an hour-of-day heatmap for that range. Loaded after app.js.
const DAY = 864e5, END = Date.UTC(2026, 9, 3), START = END - 364 * DAY;
const GAP = [Date.UTC(2026, 7, 10), Date.UTC(2026, 7, 16)];
// fictional year of activity; seeded so every load looks the same
let seed = 7; const rnd = () => (seed = seed * 16807 % 2147483647) / 2147483647;
const w = h => h < 7 ? .01 : h < 9 ? .3 : h <= 18 ? 1 : h <= 22 ? .5 : .05, wsum = [...Array(24).keys()].reduce((s, h) => s + w(h), 0);
const DAYS = [...Array(365).keys()].map(i => {
  const t = START + i * DAY, dow = new Date(t).getUTCDay();
  let n = (dow === 0 || dow === 6 ? 90 : 260) * (.6 + .8 * rnd());
  if (t >= GAP[0] && t <= GAP[1]) n = 0;
  if (t >= Date.UTC(2026, 8, 28)) n *= 1.5;
  return { t, dow, hours: [...Array(24).keys()].map(h => Math.round(n * w(h) / wsum)), steps: [] };
});
FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => {
  const d = DAYS[Math.round((Date.UTC(2026, s.at[0], s.at[1]) - START) / DAY)];
  if (d) { d.hours[s.at[2]] += 25; d.steps.push({ f, fi, s, k }); }
}));
DAYS.forEach(d => { d.n = d.hours.reduce((a, b) => a + b, 0); });
const MAXD = Math.max(...DAYS.map(d => d.n));
// this machine's normal: average records per hour-of-day across the year
const BASE = [...Array(24).keys()].map(h => DAYS.reduce((s, d) => s + d.hours[h], 0) / DAYS.length);
const iso = t => new Date(t).toISOString().slice(0, 10), dayIdx = v => Math.max(0, Math.min(364, Math.round((Date.parse(v) - START) / DAY)));
const dname = t => { const d = new Date(t); return `${String(d.getUTCDate()).padStart(2, '0')} ${MON[d.getUTCMonth()]}`; };
const WD = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
let r0 = 359, r1 = 364, anchor = null;

function renderActivity() {
  const el = $('vAct'), W = el.clientWidth - 40;
  el.innerHTML = `<div class="vh"><h3>Activity</h3><p>How the PC was used over the last year. Pick a range to see it hour by hour.</p></div>
   <div class="range"><label>From <input type="date" id="d0" min="${iso(START)}" max="${iso(END)}" value="${iso(START + r0 * DAY)}"></label>
    <label>To <input type="date" id="d1" min="${iso(START)}" max="${iso(END)}" value="${iso(START + r1 * DAY)}"></label>
    <span class="presets">${[['Incident week', 359, 364], ['Last 30 days', 335, 364], ['Last 90 days', 275, 364], ['Whole year', 0, 364]].map(([l, a, b]) => `<button data-a="${a}" data-b="${b}" class="${a === r0 && b === r1 ? 'on' : ''}">${l}</button>`).join('')}</span></div>`;
  const setR = (a, b) => { r0 = Math.min(a, b); r1 = Math.max(a, b); renderActivity(); };
  $('d0').onchange = e => setR(dayIdx(e.target.value), r1);
  $('d1').onchange = e => setR(r0, dayIdx(e.target.value));
  el.querySelectorAll('.presets button').forEach(b => b.onclick = () => setR(+b.dataset.a, +b.dataset.b));

  // year calendar: one square per day, click a day, shift-click to extend
  const off = DAYS[0].dow, cols = Math.ceil((365 + off) / 7), cs = Math.min(16, (W - 34) / cols - 3), step = cs + 3;
  const cal = add(el, 'svg', { width: W, height: 7 * step + 24, 'font-family': 'Plex', class: 'cal' });
  [1, 3, 5].forEach(r => add(cal, 'text', { x: 0, y: 20 + r * step + cs - 3, fill: '#64748b', 'font-size': 10 }, WD[r]));
  DAYS.forEach((d, i) => {
    const c = Math.floor((i + off) / 7), r = (i + off) % 7, x = 34 + c * step, y = 18 + r * step, inR = i >= r0 && i <= r1;
    if (new Date(d.t).getUTCDate() === 1) add(cal, 'text', { x, y: 11, fill: '#64748b', 'font-size': 10 }, MON[new Date(d.t).getUTCMonth()]);
    const sev = d.steps.length ? SEV[d.steps.some(s => s.f.sev === 'H') ? 'H' : 'M'] : null;
    const sq = add(cal, 'rect', { x, y, width: cs, height: cs, rx: 3, fill: d.n ? `rgba(59,130,246,${.1 + .8 * d.n / MAXD})` : '#151d2e', stroke: sev || 'none', 'stroke-width': 1.6, opacity: inR ? 1 : .28 });
    sq.style.cursor = 'pointer';
    sq.addEventListener('click', e => { if (e.shiftKey && anchor != null) setR(anchor, i); else { anchor = i; setR(i, i); } });
    hover(sq, e => tip(e, `${WD[d.dow]} ${dname(d.t)} ${new Date(d.t).getUTCFullYear()}`,
      [['Activity', d.n ? `${d.n} records` : 'no records at all'], ...(d.n ? [] : [['Note', 'machine off, or records removed']]), ...d.steps.map(({ f, s }) => [f.name.split(' ')[0], s.t])], sev));
  });
  el.insertAdjacentHTML('beforeend', `<div class="vfoot"><span class="key" style="background:rgba(59,130,246,.6)"></span> busier day &nbsp; <span class="key" style="background:#151d2e;border-color:#334155"></span> no records &nbsp; <span class="key" style="border-color:${SEV.H}"></span> day with a finding step &nbsp; faded = outside the range &nbsp;·&nbsp; click a day, shift-click to extend</div>`);

  // hour-of-day heatmap: one row per day for short ranges, one row per weekday for long ones
  const span = r1 - r0 + 1, byDay = span <= 14, rows = [];
  if (byDay) for (let i = r0; i <= r1; i++) rows.push({ label: `${WD[DAYS[i].dow]} ${dname(DAYS[i].t)}`, days: [DAYS[i]] });
  else for (let k = 1; k <= 7; k++) { const dw = k % 7; rows.push({ label: WD[dw], days: DAYS.slice(r0, r1 + 1).filter(d => d.dow === dw) }); }
  el.insertAdjacentHTML('beforeend', `<div class="hh"><b>${dname(START + r0 * DAY)} – ${dname(START + r1 * DAY)}</b> · ${span} day${span > 1 ? 's' : ''} · ${byDay ? 'one row per day' : 'average per weekday'}</div>`);
  const L = 74, cw = (W - L) / 24, ch = byDay ? 26 : 24, hm = add(el, 'svg', { width: W, height: rows.length * ch + 26, 'font-family': 'Plex' });
  rows.forEach((row, r) => {
    const y = r * ch;
    add(hm, 'text', { x: 0, y: y + ch / 2 + 4, fill: '#94a3b8', 'font-size': 11 }, row.label);
    for (let h = 0; h < 24; h++) {
      const v = row.days.reduce((s, d) => s + d.hours[h], 0) / Math.max(1, row.days.length), x = L + h * cw;
      const here = row.days.flatMap(d => d.steps).filter(({ s }) => s.at[2] === h)  // dots survive averaging so one night still shows
     , mine = here.some(t => t.fi === sel);
      const odd = v >= 8 && v > 4 * BASE[h] + 2;  // well above this hour's yearly normal
      const c = add(hm, 'rect', { x: x + 1, y: y + 1, width: cw - 2, height: ch - 2, rx: 3, fill: `rgba(59,130,246,${.05 + Math.min(.9, v / 70)})`, stroke: mine ? '#7dd3fc' : odd ? SEV.M : 'none', 'stroke-width': 1.6, 'stroke-dasharray': mine ? '' : '3 2' });
      here.forEach(({ f }, i) => add(hm, 'circle', { cx: x + cw / 2 + (i - (here.length - 1) / 2) * 7, cy: y + ch / 2, r: 3.2, fill: SEV[f.sev], opacity: mine || !here.length ? 1 : .5, 'pointer-events': 'none' }));
      hover(c, e => tip(e, `${row.label} · ${String(h).padStart(2, '0')}:00–${String(h + 1).padStart(2, '0')}:00`,
        [['Activity', `${Math.round(v)} records${byDay ? '' : ' (average)'}`], ['Usual', `about ${Math.round(BASE[h])} at this hour`], ...(odd ? [['Flag', '<i style="color:#f59e0b">unusual for this machine</i>']] : []), ...here.map(({ f, s }) => [f.name.split(' ')[0], s.t])], here[0] ? SEV[here[0].f.sev] : odd ? SEV.M : null));
      if (here.length) c.addEventListener('click', () => select(here[0].fi));
    }
  });
  [0, 3, 6, 9, 12, 15, 18, 21].forEach(h => add(hm, 'text', { x: L + h * cw + 2, y: rows.length * ch + 16, fill: '#64748b', 'font-size': 10 }, String(h).padStart(2, '0') + ':00'));
  el.insertAdjacentHTML('beforeend', `<div class="vfoot"><span class="key" style="background:rgba(59,130,246,.5)"></span> busier &nbsp; <span class="dot" style="background:${SEV.H}"></span><span class="dot" style="background:${SEV.M}"></span> finding step &nbsp; <span class="key" style="border-color:#7dd3fc"></span> selected finding &nbsp; <span class="key" style="border:1.5px dashed ${SEV.M}"></span> unusual hour for this machine</div>`);
}

const _select = select;
select = i => { _select(i); renderActivity(); };
renderActivity();
addEventListener('resize', renderActivity);
