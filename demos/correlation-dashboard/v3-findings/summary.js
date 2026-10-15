// Machine summary: seven trial views of the whole system, not just the findings. Loaded after views.js.
const D = s => Date.parse(s.length === 10 ? s + 'T00:00:00Z' : s + 'Z');
const dshort = t => { const d = new Date(t); return `${p2(d.getUTCDate())} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
const card = (id, title, q) => { const el = $(id); el.innerHTML = `<div class="vh"><h3>${title}</h3><p>${q}</p></div>`; return el; };
const sevOf = fi => fi == null ? null : SEV[FINDINGS[fi].sev];
const fname = fi => fi == null ? null : FINDINGS[fi].name;
const svgIn = (el, h) => add(el, 'svg', { width: el.clientWidth - 40, height: h, 'font-family': 'Plex' });

// 1. Data horizon: how far back each source reaches. A source that starts late was cleared or rolled over.
const HORIZON = [
  ['Browser history', 'Chrome', '2025-10-03'], ['Downloads', 'Chrome', '2026-02-11'],
  ['Program runs', 'Prefetch', '2026-08-22', 'keeps the last 1,024 programs, so this is normal'],
  ['Program inventory', 'Amcache', '2025-10-03'], ['User launches', 'UserAssist', '2025-11-19'],
  ['Autoruns', 'Run keys', '2026-01-08'], ['USB history', 'setupapi + registry', '2025-12-02'],
  ['PowerShell history', 'ConsoleHost_history', '2026-06-12'],
  ['Network usage', 'SRUM', '2026-09-03', 'keeps about 30 days, so this is normal'],
  ['System log', 'Event log', '2026-09-18', 'rolled over by size'],
  ['Security log', 'Event log', '2026-10-03T01:52', null, 4, 'starts at 03 Oct 01:52, the minute it was cleared'],
  ['Temp folder', 'raj\\AppData\\Local\\Temp', '2026-10-03T04:58', null, 4, 'empty before 03 Oct 04:58, when BleachBit ran'],
];
function renderHorizon() {
  const el = card('sHorizon', 'Data horizon', 'How far back each source goes. A source that starts suspiciously late was probably cleared.');
  const L = 230, rh = 26, svg = svgIn(el, HORIZON.length * rh + 30), W = +svg.getAttribute('width'), R = W - 10;
  const tx = t => L + (t - START) / (ACQ - START) * (R - L);
  add(svg, 'rect', { x: tx(Math.max(T0, START)), y: 0, width: Math.max(2, tx(Math.min(T1, ACQ)) - tx(Math.max(T0, START))), height: HORIZON.length * rh, fill: 'var(--cyan)', opacity: .07 });
  HORIZON.forEach(([name, src, from, note, fi, flag], i) => {
    const y = i * rh, x = tx(D(from)), col = flag ? sevOf(fi) : null, g = add(svg, 'g', {});
    add(g, 'text', { x: 0, y: y + 16, fill: 'var(--t1)', 'font-size': 12.5 }, name);
    add(g, 'text', { x: 128, y: y + 16, fill: 'var(--mut)', 'font-size': 11 }, src.length > 18 ? src.slice(0, 17) + '…' : src);
    add(g, 'rect', { x: L, y: y + 8, width: R - L, height: 10, rx: 5, fill: 'var(--line2)' });
    add(g, 'rect', { x, y: y + 8, width: Math.max(5, R - x), height: 10, rx: 5, fill: col || 'rgb(var(--heat) / .7)' });
    if (flag) add(g, 'text', { x: x - 8, y: y + 17, fill: col, 'font-size': 11, 'text-anchor': 'end', 'font-weight': 600 }, '⚑ ' + flag);
    add(g, 'rect', { x: 0, y, width: W, height: rh, fill: 'transparent' });
    hover(g, e => tip(e, `${name} · ${src}`, [['Earliest record', fmtT(D(from))], ['Reaches back', `${Math.round((ACQ - D(from)) / DAY)} days`], ...(note ? [['Note', note]] : []), ...(flag ? [['Flag', `<i style="color:${col}">${flag}</i>`], ['Finding', fname(fi)]] : [])], col));
    if (fi != null) g.addEventListener('click', () => select(fi));
  });
  axis(svg, tx, HORIZON.length * rh + 18, START, ACQ);
}
const fmtT = t => { const d = new Date(t); return `${p2(d.getUTCDate())} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())} UTC`; };
function axis(svg, tx, y, a, b) {
  const span = (b - a) / DAY, stepM = span > 200 ? 2 : span > 60 ? 1 : 0;
  if (stepM) { for (let d = new Date(a); d < b; d.setUTCMonth(d.getUTCMonth() + 1)) { if (d.getUTCMonth() % stepM) continue; const t = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1); if (t < a) continue; add(svg, 'text', { x: tx(t), y, fill: 'var(--mut)', 'font-size': 10.5, 'text-anchor': 'middle' }, MON[d.getUTCMonth()]); } }
  else { const every = Math.max(1, Math.ceil(span / 8)); for (let t = Math.ceil(a / DAY) * DAY; t < b; t += every * DAY) add(svg, 'text', { x: tx(t), y, fill: 'var(--mut)', 'font-size': 10.5, 'text-anchor': 'middle' }, dshort(t).slice(0, 6)); }
}

// 2. What changed recently: new things in the last N days, against a typical week.
const CHANGES = [
  ['New programs', 0.6, [['invoice_0921.exe', '2026-10-01', 0], ['tor-browser-setup.exe', '2026-09-28', 1], ['VeraCrypt.exe', '2026-09-30', 2], ['bleachbit.exe', '2026-10-03', 4], ['Zoom.exe', '2026-09-15'], ['nvcontainer.exe', '2026-09-09']]],
  ['New autoruns', 0.1, [['Run\\InvoiceSync', '2026-10-01', 0], ['ZoomLauncher', '2026-09-15']]],
  ['New accounts', 0, [['svc_backup', '2026-10-02', 3]]],
  ['New USB devices', 0.2, [['Kingston DT 3.0', '2026-09-30', 2]]],
  ['New network endpoints', 0.4, [['203.0.113.45', '2026-10-01', 0], ['127.0.0.1:9150', '2026-09-28', 1], ['zoom.us', '2026-09-15']]],
  ['New services', 0.1, []],
];
let chWin = 7;
function renderChanged() {
  const el = card('sChanged', 'What changed recently', 'New programs, autoruns, accounts, devices and endpoints before acquisition, against a typical week.');
  el.insertAdjacentHTML('beforeend', `<div class="who">${[7, 30].map(n => `<button class="${n === chWin ? 'on' : ''}" data-n="${n}">Last ${n} days</button>`).join('')}</div><div class="chg"></div>`);
  el.querySelectorAll('.who button').forEach(b => b.onclick = () => { chWin = +b.dataset.n; renderChanged(); });
  const box = el.querySelector('.chg'), from = ACQ - chWin * DAY;
  CHANGES.forEach(([cat, perWeek, items]) => {
    const inW = items.filter(([, d]) => D(d) >= from), typ = perWeek * chWin / 7, hot = inW.length > Math.max(1, typ * 3);
    box.insertAdjacentHTML('beforeend', `<div class="chrow"><div class="chn ${hot ? 'up' : ''}">${inW.length}</div><div><b>${cat}</b><span class="typ">usually ${typ < 1 ? (typ ? '<1' : 'none') : Math.round(typ)} in ${chWin} days${hot ? ' · <i>unusually many</i>' : ''}</span>
      <div class="chips">${inW.map(([n, d, fi]) => `<span data-fi="${fi ?? ''}" title="${dshort(D(d))}" style="${fi != null ? `border-color:${sevOf(fi)};color:var(--t1)` : ''}">${fi != null ? `<b class="sd" style="background:${sevOf(fi)}"></b>` : ''}<code>${n}</code> <em>${dshort(D(d)).slice(0, 6)}</em></span>`).join('') || '<span class="none">nothing new</span>'}</div></div></div>`);
  });
  box.querySelectorAll('[data-fi]').forEach(c => { if (c.dataset.fi !== '') { c.style.cursor = 'pointer'; c.onclick = () => select(+c.dataset.fi); } });
}

// 3. Rare programs: rarest first. Malware and one-off tools live in the long tail.
const PROGS = [
  ['bleachbit.exe', 1, '2026-10-03', false, 4], ['wevtutil.exe', 1, '2026-10-03', true, 4], ['net.exe', 1, '2026-10-02', true, 3],
  ['tor-browser-setup.exe', 1, '2026-09-28', false, 1], ['mmc.exe', 2, '2026-03-14', true, 3], ['invoice_0921.exe', 3, '2026-10-01', false, 0],
  ['putty.exe', 4, '2026-02-09', true], ['VeraCrypt.exe', 6, '2026-09-30', true, 2], ['7zFM.exe', 9, '2025-11-21', true], ['tor.exe', 14, '2026-09-28', false, 1],
];
const COMMON = [['code.exe', 412, '2025-11-05', true], ['chrome.exe', 2340, '2025-10-03', true], ['explorer.exe', 5120, '2025-10-03', true]];
function renderRare() {
  const el = card('sRare', 'Rare programs', 'Programs that ran the fewest times on this PC. The rarest are listed first.');
  const rows = [...PROGS, null, ...COMMON], rh = 25, svg = svgIn(el, rows.length * rh + 24), W = +svg.getAttribute('width'), L = 170, R = W - 230;
  const lx = n => L + Math.log10(n) / Math.log10(6000) * (R - L);
  [1, 10, 100, 1000].forEach(n => { add(svg, 'line', { x1: lx(n), x2: lx(n), y1: 0, y2: rows.length * rh, stroke: 'var(--line2)' }); add(svg, 'text', { x: lx(n), y: rows.length * rh + 14, fill: 'var(--mut)', 'font-size': 10, 'text-anchor': 'middle' }, n + (n === 1 ? ' run' : '')); });
  rows.forEach((r, i) => {
    const y = i * rh;
    if (!r) { add(svg, 'text', { x: 0, y: y + 16, fill: 'var(--mut)', 'font-size': 11 }, '… 186 more programs …  for scale:'); return; }
    const [name, runs, first, signed, fi] = r, col = sevOf(fi), g = add(svg, 'g', {});
    add(g, 'text', { x: 0, y: y + 16, fill: fi != null ? 'var(--t1)' : 'var(--t3)', 'font-size': 12, 'font-family': 'PlexMono' }, name);
    add(g, 'rect', { x: L, y: y + 7, width: Math.max(4, lx(runs) - L + 4), height: 11, rx: 3, fill: col || 'rgb(var(--heat) / .45)' });
    add(g, 'text', { x: Math.max(L + 8, lx(runs) + 10), y: y + 16, fill: 'var(--t2)', 'font-size': 11 }, runs.toLocaleString('en-GB'));
    add(g, 'text', { x: R + 70, y: y + 16, fill: 'var(--mut)', 'font-size': 11 }, dshort(D(first)));
    if (!signed) add(g, 'text', { x: W - 4, y: y + 16, fill: 'var(--amber)', 'font-size': 10.5, 'text-anchor': 'end', 'font-weight': 600 }, 'unsigned');
    add(g, 'rect', { x: 0, y, width: W, height: rh, fill: 'transparent' });
    hover(g, e => tip(e, name, [['Ran', `${runs.toLocaleString('en-GB')} time${runs > 1 ? 's' : ''}`], ['First seen', dshort(D(first))], ['Signature', signed ? 'signed' : '<i style="color:var(--amber)">unsigned</i>'], ...(fi != null ? [['Finding', fname(fi)]] : [])], col));
    if (fi != null) g.addEventListener('click', () => select(fi));
  });
}

// 4. Sankey: which artifact families feed which finding, banded by record count.
function renderSankey() {
  const el = card('sSankey', 'Where the evidence comes from', 'Each band is the records one artifact family gives one finding. Wider means more records.');
  const flows = new Map(); FINDINGS.forEach((f, fi) => f.steps.forEach(s => { const k = s.mod + '|' + fi; flows.set(k, (flows.get(k) || []).concat(s.rec)); }));
  const mods = [...new Set(FINDINGS.flatMap(f => f.steps.map(s => s.mod)))], H = 300, svg = svgIn(el, H), W = +svg.getAttribute('width');
  const total = FINDINGS.reduce((a, f) => a + f.steps.length, 0), gap = 10, unit = (H - gap * (mods.length - 1)) / total, unitR = (H - gap * (FINDINGS.length - 1)) / total;
  const Lx = 170, Rx = W - 230, lpos = {}, rpos = {};
  let y = 0; mods.forEach(m => { const n = [...flows].filter(([k]) => k.startsWith(m + '|')).reduce((a, [, v]) => a + v.length, 0); lpos[m] = { y, h: n * unit, off: 0 }; y += n * unit + gap; });
  y = 0; FINDINGS.forEach((f, fi) => { rpos[fi] = { y, h: f.steps.length * unitR, off: 0 }; y += f.steps.length * unitR + gap; });
  mods.forEach(m => FINDINGS.forEach((f, fi) => {
    const recs = flows.get(m + '|' + fi); if (!recs) return;
    const a = lpos[m], b = rpos[fi], h1 = recs.length * unit, h2 = recs.length * unitR, y1 = a.y + a.off + h1 / 2, y2 = b.y + b.off + h2 / 2, mx = (Lx + Rx) / 2;
    a.off += h1; b.off += h2;
    const band = add(svg, 'path', { d: `M${Lx} ${y1}C${mx} ${y1},${mx} ${y2},${Rx} ${y2}`, fill: 'none', stroke: SEV[f.sev], 'stroke-width': Math.max(2, (h1 + h2) / 2 - 1), opacity: fi === sel ? .55 : .14 });
    band.style.cursor = 'pointer';
    hover(band, e => tip(e, `${m} → ${f.name}`, [['Records', `${recs.length}`], ['Which', recs.join(', ')]], SEV[f.sev]));
    band.addEventListener('click', () => select(fi));
  }));
  mods.forEach(m => { const a = lpos[m]; add(svg, 'rect', { x: Lx - 8, y: a.y, width: 8, height: a.h, rx: 2, fill: 'var(--blue2)' }); add(svg, 'text', { x: Lx - 16, y: a.y + a.h / 2 + 4, fill: 'var(--t1)', 'font-size': 12, 'text-anchor': 'end' }, m); });
  FINDINGS.forEach((f, fi) => { const b = rpos[fi]; add(svg, 'rect', { x: Rx, y: b.y, width: 8, height: b.h, rx: 2, fill: SEV[f.sev] }); const t = add(svg, 'text', { x: Rx + 16, y: b.y + b.h / 2 + 4, fill: fi === sel ? 'var(--t1)' : 'var(--t3)', 'font-size': 12, 'font-weight': fi === sel ? 600 : 400 }, `${f.name} · ${f.steps.length}`); t.style.cursor = 'pointer'; t.addEventListener('click', () => select(fi)); });
}

// 5. Devices and networks: what was plugged in, and which networks the PC joined, over time.
const sess = (from, n, every, hours, jitter = 0) => [...Array(n).keys()].map(i => { const a = D(from) + i * every * DAY + ((i * 7919) % 5) * jitter * 3600e3; return [a, a + hours * 3600e3]; });
const DEVLANES = [
  ['USB', 'SanDisk Ultra 64GB', sess('2025-10-20T10:00', 22, 15, 3, 2)],
  ['USB', 'iPhone (photos)', sess('2025-12-26T19:00', 6, 50, 1)],
  ['USB', 'Kingston DT 3.0', [[D('2026-09-30T22:58'), D('2026-10-01T03:20')]], 2],
  ['Wi-Fi', 'HomeNet-5G', sess('2025-10-03T07:00', 300, 1.2, 15, 1).filter(([a]) => !(a >= D('2026-08-08') && a <= D('2026-08-17')))],
  ['Wi-Fi', 'Office-Guest', sess('2026-01-12T09:00', 70, 2, 8).filter(([a]) => a < D('2026-06-30'))],
  ['Wi-Fi', 'CafeFree', sess('2025-11-02T15:00', 6, 40, 2)],
  ['Wi-Fi', 'Airport_Free_WiFi', [[D('2026-08-09T05:10'), D('2026-08-09T07:40')]]],
];
function renderDevices() {
  const el = card('sDevices', 'Devices and networks', 'USB devices plugged in and Wi-Fi networks joined, over the dates in the filter.');
  const a = Math.max(T0, START), b = Math.min(T1, END + DAY), rh = 28, L = 200, svg = svgIn(el, DEVLANES.length * rh + 26), W = +svg.getAttribute('width'), R = W - 10;
  const tx = t => L + (t - a) / (b - a) * (R - L);
  DEVLANES.forEach(([kind, name, ss, fi], i) => {
    const y = i * rh, col = sevOf(fi);
    if (!i || DEVLANES[i - 1][0] !== kind) add(svg, 'text', { x: 0, y: y + 17, fill: 'var(--mut)', 'font-size': 10, 'letter-spacing': 1 }, kind.toUpperCase());
    add(svg, 'text', { x: 50, y: y + 17, fill: col ? 'var(--t1)' : 'var(--t2)', 'font-size': 12 }, name);
    add(svg, 'line', { x1: L, x2: R, y1: y + 13, y2: y + 13, stroke: 'var(--line2)' });
    ss.filter(([s, e]) => e >= a && s <= b).forEach(([s, e]) => {
      const x1 = tx(Math.max(s, a)), x2 = tx(Math.min(e, b)), r = add(svg, 'rect', { x: x1, y: y + 6, width: Math.max(3, x2 - x1), height: 14, rx: 3, fill: col || (kind === 'USB' ? 'var(--blue2)' : 'rgb(var(--heat) / .5)') });
      hover(r, ev => tip(ev, name, [['Connected', fmtT(s)], ['Until', fmtT(e)], ['Type', kind], ...(fi != null ? [['Finding', fname(fi)]] : [])], col));
      if (fi != null) r.addEventListener('click', () => select(fi));
    });
  });
  axis(svg, tx, DEVLANES.length * rh + 16, a, b);
}

// 6. Network endpoints: where the PC talked to, grouped by kind, sized by connection count.
const ENDPOINTS = [
  ['External', '203.0.113.45:443', 'invoice_0921.exe', 12, true, 0], ['External', '142.250.183.14:443', 'chrome.exe', 3400], ['External', '104.16.132.229:443', 'chrome.exe', 1500],
  ['External', '20.190.159.0:443', 'svchost.exe (Microsoft)', 920], ['External', '151.101.1.69:443', 'chrome.exe', 610],
  ['Local network', '10.0.0.1:53', 'svchost.exe (DNS)', 5200], ['Local network', '10.0.0.23', 'remote logon to svc_backup', 3, false, 3], ['Local network', '10.0.0.40:9100', 'spoolsv.exe (printer)', 22],
  ['This PC', '127.0.0.1:9150', 'tor.exe', 60, true, 1], ['This PC', '127.0.0.1:1900', 'svchost.exe', 40],
];
function renderEndpoints() {
  const el = card('sEndpoints', 'Network endpoints', 'Who this PC talked to. Bigger means more connections. A ring means connected right now.');
  const groups = ['External', 'Local network', 'This PC'], svg = svgIn(el, 290), W = +svg.getAttribute('width'), cw = W / 3, rr = n => 6 + Math.sqrt(n) * .55;
  groups.forEach((g, gi) => {
    const x0 = gi * cw; add(svg, 'text', { x: x0 + 4, y: 14, fill: 'var(--mut)', 'font-size': 10, 'letter-spacing': 1 }, g.toUpperCase());
    ENDPOINTS.filter(e => e[0] === g).sort((a, b) => b[3] - a[3]).forEach(([, addr, proc, n, live, fi], i) => {
      const cx = x0 + 40, cy = 50 + i * 50, r = Math.min(20, rr(n)), col = sevOf(fi), gg = add(svg, 'g', {});
      if (live) { add(gg, 'circle', { cx, cy, r: r + 4, fill: 'none', stroke: col || 'var(--cyan)', 'stroke-width': 1.5 }); add(gg, 'circle', { cx, cy, r, fill: 'none', stroke: col || 'var(--cyan)', 'stroke-width': 2, class: 'pulse hot' }); }
      add(gg, 'circle', { cx, cy, r, fill: col || 'rgb(var(--heat) / .55)', 'fill-opacity': col ? .85 : 1 });
      add(gg, 'text', { x: cx + 28, y: cy - 2, fill: col ? 'var(--t1)' : 'var(--t2)', 'font-size': 11.5, 'font-family': 'PlexMono' }, addr);
      add(gg, 'text', { x: cx + 28, y: cy + 13, fill: 'var(--mut)', 'font-size': 10.5 }, `${proc.length > 24 ? proc.slice(0, 23) + '…' : proc} · ${n.toLocaleString('en-GB')}`);
      add(gg, 'rect', { x: x0, y: cy - 22, width: cw - 6, height: 44, fill: 'transparent' });
      hover(gg, e => tip(e, addr, [['Program', proc], ['Connections', n.toLocaleString('en-GB')], ['Right now', live ? 'connected at acquisition' : 'not connected'], ...(fi != null ? [['Finding', fname(fi)]] : [])], col));
      if (fi != null) gg.addEventListener('click', () => select(fi));
    });
  });
}

// 7. Collection treemap: every record collected, by module and sub-artifact. Outlined tiles feed a finding.
const COLLECTED = [
  ['Browser', [['Chrome history', 18400], ['Cookies', 5200], ['Chrome Downloads', 210]]],
  ['Event Logs', [['System log', 8800], ['PowerShell log', 1200], ['Security 4720', 3], ['Security 4732', 2], ['Security 4624', 640], ['Security 1102', 1]]],
  ['Windows Artifacts', [['Amcache', 1810], ['Prefetch', 1024], ['Shellbags', 920], ['LNK files', 610], ['Jump Lists', 480], ['UserAssist', 340]]],
  ['Persistence', [['Services', 210], ['Scheduled tasks', 160], ['Run Keys', 24]]],
  ['Live network', [['Processes', 186], ['Network Connections', 94]]],
  ['Removable media', [['USB Devices', 6]]], ['Encryption', [['VeraCrypt History', 4]]],
];
function squarify(items, x, y, w, h) {
  const total = items.reduce((a, i) => a + i.v, 0), k = w * h / total, out = [];
  let rest = items.map(i => ({ ...i, a: i.v * k })).sort((a, b) => b.a - a.a), row = [];
  const worst = (r, s) => { const sum = r.reduce((a, i) => a + i.a, 0), mx = Math.max(...r.map(i => i.a)), mn = Math.min(...r.map(i => i.a)); return Math.max(s * s * mx / (sum * sum), sum * sum / (s * s * mn)); };
  const flush = () => { const sum = row.reduce((a, i) => a + i.a, 0); if (w >= h) { const cw = sum / h; let yy = y; row.forEach(i => { out.push({ ...i, x, y: yy, w: cw, h: i.a / cw }); yy += i.a / cw; }); x += cw; w -= cw; } else { const ch = sum / w; let xx = x; row.forEach(i => { out.push({ ...i, x: xx, y, w: i.a / ch, h: ch }); xx += i.a / ch; }); y += ch; h -= ch; } row = []; };
  while (rest.length) { const s = Math.min(w, h); if (!row.length || worst([...row, rest[0]], s) <= worst(row, s)) row.push(rest.shift()); else flush(); }
  if (row.length) flush();
  return out;
}
function renderTreemap() {
  const el = card('sTree', 'What was collected', 'Every record, by module and source. Size is the record count; an outline means it feeds a finding.');
  const svg = svgIn(el, 340), W = +svg.getAttribute('width'), H = 340, used = new Map();
  FINDINGS.forEach((f, fi) => f.steps.forEach(s => used.set(s.rec, used.get(s.rec) ?? fi)));
  squarify(COLLECTED.map(([m, subs]) => ({ m, subs, v: subs.reduce((a, s) => a + s[1], 0) })), 0, 0, W, H).forEach(mod => {
    add(svg, 'rect', { x: mod.x + 1, y: mod.y + 1, width: mod.w - 2, height: mod.h - 2, rx: 4, fill: 'var(--line2)' });
    squarify(mod.subs.map(([n, v]) => ({ n, v })), mod.x + 3, mod.y + 18, mod.w - 6, mod.h - 21).forEach(t => {
      const fi = used.get(t.n), col = sevOf(fi), g = add(svg, 'g', {});
      add(g, 'rect', { x: t.x + 1, y: t.y + 1, width: Math.max(0, t.w - 2), height: Math.max(0, t.h - 2), rx: 3, fill: `rgb(var(--heat) / ${.18 + .5 * Math.min(1, Math.log10(t.v + 1) / 4.3)})`, stroke: col || 'none', 'stroke-width': 2 });
      if (t.w > 70 && t.h > 30) { add(g, 'text', { x: t.x + 7, y: t.y + 16, fill: 'var(--t1)', 'font-size': 11 }, t.n); add(g, 'text', { x: t.x + 7, y: t.y + 30, fill: 'var(--t2)', 'font-size': 10.5 }, t.v.toLocaleString('en-GB')); }
      hover(g, e => tip(e, `${mod.m} › ${t.n}`, [['Records', t.v.toLocaleString('en-GB')], ['Share', `${(t.v / 44000 * 100).toFixed(t.v < 440 ? 2 : 0)}% of all records`], ...(fi != null ? [['Feeds', fname(fi)]] : [])], col));
      if (fi != null) g.addEventListener('click', () => select(fi));
    });
    if (mod.w > 60) add(svg, 'text', { x: mod.x + 7, y: mod.y + 13, fill: 'var(--t2)', 'font-size': 10, 'font-weight': 600, 'letter-spacing': .5 }, mod.m.toUpperCase());
  });
}

function renderSummary() { renderHorizon(); renderChanged(); renderRare(); renderSankey(); renderDevices(); renderEndpoints(); renderTreemap(); }
const _select2 = select;
select = i => { _select2(i); renderSummary(); };
renderSummary();
addEventListener('resize', renderSummary);
