// Machine summary: trial views of the whole system, not just the findings. Loaded after views.js.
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
let chWin = 7, chCat = 'All';
const TYPE1 = { 'New programs': 'Program', 'New autoruns': 'Autorun', 'New accounts': 'Account', 'New USB devices': 'USB device', 'New network endpoints': 'Endpoint', 'New services': 'Service' };
function renderChanged() {
  const el = card('sChanged', 'What changed recently', 'Everything that appeared for the first time before acquisition.');
  const from = ACQ - chWin * DAY, rows = CHANGES.flatMap(([cat, perWeek, items]) => items.filter(([, d]) => D(d) >= from).map(([n, d, fi]) => ({ cat, type: TYPE1[cat], n, t: D(d), fi })));
  const counts = CHANGES.map(([cat, perWeek]) => { const n = rows.filter(r => r.cat === cat).length, typ = perWeek * chWin / 7; return { cat, n, up: n > Math.max(1, typ * 3) }; });
  const shown = rows.filter(r => chCat === 'All' || r.cat === chCat).sort((a, b) => b.t - a.t);
  el.insertAdjacentHTML('beforeend', `<div class="tbar"><div class="who">${[7, 30].map(n => `<button class="${n === chWin ? 'on' : ''}" data-w="${n}">Last ${n} days</button>`).join('')}</div>
   <div class="tabs"><button class="${chCat === 'All' ? 'on' : ''}" data-c="All">All <b>${rows.length}</b></button>${counts.map(c => `<button class="${chCat === c.cat ? 'on' : ''} ${c.up ? 'up' : ''}" data-c="${c.cat}" title="${c.up ? 'more than usual for this PC' : ''}">${TYPE1[c.cat]}s <b>${c.n}</b></button>`).join('')}</div></div>
   <table class="tbl"><thead><tr><th>What</th><th>Type</th><th>First seen</th><th>Finding</th></tr></thead><tbody>${shown.map(r => `<tr data-fi="${r.fi ?? ''}" class="${r.fi != null ? 'link' : ''}"><td><code>${r.n}</code></td><td>${r.type}</td><td class="num">${fmtT(r.t).slice(0, 6)}</td><td>${r.fi != null ? `<span class="fdot" style="background:${sevOf(r.fi)}"></span>${fname(r.fi)}` : '<span class="muted">none</span>'}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">Nothing new in this window.</td></tr>'}</tbody></table>`);
  el.querySelectorAll('[data-w]').forEach(b => b.onclick = () => { chWin = +b.dataset.w; renderChanged(); });
  el.querySelectorAll('[data-c]').forEach(b => b.onclick = () => { chCat = b.dataset.c; renderChanged(); });
  el.querySelectorAll('tr.link').forEach(tr => tr.onclick = () => select(+tr.dataset.fi));
}

// 3. Programs: how often each ran, signed or not, and the folder it ran from. [name, runs, first, last, signed, folder, finding]
const PROGS = [
  ['explorer.exe', 5120, '2025-10-03', '2026-10-03', true, 'C:\\Windows'], ['chrome.exe', 2340, '2025-10-03', '2026-10-03', true, 'C:\\Program Files\\Google\\Chrome'],
  ['Teams.exe', 980, '2025-10-06', '2026-10-02', true, 'C:\\Program Files\\WindowsApps'], ['code.exe', 412, '2025-11-05', '2026-10-02', true, 'C:\\Users\\raj\\AppData\\Local\\Programs'],
  ['WINWORD.EXE', 236, '2025-10-07', '2026-09-30', true, 'C:\\Program Files\\Microsoft Office'], ['Zoom.exe', 31, '2026-09-15', '2026-10-01', true, 'C:\\Users\\raj\\AppData\\Roaming\\Zoom'],
  ['tor.exe', 14, '2026-09-28', '2026-10-03', false, 'C:\\Users\\raj\\Desktop\\Tor Browser', 1], ['7zFM.exe', 9, '2025-11-21', '2026-08-14', true, 'C:\\Program Files\\7-Zip'],
  ['VeraCrypt.exe', 6, '2026-09-30', '2026-10-01', true, 'C:\\Program Files\\VeraCrypt', 2], ['putty.exe', 4, '2026-02-09', '2026-05-30', true, 'C:\\Users\\raj\\Downloads'],
  ['invoice_0921.exe', 3, '2026-10-01', '2026-10-03', false, 'C:\\Users\\raj\\AppData\\Roaming\\InvSync', 0], ['mmc.exe', 2, '2026-03-14', '2026-10-02', true, 'C:\\Windows\\System32', 3],
  ['bleachbit.exe', 1, '2026-10-03', '2026-10-03', false, 'C:\\Users\\raj\\Downloads', 4], ['wevtutil.exe', 1, '2026-10-03', '2026-10-03', true, 'C:\\Windows\\System32', 4],
  ['net.exe', 1, '2026-10-02', '2026-10-02', true, 'C:\\Windows\\System32', 3], ['tor-browser-setup.exe', 1, '2026-09-28', '2026-09-28', false, 'C:\\Users\\raj\\Downloads', 1],
];
let pgMode = 'most', pgUnsigned = false;
const riskyDir = d => /\\(Downloads|Temp|Desktop|AppData\\Roaming)(\\|$)/i.test(d);
function renderRare() {
  const el = card('sRare', 'Programs', 'How often each program ran on this PC, whether it is signed, and the folder it ran from.');
  el.insertAdjacentHTML('beforeend', `<div class="tbar"><div class="who">${[['most', 'Most run'], ['rare', 'Rarest']].map(([k, l]) => `<button class="${k === pgMode ? 'on' : ''}" data-m="${k}">${l}</button>`).join('')}</div>
   <label class="chk"><input type="checkbox" id="pgU" ${pgUnsigned ? 'checked' : ''}> Only unsigned <b>${PROGS.filter(p => !p[4]).length}</b></label></div>`);
  el.querySelectorAll('[data-m]').forEach(b => b.onclick = () => { pgMode = b.dataset.m; renderRare(); });
  $('pgU').onchange = e => { pgUnsigned = e.target.checked; renderRare(); };
  const rows = PROGS.filter(p => !pgUnsigned || !p[4]).sort((a, b) => pgMode === 'most' ? b[1] - a[1] : a[1] - b[1]).slice(0, 10);
  const max = Math.log10(Math.max(...PROGS.map(p => p[1])) + 1);
  el.insertAdjacentHTML('beforeend', `<table class="tbl prog"><thead><tr><th>Program</th><th>Runs</th><th>Signed</th><th>First run</th><th>Last run</th><th>Ran from</th></tr></thead><tbody>${rows.map(([n, runs, f, l, signed, dir, fi]) => `<tr data-fi="${fi ?? ''}" class="${fi != null ? 'link' : ''}">
    <td>${fi != null ? `<span class="fdot" style="background:${sevOf(fi)}"></span>` : ''}<code>${n}</code></td>
    <td class="num"><span class="rbar"><i style="width:${Math.max(3, Math.log10(runs + 1) / max * 100)}%;${fi != null ? `background:${sevOf(fi)}` : ''}"></i></span>${runs.toLocaleString('en-GB')}</td>
    <td>${signed ? '<span class="muted">signed</span>' : '<span class="warn">unsigned</span>'}</td>
    <td class="num">${fmtT(D(f)).slice(0, 11)}</td><td class="num">${fmtT(D(l)).slice(0, 11)}</td>
    <td title="${dir}"><code class="${riskyDir(dir) ? 'warn' : 'muted'}">${dir.length > 30 ? '…' + dir.slice(-29) : dir}</code></td></tr>`).join('')}</tbody></table>
   <div class="vfoot">${pgMode === 'rare' ? 'Rarest first. Malware and one-off tools live here.' : 'Most run first.'} Amber folder: ran from Downloads, Temp, Desktop or AppData\\Roaming.</div>`);
  el.querySelectorAll('tr.link').forEach(tr => tr.onclick = () => select(+tr.dataset.fi));
}

// 4. Network endpoints: where the PC talked to, grouped by kind, sized by connection count.
const ENDPOINTS = [
  ['External', '203.0.113.45:443', 'invoice_0921.exe', 12, true, 0], ['External', '142.250.183.14:443', 'chrome.exe', 3400], ['External', '104.16.132.229:443', 'chrome.exe', 1500],
  ['External', '20.190.159.0:443', 'svchost.exe (Microsoft)', 920], ['External', '151.101.1.69:443', 'chrome.exe', 610],
  ['Local network', '10.0.0.1:53', 'svchost.exe (DNS)', 5200], ['Local network', '10.0.0.23', 'remote logon to svc_backup', 3, false, 3], ['Local network', '10.0.0.40:9100', 'spoolsv.exe (printer)', 22],
  ['This PC', '127.0.0.1:9150', 'tor.exe', 60, true, 1], ['This PC', '127.0.0.1:1900', 'svchost.exe', 40],
];
function renderEndpoints() {
  const el = card('sEndpoints', 'Network endpoints', 'Who this PC talked to, read from its own records (live connections, DNS cache, usage history, logs). ForenSight never connects anywhere. Bigger = more connections; a ring = connected at acquisition.');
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

function renderSummary() { renderHorizon(); renderChanged(); renderRare(); renderEndpoints(); }
const _select2 = select;
select = i => { _select2(i); renderSummary(); };
renderSummary();
addEventListener('resize', renderSummary);
