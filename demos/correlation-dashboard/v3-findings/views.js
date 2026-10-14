// Four candidate views, each following the selected finding. Loaded after app.js.
// Tree nodes: [label, note, kids]; a leading '!' marks the suspicious node.
const TREE = [
  ['explorer.exe', "raj's desktop", [['!invoice_0921.exe', 'from Downloads', [['!invoice_0921.exe', 'AppData copy · pid 6120', [['reg.exe', 'adds Run\\InvoiceSync', []], ['!⇄ 203.0.113.45:443', 'live connection', []]]]]]]],
  ['explorer.exe', "raj's desktop", [['tor-browser-setup.exe', 'installer', [['firefox.exe', 'Tor Browser', [['!tor.exe', 'pid 4412', [['!⇄ 127.0.0.1:9150', 'hidden proxy', []]]]]]]]]],
  ['explorer.exe', "raj's desktop", [['!VeraCrypt.exe', 'encryption tool', [['!mounts E:\\backup.hc', 'as drive Z:', []]]]]],
  ['explorer.exe', "raj's desktop", [['mmc.exe', 'Computer Management', [['!creates svc_backup', '', []]]], ['!net.exe', 'localgroup administrators', [['!adds svc_backup to Administrators', '', []]]]]],
  ['explorer.exe', "raj's desktop", [['!wevtutil.exe', 'cl Security', [['!Security log cleared', '', []]]], ['!bleachbit.exe', 'cleaner', []]]],
];
// File journey: [place, what happened, when]
const JOURNEY = [
  [['cdn-invoice-portal', 'downloaded', [9, 1, 8, 57]], ['raj\\Downloads', 'saved as invoice_0921.exe', [9, 1, 8, 57]], ['raj\\AppData\\Roaming\\InvSync', 'copied, same SHA-1', [9, 1, 18, 30]], ['Run key', 'starts at every logon', [9, 1, 23, 40]]],
  [['torproject.org', 'downloaded', [8, 28, 21, 40]], ['raj\\Downloads', 'tor-browser-setup.exe', [8, 28, 21, 41]], ['raj\\Desktop\\Tor Browser', 'installed', [8, 28, 23, 45]]],
  [['raj\\Documents', 'backup.hc created', [8, 30, 21, 10]], ['E:\\ Kingston DT 3.0', 'moved to USB stick', [9, 1, 3, 7]]],
  [],
  [['Security log', 'cleared', [9, 3, 1, 52]], ['raj\\AppData\\Local\\Temp', 'wiped by BleachBit', [9, 3, 4, 58]]],
];
// who did each step; everything not listed here is raj
const WHO = { '3:2': 'svc_backup' };
const ACCOUNTS = { raj: { type: 'Local · Administrator', since: '14 Mar 2026' }, svc_backup: { type: 'Local · Administrator (new)', since: '02 Oct 2026' } };
let person = 'raj';

const head = (el, title, sub) => { el.innerHTML = `<div class="vh"><h3>${title}</h3><p>${sub}</p></div>`; return el; };

function renderTree() {
  const el = head($('vTree'), 'Process tree', 'What launched what, for the selected finding.');
  const f = FINDINGS[sel], col = SEV[f.sev];
  const node = ([l, note, kids]) => {
    const bad = l[0] === '!', name = bad ? l.slice(1) : l;
    return `<li><span class="pt ${bad ? 'bad' : ''}" style="${bad ? `border-color:${col};color:${col}` : ''}"><code>${name}</code>${note ? `<em>${note}</em>` : ''}</span>${kids.length ? `<ul>${kids.map(node).join('')}</ul>` : ''}</li>`;
  };
  el.insertAdjacentHTML('beforeend', `<ul class="tree">${node(TREE[sel])}</ul><div class="vfoot"><span class="key" style="border-color:${col}"></span> part of this finding</div>`);
}

function renderJourney() {
  const el = head($('vJourney'), 'File journey', 'Where the key file went, in order.');
  const j = JOURNEY[sel];
  if (!j.length) { el.insertAdjacentHTML('beforeend', '<div class="empty">No file moves in this finding. It is about an account, not a file.</div>'); return; }
  const W = el.clientWidth - 32, n = j.length, rh = 50, svg = add(el, 'svg', { width: W, height: n * rh, 'font-family': 'Plex' });
  svg.innerHTML = DEFS;
  const col = SEV[FINDINGS[sel].sev], X = 12;
  for (let i = 0; i < n - 1; i++) {
    const d = `M${X} ${i * rh + 22}L${X} ${(i + 1) * rh + 2}`;
    add(svg, 'path', { d, stroke: '#3b82f6', 'stroke-width': 7, 'stroke-opacity': .18, 'stroke-linecap': 'round' });
    add(svg, 'path', { d, stroke: '#7dd3fc', 'stroke-width': 2, 'marker-end': 'url(#chev)' });
    chevrons(svg, d, 1, 18, .85);
  }
  j.forEach(([place, what, at], i) => {
    const y = i * rh + 12, g = add(svg, 'g', {});
    add(g, 'rect', { x: 0, y: y - 12, width: W, height: rh - 6, fill: 'transparent' });
    add(g, 'circle', { cx: X, cy: y, r: 7, fill: '#0f172a', stroke: i ? col : '#64748b', 'stroke-width': 2 });
    add(g, 'text', { x: 30, y: y + 4, fill: '#f8fafc', 'font-size': 12, 'font-family': 'PlexMono' }, place);
    add(g, 'text', { x: 30, y: y + 21, fill: '#cbd5e1', 'font-size': 12 }, what);
    add(g, 'text', { x: W, y: y + 4, fill: '#64748b', 'font-size': 11, 'text-anchor': 'end' }, fmt(at).replace(' 2026 ·', ''));
    hover(g, e => tip(e, what, [['Place', `<code>${place}</code>`], ['When', fmt(at)], ['Finding', FINDINGS[sel].name]], col));
  });
}

function renderHeat() {
  const el = head($('vHeat'), 'Hour-of-day activity', 'When the PC was used. Night-time use stands out.');
  const W = el.clientWidth - 32, L = 52, cw = (W - L) / 24, ch = 22, days = [[8, 28], [8, 29], [8, 30], [9, 1], [9, 2], [9, 3]];
  const svg = add(el, 'svg', { width: W, height: 26 + days.length * ch + 22, 'font-family': 'Plex' });
  const steps = []; FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => steps.push({ f, fi, s, k })));
  days.forEach(([m, d], r) => {
    const y = 8 + r * ch;
    add(svg, 'text', { x: 0, y: y + 15, fill: '#94a3b8', 'font-size': 11 }, `${String(d).padStart(2, '0')} ${MON[m]}`);
    for (let h = 0; h < 24; h++) {
      const day = h >= 8 && h <= 22, n = day ? 20 + ((h * 7 + r * 13) % 60) : ((h * 5 + r * 3) % 4) * 2, x = L + h * cw;
      const here = steps.filter(({ s }) => s.at[0] === m && s.at[1] === d && s.at[2] === h), mine = here.filter(t => t.fi === sel);
      const c = add(svg, 'rect', { x: x + 1, y: y + 1, width: cw - 2, height: ch - 2, rx: 3, fill: `rgba(59,130,246,${.06 + n / 110})`, stroke: mine.length ? '#7dd3fc' : 'none', 'stroke-width': 1.6 });
      here.forEach(({ f }, i) => add(svg, 'circle', { cx: x + cw / 2 + (i - (here.length - 1) / 2) * 6, cy: y + ch / 2, r: 3, fill: SEV[f.sev], opacity: mine.length || !here.length ? 1 : .45, 'pointer-events': 'none' }));
      hover(c, e => tip(e, `${String(d).padStart(2, '0')} ${MON[m]} · ${String(h).padStart(2, '0')}:00–${String(h + 1).padStart(2, '0')}:00`, [['Activity', `${n} records`], ...here.map(({ f, s }) => [f.name.split(' ')[0], s.t])], here[0] && SEV[here[0].f.sev]));
    }
  });
  const yb = 8 + days.length * ch + 14;
  [0, 6, 12, 18].forEach(h => add(svg, 'text', { x: L + h * cw + cw / 2, y: yb, fill: '#64748b', 'font-size': 10, 'text-anchor': 'middle' }, String(h).padStart(2, '0') + ':00'));
  el.insertAdjacentHTML('beforeend', `<div class="vfoot"><span class="key" style="background:rgba(59,130,246,.5)"></span> busier &nbsp; <span class="dot" style="background:${SEV.H}"></span><span class="dot" style="background:${SEV.M}"></span> finding step &nbsp; <span class="key" style="border-color:#7dd3fc"></span> selected finding</div>`);
}

function renderPerson() {
  const el = head($('vPerson'), 'Person lens', 'Everything one account did, across all findings.');
  const acts = []; FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => { if ((WHO[fi + ':' + k] || 'raj') === person) acts.push({ f, fi, s, k }); }));
  const fs = [...new Set(acts.map(a => a.fi))];
  el.insertAdjacentHTML('beforeend', `<div class="who">${Object.keys(ACCOUNTS).map(a => `<button class="${a === person ? 'on' : ''}" data-a="${a}">${a}</button>`).join('')}</div>
   <div class="pstats"><div><span>Account</span>${ACCOUNTS[person].type}</div><div><span>Exists since</span>${ACCOUNTS[person].since}</div><div><span>Actions</span>${acts.length} in ${fs.length} finding${fs.length === 1 ? '' : 's'}</div></div>`);
  el.querySelectorAll('.who button').forEach(b => b.onclick = () => { person = b.dataset.a; renderPerson(); });
  const W = el.clientWidth - 32, L = 0, R = W - 8, svg = add(el, 'svg', { width: W, height: 86, 'font-family': 'Plex' });
  svg.innerHTML = DEFS;
  const tx = a => L + (Date.UTC(2026, a[0], a[1], a[2], a[3]) - T0) / (T1 - T0) * (R - L), y = 30;
  add(svg, 'line', { x1: L, x2: R, y1: y, y2: y, stroke: '#334155', 'stroke-width': 2 });
  acts.forEach(({ f, fi, s, k }) => {
    const x = tx(s.at), on = fi === sel;
    const c = add(svg, 'circle', { cx: x, cy: y, r: on ? 7 : 5, fill: '#0f172a', stroke: SEV[f.sev], 'stroke-width': 2, opacity: on ? 1 : .55 });
    hover(c, e => tip(e, `${k + 1}. ${s.t}`, stepRows(f, s)));
    c.addEventListener('click', () => select(fi));
  });
  ['29 Sep', '30 Sep', '01 Oct', '02 Oct', '03 Oct'].forEach((d, i) => { const x = L + (Date.UTC(2026, 8, 29 + i) - T0) / (T1 - T0) * (R - L); add(svg, 'line', { x1: x, x2: x, y1: y - 10, y2: y + 10, stroke: '#1e293b' }); add(svg, 'text', { x, y: 62, fill: '#64748b', 'font-size': 10.5, 'text-anchor': 'middle' }, d); });
  el.insertAdjacentHTML('beforeend', `<div class="chips">${fs.map(fi => `<span style="border-color:${SEV[FINDINGS[fi].sev]}66">${FINDINGS[fi].name}</span>`).join('')}</div>`);
}

function renderViews() { renderTree(); renderJourney(); renderHeat(); renderPerson(); }
const _select = select;
select = i => { _select(i); renderViews(); };
renderViews();
addEventListener('resize', renderViews);
