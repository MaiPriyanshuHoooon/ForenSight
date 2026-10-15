// Fictional case data: one finding = one chain of connected records.
const S = (t, mod, rec, node, at, ...o) => ({ t, mod, rec, node, at, dash: o[0] === true, proc: o.at(-1) });
const FINDINGS = [
  { name: 'Possible malware dropper', sev: 'H', obj: 'invoice_0921.exe', when: '01 Oct → live', short: 'Downloaded → Ran → Persisted → Online',
    chain: [['cdn-invoice-portal', '◎'], ['invoice_0921.exe', '▤'], ['AppData copy', '▤'], ['Run\\InvoiceSync', '⚙'], ['203.0.113.45', '◉']],
    verbs: ['downloaded', 'copied', 'auto-start', 'connects'], extra: [['raj', 'invoice_0921.exe', 'ran']],
    steps: [S('Downloaded from web', 'Browser', 'Chrome Downloads', 0, [9, 1, 8, 57], 'chrome.exe'),
            S('Run by raj from Downloads', 'Windows Artifacts', 'UserAssist', 1, [9, 1, 13, 10], 'explorer.exe (user double-click)'),
            S('Copied itself to AppData', 'Windows Artifacts', 'Amcache', 2, [9, 1, 18, 30], true, 'invoice_0921.exe'),
            S('Set to start at logon', 'Persistence', 'Run Keys', 3, [9, 1, 23, 40], 'invoice_0921.exe'),
            S('Connected out right now', 'Live network', 'Network Connections', 4, [9, 3, 10, 15], true, 'invoice_0921.exe · pid 6120')] },
  { name: 'Anonymous browsing', sev: 'H', obj: 'Tor Browser', when: '28 Sep → live', short: 'Downloaded → Installed → Ran → Hidden proxy',
    chain: [['torproject.org', '◎'], ['tor-browser setup', '▤'], ['tor.exe', '▶'], ['127.0.0.1:9150', '◉']],
    verbs: ['downloaded', 'installed', 'opens proxy'], extra: [['raj', 'tor.exe', 'ran']],
    steps: [S('Downloaded from torproject.org', 'Browser', 'Chrome Downloads', 0, [8, 28, 21, 40], 'chrome.exe'),
            S('Installer ran', 'Windows Artifacts', 'Prefetch', 1, [8, 28, 23, 45], 'tor-browser-setup.exe'),
            S('tor.exe ran 14 times', 'Windows Artifacts', 'Prefetch', 2, [8, 30, 14, 0], 'tor.exe'),
            S('Hidden proxy open right now', 'Live network', 'Network Connections', 3, [9, 3, 10, 15], true, 'tor.exe · pid 4412')] },
  { name: 'Hidden encrypted data', sev: 'M', obj: 'E:\\backup.hc', when: '30 Sep 21:02', short: 'VeraCrypt → backup.hc → USB drive',
    chain: [['VeraCrypt.exe', '▶'], ['E:\\backup.hc', '◆'], ['Kingston DT 3.0', '▣']],
    verbs: ['mounts', 'stored on'], extra: [['raj', 'VeraCrypt.exe', 'ran']],
    steps: [S('VeraCrypt opened by raj', 'Windows Artifacts', 'UserAssist', 0, [8, 30, 21, 2], 'explorer.exe (user double-click)'),
            S('backup.hc mounted', 'Encryption', 'VeraCrypt History', 1, [8, 30, 23, 5], 'VeraCrypt.exe'),
            S('Container sits on a USB stick', 'Removable media', 'USB Devices', 2, [9, 1, 3, 7], true, 'System (USB driver)')] },
  { name: 'Account abuse', sev: 'M', obj: 'svc_backup', when: '02 Oct 02:14', short: 'Account made → Made admin → Remote logon',
    chain: [['raj', '◍'], ['svc_backup', '◍'], ['Administrators', '◍']],
    verbs: ['created', 'added to'], extra: [['10.0.0.23', 'svc_backup', 'logon']],
    steps: [S('svc_backup created by raj', 'Event Logs', 'Security 4720', 1, [9, 2, 2, 14], 'mmc.exe (run by raj)'),
            S('Added to Administrators', 'Event Logs', 'Security 4732', 2, [9, 2, 5, 20], 'net.exe (run by raj)'),
            S('Remote logon from 10.0.0.23', 'Event Logs', 'Security 4624', 1, [9, 2, 9, 10], 'svchost.exe (remote logon service)')] },
  { name: 'Covering tracks', sev: 'M', obj: 'Security log', when: '03 Oct 01:52', short: 'Security log cleared → BleachBit ran',
    chain: [['Security log', '≡'], ['raj', '◍'], ['bleachbit.exe', '▶']],
    verbs: ['cleared by', 'ran'], extra: [],
    steps: [S('Security log cleared', 'Event Logs', 'Security 1102', 0, [9, 3, 1, 52], 'wevtutil.exe (run by raj)'),
            S('BleachBit ran', 'Windows Artifacts', 'Prefetch', 2, [9, 3, 4, 58], 'bleachbit.exe')] },
];
// who did each step, and what launched the process (folds the process tree into the hover details)
const PARENT = [['explorer.exe', 'explorer.exe', 'invoice_0921.exe', 'invoice_0921.exe', 'invoice_0921.exe'], ['explorer.exe', 'explorer.exe', 'firefox.exe (Tor Browser)', 'tor.exe'], ['explorer.exe', 'explorer.exe', 'System'], ['explorer.exe', 'cmd.exe', 'services.exe'], ['cmd.exe', 'explorer.exe']];
FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => { s.who = 'raj'; s.parent = PARENT[fi][k]; }));
FINDINGS[3].steps[2].who = 'svc_backup';
// every step resolves to one collected record; ids are fictional
const MODID = { Browser: 'crossplatform.browser', 'Windows Artifacts': 'windows.artifacts', Persistence: 'windows.persistence', 'Live network': 'windows.liveioc', Encryption: 'windows.encryption', 'Removable media': 'windows.usb', 'Event Logs': 'windows.eventlogs' };
FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => { s.rid = 4810 + fi * 137 + k * 29; }));
// page-wide filters, set by the Activity card
let T0 = Date.UTC(2026, 8, 28), T1 = Date.UTC(2026, 9, 4), ACCT = 'all';
const tOf = a => Date.UTC(2026, a[0], a[1], a[2], a[3]);
const stepOn = s => tOf(s.at) >= T0 && tOf(s.at) < T1 && (ACCT === 'all' || s.who === ACCT);
const findingOn = f => f.steps.some(stepOn);
const SEV = { H: 'var(--rose)', M: 'var(--amber)' }, SEVNAME = { H: 'High', M: 'Medium' };
const KIND = { '◎': 'Website', '▤': 'File', '▶': 'Program', '⚙': 'Registry key', '◉': 'Network address', '◍': 'Account', '◆': 'Encrypted container', '▣': 'USB device', '≡': 'Event log' };
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// one date style everywhere: full in details, short on cards, 'live' for what was captured at acquisition
const p2 = n => String(n).padStart(2, '0'), isLive = a => a[0] === 9 && a[1] === 3 && a[2] === 10 && a[3] === 15;
const fmt = a => `${p2(a[1])} ${MON[a[0]]} 2026 ${p2(a[2])}:${p2(a[3])} UTC${isLive(a) ? ' (live, at acquisition)' : ''}`;
const short = a => isLive(a) ? 'live' : `${p2(a[1])} ${MON[a[0]]} ${p2(a[2])}:${p2(a[3])}`;
const whenOf = f => { const a = f.steps[0].at, b = f.steps.at(-1).at; return short(a) === short(b) ? short(a) : `${short(a)} → ${short(b)}`; };
const TIP = document.createElement('div'); TIP.className = 'tip'; document.body.appendChild(TIP);
function tip(e, title, rows, col) {
  TIP.innerHTML = `<b style="${col ? 'color:' + col : ''}">${title}</b>` + rows.filter(r => r[1]).map(([k, v]) => `<div><span>${k}</span>${v}</div>`).join('');
  TIP.style.display = 'block';
  const x = Math.min(e.clientX + 14, innerWidth - TIP.offsetWidth - 8), y = e.clientY + 16 + TIP.offsetHeight > innerHeight ? e.clientY - TIP.offsetHeight - 10 : e.clientY + 16;
  TIP.style.left = x + 'px'; TIP.style.top = y + 'px';
}
const untip = () => { TIP.style.display = 'none'; };
const hover = (el, fn) => { el.style.cursor = 'pointer'; el.addEventListener('mousemove', fn); el.addEventListener('mouseleave', untip); };
// hovering one step lights it in the flow, storyline and graph; everything else fades
let HOT = null;
function focusStep(fi, k) {
  const s = fi == null ? null : FINDINGS[fi].steps[k], flow = $('flow');
  HOT = s ? FINDINGS[fi].chain[s.node][0] : null;
  flow.classList.toggle('focus', !!s && fi === sel);
  flow.querySelectorAll('[data-k]').forEach(e => e.classList.toggle('hot', !!s && +e.dataset.k === k));
  flow.querySelectorAll('[data-n]').forEach(e => e.classList.toggle('hot', !!s && +e.dataset.n === s.node));
  document.querySelectorAll('#list .evl').forEach(e => e.classList.toggle('hot', !!s && fi === sel && +e.dataset.k === k));
  document.querySelectorAll('#story .sdot').forEach(e => e.classList.toggle('hot', !!s && e.dataset.key === fi + ':' + k));
}
// record drawer: the raw evidence behind any step
const DRAWER = document.createElement('div'); DRAWER.className = 'drawer'; document.body.appendChild(DRAWER);
function openRecord(f, s) {
  untip();
  const raw = { record_id: s.rid, module: MODID[s.mod], sub_artifact: s.rec, timestamp_utc: new Date(tOf(s.at)).toISOString(), item: f.chain[s.node][0], process: s.proc, parent_process: s.parent, account: s.who, link: s.dash ? 'shared value' : 'named in record' };
  DRAWER.innerHTML = `<div class="dh"><div><span class="badge ${f.sev}">${SEVNAME[f.sev].toUpperCase()}</span> <code>#${s.rid}</code></div><button id="dx" aria-label="Close">✕</button></div>
   <h3>${s.t}</h3><p class="dsub">${s.mod} › ${s.rec} · ${fmt(s.at)}</p>
   <div class="dgrid">${[['Item', `<code>${raw.item}</code>`], ['Process', `<code>${s.proc}</code>`], ['Launched by', `<code>${s.parent}</code>`], ['Account', `<code>${s.who}</code>`], ['Link', s.dash ? 'matched on a shared value' : 'named in the record'], ['Finding', f.name]].map(([k, v]) => `<span>${k}</span><div>${v}</div>`).join('')}</div>
   <div class="dlab">Raw record</div><pre>${JSON.stringify(raw, null, 2)}</pre>
   <button class="dopen" id="dopen">Open in Filter Search ›</button><p class="dnote" id="dnote"></p>`;
  DRAWER.classList.add('on');
  $('dx').onclick = () => DRAWER.classList.remove('on');
  $('dopen').onclick = () => { $('dnote').textContent = `In the report this opens Filter Search filtered to record #${s.rid}, with the rows around it.`; };
}
addEventListener('keydown', e => { if (e.key === 'Escape') DRAWER.classList.remove('on'); });
// detail rows for one step of a finding
const stepRows = (f, s) => [['When', fmt(s.at)], ['Severity', `<i style="color:${SEV[f.sev]}">${SEVNAME[f.sev]}</i>`], ['Item', `<code>${f.chain[s.node][0]}</code>`], ['Record', `<code>#${s.rid}</code> · click to open`], ['Process', `<code>${s.proc}</code>`], ['Launched by', `<code>${s.parent}</code>`], ['Account', `<code>${s.who}</code>`], ...(s.odd ? [['Hour', '<i style="color:var(--amber)">unusual for this machine</i>']] : []), ['Source', `${s.mod} › ${s.rec}`], ['Link', s.dash ? 'matched on a shared value' : 'named in the record'], ['Finding', f.name]];
// everything the case knows about one item
function itemRows(id) {
  const hits = []; let kind;
  FINDINGS.forEach(f => { f.chain.forEach(([c, g]) => { if (c === id) kind = KIND[g]; }); f.steps.forEach(s => { if (f.chain[s.node][0] === id) hits.push([f, s]); }); });
  const first = hits.map(h => h[1].at).sort((a, b) => Date.UTC(2026, ...a) - Date.UTC(2026, ...b))[0];
  const fs = [...new Set(FINDINGS.filter(f => f.chain.some(c => c[0] === id) || f.extra.flat().includes(id)).map(f => f.name))];
  return [['Type', kind], ['First seen', first && fmt(first)], ['Records', hits.length ? hits.map(([, s]) => s.rec).join(', ') : 'linked by another record'], ['In findings', fs.join('<br>')]];
}
let sel = 0;

const NS = 'http://www.w3.org/2000/svg';
// one stroke icon per item type, 24-unit grid; keyed by the type glyph used in the data
const ICON = {
  '◎': 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18Z M3 12h18 M12 3c3.2 3.6 3.2 14.4 0 18 M12 3c-3.2 3.6-3.2 14.4 0 18',
  '▤': 'M7 3h7l5 5v13H7Z M14 3v5h5 M10 13h6 M10 17h6',
  '▶': 'M3 5h18v14H3Z M3 9h18 M8 13l3 2-3 2',
  '⚙': 'M8 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8Z M11 12l8-8 M16 7l3 3 M14 9l2 2',
  '◉': 'M4 5h16v5H4Z M4 14h16v5H4Z M8 7.5h.01 M8 16.5h.01 M12 10v4',
  '◍': 'M12 12a4 4 0 1 0 0-8a4 4 0 1 0 0 8Z M4 21c0-4 3.6-6 8-6s8 2 8 6',
  '◆': 'M6 11h12v10H6Z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2',
  '▣': 'M9 2h6v6H9Z M7 8h10v8a5 5 0 0 1-10 0Z M12 21v1',
  '≡': 'M5 3h14v18H5Z M8 8h8 M8 12h8 M8 16h5',
};
function icon(p, glyph, cx, cy, col, size = 16) {
  const k = size / 24;
  return add(p, 'path', { d: ICON[glyph] || ICON['▤'], transform: `translate(${cx - size / 2} ${cy - size / 2}) scale(${k})`, fill: 'none', stroke: col, 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'pointer-events': 'none', 'vector-effect': 'non-scaling-stroke' });
}
let TOK = {};
const tok = name => TOK[name] || (TOK[name] = getComputedStyle(document.documentElement).getPropertyValue(name).trim());
const C = v => typeof v === 'string' && v.startsWith('var(') ? tok(v.slice(4, -1)) : v;
const ICON2D = Object.fromEntries(Object.entries(ICON).map(([g, d]) => [g, new Path2D(d)]));
const add = (p, tag, a = {}, txt) => { const e = document.createElementNS(NS, tag); for (const k in a) { const v = a[k]; if (typeof v === 'string' && v.includes('var(') && (k === 'fill' || k === 'stroke')) e.style.setProperty(k, v); else e.setAttribute(k, v); } if (txt != null) e.textContent = txt; p.appendChild(e); return e; };
const $ = id => document.getElementById(id);
const DEFS = `<defs>
 <marker id="chev" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto"><path d="M2 1L8 5L2 9" fill="none" style="stroke:var(--flow)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></marker>
 <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="1.6" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;

// small > chevrons that travel along a path forever
let pid = 0;
function chevrons(svg, d, n, speed = 38, size = 1) {
  const id = 'mp' + pid++;
  const p = add(svg, 'path', { id, d, fill: 'none', stroke: 'none' });
  const dur = Math.max(1.2, p.getTotalLength() / speed);
  for (let k = 0; k < n; k++) {
    const c = add(svg, 'path', { d: `M${-2.5 * size} ${-3.5 * size}L${1.5 * size} 0L${-2.5 * size} ${3.5 * size}`, fill: 'none', stroke: 'var(--chev)', 'stroke-width': 1.7, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', filter: 'url(#glow)' });
    const a = add(c, 'animateMotion', { dur: dur + 's', repeatCount: 'indefinite', rotate: 'auto', begin: (-k * dur / n) + 's' });
    add(a, 'mpath', { href: '#' + id });
  }
}

function renderList() {
  const hidden = FINDINGS.filter(f => !findingOn(f)).length;
  $('list').innerHTML = FINDINGS.map((f, i) => !findingOn(f) ? '' : `
   <div class="card f ${i === sel ? 'sel' : ''}" data-i="${i}">
    <div class="t"><span class="badge ${f.sev}">${f.sev === 'H' ? 'HIGH' : 'MED'}</span>${f.name}</div>
    <div class="obj mono">${f.obj} · ${whenOf(f)}</div>
    <div class="steps">${f.short}<span class="when"> · ${whenOf(f)}</span></div>
    <div class="ev">${f.steps.map((s, k) => `<i>${k + 1}</i><span class="evl" data-k="${k}">${s.t}${s.odd ? ' <b class="odd">unusual hour</b>' : ''}</span><em>${s.rec}</em>`).join('')}</div>
   </div>`).join('') + (hidden ? `<div class="hidden-note">${hidden} finding${hidden > 1 ? 's' : ''} outside the selected dates or account</div>` : '');
  const n = FINDINGS.length - hidden, d = t => `${String(new Date(t).getUTCDate()).padStart(2, '0')} ${MON[new Date(t).getUTCMonth()]} ${new Date(t).getUTCFullYear()}`;
  $('subline').innerHTML = `${n} suspicious finding${n === 1 ? '' : 's'} · ${d(T0)} – ${d(T1 - 1)}${ACCT === 'all' ? '' : ` · account <code>${ACCT}</code>`} · <a href="#vAct">change</a>`;
  $('list').querySelectorAll('.f').forEach(el => el.onclick = () => select(+el.dataset.i));
  $('list').querySelectorAll('.f.sel .evl').forEach(el => { const f = FINDINGS[sel], s = f.steps[+el.dataset.k]; el.onclick = e => { e.stopPropagation(); openRecord(f, s); }; hover(el, e => tip(e, s.t, stepRows(f, s))); el.addEventListener('mouseenter', () => focusStep(sel, +el.dataset.k)); el.addEventListener('mouseleave', () => focusStep()); });
}

function renderFlow() {
  const f = FINDINGS[sel], svg = $('flow'), W = $('stage').clientWidth, H = $('stage').clientHeight;
  svg.setAttribute('width', W); svg.setAttribute('height', H);
  svg.innerHTML = DEFS; svg.setAttribute('font-family', 'Plex');
  [['MODULE', 20], ['RECORD', 156], ['HOW IT CONNECTS', 360]].forEach(([t, x]) => add(svg, 'text', { x, y: 32, fill: 'var(--mut)', 'font-size': 10, 'letter-spacing': 1 }, t));
  const n = f.steps.length, sp = 62, Y = H / 2 - 4, recY = f.steps.map((_, i) => Y - (n - 1) * sp / 2 + i * sp);
  const col = SEV[f.sev], r = 18;
  // modules, merged when consecutive
  for (let i = 0; i < n;) {
    let j = i; while (j + 1 < n && f.steps[j + 1].mod === f.steps[i].mod) j++;
    add(svg, 'rect', { x: 20, y: recY[i] - 17, width: 112, height: recY[j] - recY[i] + 34, rx: 7, fill: 'var(--line2)', stroke: 'var(--grid)' });
    add(svg, 'text', { x: 30, y: (recY[i] + recY[j]) / 2 + 4, fill: 'var(--t1)', 'font-size': 13 }, f.steps[i].mod);
    i = j + 1;
  }
  const k = f.chain.length, x0 = 380, x1 = W - 64, X = f.chain.map((_, i) => k === 1 ? (x0 + x1) / 2 : x0 + i * (x1 - x0) / (k - 1));
  f.steps.forEach((s, i) => {
    const y = recY[i], dash = s.dash ? '4 3' : '', on = stepOn(s), fg = add(svg, 'g', { opacity: on ? 1 : .22 });
    add(fg, 'path', { d: `M132 ${y}L156 ${y}`, stroke: 'var(--cyan)', 'stroke-opacity': .55, 'stroke-width': 1.5 });
    add(fg, 'rect', { x: 156, y: y - 15, width: 160, height: 30, rx: 7, fill: 'var(--chip)', stroke: 'var(--blue)', 'stroke-opacity': .6, 'stroke-dasharray': dash });
    if (!on) add(svg, 'text', { x: 156, y: y + 27, fill: 'var(--mut)', 'font-size': 10 }, 'outside the filter');
    const t = add(fg, 'text', { x: 166, y: y + 5, fill: 'var(--t1)', 'font-size': 13 });
    add(t, 'tspan', { fill: 'var(--blue2)' }, (i + 1) + '  '); add(t, 'tspan', {}, s.rec);
    const hit = add(svg, 'rect', { x: 156, y: y - 15, width: 160, height: 30, fill: 'transparent' });
    hover(hit, e => tip(e, `${i + 1}. ${s.t}`, stepRows(f, s)));
    hit.addEventListener('click', () => openRecord(f, s));
    const x = X[s.node], ey = Math.abs(y - Y) < 6 ? Y : (y < Y ? Y - r - 2 : Y + r + 2), ex = Math.abs(y - Y) < 6 ? x - r - 2 : x;
    const d = `M316 ${y}C${(316 + ex) / 2} ${y},${ex} ${y},${ex} ${ey}`;
    add(fg, 'path', { d, fill: 'none', stroke: 'var(--blue)', 'stroke-opacity': .4, 'stroke-width': 1.3, 'stroke-dasharray': dash });
    if (on) chevrons(fg, d, 1, 60, .85);
    fg.dataset.k = i; fg.addEventListener('mouseenter', () => focusStep(sel, i)); fg.addEventListener('mouseleave', () => focusStep());
  });
  const segs = [], sg = add(svg, 'g', { class: 'segs' });
  for (let i = 0; i < k - 1; i++) {
    const d = `M${X[i] + r + 5} ${Y}L${X[i + 1] - r - 5} ${Y}`;
    segs.push(d);
    add(sg, 'path', { d, stroke: 'var(--blue)', 'stroke-width': 9, 'stroke-opacity': .18, 'stroke-linecap': 'round' });
    add(sg, 'path', { d, stroke: 'var(--flow)', 'stroke-width': 2, 'marker-end': 'url(#chev)' });
    add(sg, 'text', { x: (X[i] + X[i + 1]) / 2, y: Y + 4 + (i % 2 ? r + 22 : -r - 18) * 0 - 26, fill: 'var(--flow2)', 'font-size': 11, 'text-anchor': 'middle' }, f.verbs[i]);
  }
  // chevrons first, nodes on top, so nothing spills over a circle
  segs.forEach(d => chevrons(sg, d, 2, 26));
  X.forEach((x, i) => {
    const ng = add(svg, 'g', {}); ng.dataset.n = i;
    add(ng, 'circle', { cx: x, cy: Y, r, fill: 'none', stroke: col, 'stroke-width': 2, class: 'pulse' });
    add(ng, 'circle', { cx: x, cy: Y, r: r + 6, fill: col, opacity: .08 });
    add(ng, 'circle', { cx: x, cy: Y, r, fill: 'var(--bg)', stroke: col, 'stroke-width': 2.4 });
    icon(ng, f.chain[i][1], x, Y, col, 17);
    hover(add(ng, 'circle', { cx: x, cy: Y, r: r + 4, fill: 'transparent' }), e => tip(e, f.chain[i][0], itemRows(f.chain[i][0]), col));
    add(ng, 'text', { x, y: i % 2 ? Y + r + 22 : Y - r - 30, fill: 'var(--t1)', 'text-anchor': 'middle', 'font-size': 11.5, 'font-family': 'PlexMono' }, f.chain[i][0]);
  });
}

// storyline: one solid lane per finding, steps placed in time
const ACQ = Date.UTC(2026, 9, 3, 10, 15);
function renderStory() {
  const svg = $('story'), W = svg.parentNode.clientWidth - 40, L = 210, R = W - 16, LH = 50, top = 92;
  const tx = t => L + (t - T0) / (T1 - T0) * (R - L), at = a => tx(Date.UTC(2026, a[0], a[1], a[2], a[3]));
  const LANES = FINDINGS.map((f, i) => [f, i]).filter(([f]) => findingOn(f)), bh = (T1 - T0) / 40 / 3600e3;
  const H = top + Math.max(1, LANES.length) * LH + 24;
  svg.setAttribute('width', W); svg.setAttribute('height', H); svg.setAttribute('font-family', 'Plex');
  svg.innerHTML = DEFS;
  add(svg, 'text', { x: 0, y: 16, fill: 'var(--t1)', 'font-size': 16, 'font-weight': 600 }, 'Storyline');
  add(svg, 'text', { x: 0, y: 36, fill: 'var(--mut)', 'font-size': 12 }, 'Each finding on its own line, steps in time order. Click a line to select it.');
  add(svg, 'text', { x: 0, y: 62, fill: 'var(--t3)', 'font-size': 12 }, 'Machine activity');
  add(svg, 'text', { x: 0, y: 76, fill: 'var(--mut)', 'font-size': 10.5 }, `how busy the PC was, every ${bh < 24 ? Math.round(bh) + ' h' : Math.round(bh / 24) + ' days'}`);
  for (let i = 0; i < 40; i++) {
    const h = 4 + ((i * 37) % 17), n = h * 23, t0 = new Date(T0 + i * bh * 3600e3);
    const b = add(svg, 'rect', { x: L + i * (R - L) / 40, y: 72 - h, width: (R - L) / 40 - 3, height: h, rx: 2, fill: 'var(--grid)' });
    hover(b, e => tip(e, `${n} records`, [['From', `${t0.getUTCDate()} ${MON[t0.getUTCMonth()]} ${String(t0.getUTCHours()).padStart(2, '0')}:00 UTC`], ['Window', `${bh < 24 ? Math.round(bh) + ' hours' : Math.round(bh / 24) + ' days'}`], ['What', 'every record the scan found in this window, not only the findings']]));
  }
  const yB = top + Math.max(1, LANES.length) * LH - 10, nd = (T1 - T0) / 864e5, every = Math.ceil(nd / 8);
  for (let t = T0 + (nd <= 8 ? 864e5 : 0); t < T1; t += every * 864e5) {
    const x = tx(t), dt = new Date(t);
    add(svg, 'line', { x1: x, x2: x, y1: 78, y2: yB, stroke: 'var(--line2)' });
    add(svg, 'text', { x, y: yB + 18, fill: 'var(--mut)', 'font-size': 11, 'text-anchor': 'middle' }, `${String(dt.getUTCDate()).padStart(2, '0')} ${MON[dt.getUTCMonth()]}`);
  }
  if (!LANES.length) add(svg, 'text', { x: L, y: top + 20, fill: 'var(--mut)', 'font-size': 13 }, 'No finding steps in the selected dates.');
  const brush = add(svg, 'rect', { x: 0, y: 44, width: 0, height: yB - 44, fill: 'rgba(6,182,212,.12)', stroke: 'var(--cyan)', 'stroke-opacity': .5, 'pointer-events': 'none' });
  const xt = e => Math.max(L, Math.min(R, e.clientX - svg.getBoundingClientRect().left)), ttx = x => T0 + (x - L) / (R - L) * (T1 - T0);
  let bx = null;
  svg.onmousedown = e => { if (e.clientY - svg.getBoundingClientRect().top < 44 || e.clientX - svg.getBoundingClientRect().left < L) return; bx = xt(e); };
  svg.onmousemove = e => { if (bx == null) return; const x = xt(e); brush.setAttribute('x', Math.min(bx, x)); brush.setAttribute('width', Math.abs(x - bx)); };
  svg.onmouseup = e => { if (bx == null) return; const x = xt(e), a = bx; bx = null; if (Math.abs(x - a) > 8) window.setRangeT(ttx(a), ttx(x)); else brush.setAttribute('width', 0); };
  add(svg, 'text', { x: R, y: 36, fill: 'var(--mut)', 'font-size': 11, 'text-anchor': 'end' }, 'drag across the timeline to zoom the whole page to those dates');
  const xa = tx(ACQ);
  if (ACQ < T1) add(svg, 'line', { x1: xa, x2: xa, y1: 78, y2: yB, stroke: 'var(--blue2)', 'stroke-opacity': .5, 'stroke-dasharray': '3 3' });
  if (ACQ < T1) add(svg, 'text', { x: xa, y: yB + 18, fill: 'var(--flow2)', 'font-size': 10, 'text-anchor': 'end' }, 'acquired ');
  LANES.forEach(([f, li], row) => {
    const y = top + row * LH + LH / 2 - 12, on = li === sel, col = SEV[f.sev], vis = f.steps.map((s, k) => [s, k]).filter(([s]) => stepOn(s));
    const g = add(svg, 'g', { class: 'lane' }); g.onclick = () => select(li);
    add(g, 'rect', { x: 0, y: y - LH / 2 + 2, width: W, height: LH - 4, rx: 8, fill: on ? 'rgba(59,130,246,.08)' : 'transparent' });
    add(g, 'line', { x1: L, x2: R, y1: y, y2: y, stroke: 'var(--line2)' });
    add(g, 'text', { x: 12, y: y + 4, fill: on ? 'var(--t1)' : 'var(--t3)', 'font-size': 13, 'font-weight': on ? 600 : 400 }, f.name);
    const xs = vis.map(([s]) => at(s.at)), gg = add(g, 'g', { opacity: on ? 1 : .5 });
    if (on) {
      add(gg, 'line', { x1: xs[0], x2: xs.at(-1), y1: y, y2: y, stroke: 'var(--blue)', 'stroke-width': 9, 'stroke-opacity': .18, 'stroke-linecap': 'round' });
      add(gg, 'line', { x1: xs[0], x2: xs.at(-1), y1: y, y2: y, stroke: 'var(--flow)', 'stroke-width': 2 });
      for (let i = 0; i < xs.length - 1; i++) if (xs[i + 1] - xs[i] > 30) chevrons(gg, `M${xs[i] + 12} ${y}L${xs[i + 1] - 12} ${y}`, Math.max(1, Math.round((xs[i + 1] - xs[i]) / 70)), 30, .85);
    } else add(gg, 'line', { x1: xs[0], x2: xs.at(-1), y1: y, y2: y, stroke: col, 'stroke-width': 2 });
    xs.forEach((x, j) => {
      const [s, k] = vis[j];
      add(gg, 'circle', { cx: x, cy: y, r: on ? 10 : 6, fill: 'var(--bg)', stroke: col, 'stroke-width': 2 });
      if (s.odd) add(gg, 'circle', { cx: x, cy: y, r: on ? 14 : 9, fill: 'none', stroke: 'var(--amber)', 'stroke-width': 1.2, 'stroke-dasharray': '2 2' });
      if (on) add(gg, 'text', { x, y: y + 3.5, fill: 'var(--flow2)', 'font-size': 10, 'text-anchor': 'middle', 'pointer-events': 'none' }, k + 1);
      add(gg, 'circle', { cx: x, cy: y, r: 10, fill: 'none', stroke: col, 'stroke-width': 2, class: 'pulse sdot', 'data-key': li + ':' + k });
      const dot = add(gg, 'circle', { cx: x, cy: y, r: 11, fill: 'transparent' });
      dot.addEventListener('mouseenter', () => focusStep(li, k)); dot.addEventListener('mouseleave', () => focusStep());
      hover(dot, e => tip(e, `${k + 1}. ${s.t}`, stepRows(f, s)));
      dot.addEventListener('click', e => { e.stopPropagation(); select(li); openRecord(f, s); });
    });
  });
}

// graph tab: every finding's chain in one network; dragged nodes stay put
let G = null, hov = null, lastMouse = { clientX: 0, clientY: 0 };
const inSel = n => n.fs.has(sel);
// an item is in the filter when a step that names it is, or its finding is and no step names it
const nodeOn = n => !n.fs || [...n.fs].some(fi => { const f = FINDINGS[fi], st = f.steps.filter(s => f.chain[s.node][0] === n.id); return st.length ? st.some(stepOn) : findingOn(f); });
function buildGraph() {
  const nodes = new Map(), links = [];
  const node = (id, glyph, fi) => { if (!nodes.has(id)) nodes.set(id, { id, glyph, fs: new Set() }); const n = nodes.get(id); n.fs.add(fi); if (glyph && !n.glyph) n.glyph = glyph; return n; };
  FINDINGS.forEach((f, fi) => {
    f.chain.forEach(([id, g]) => node(id, g, fi));
    f.chain.slice(1).forEach(([id], i) => links.push({ source: f.chain[i][0], target: id, verb: f.verbs[i], f: fi }));
    f.extra.forEach(([a, b, v]) => { node(a, a === 'raj' ? '◍' : '◉', fi); node(b, null, fi); links.push({ source: a, target: b, verb: v, f: fi }); });
  });
  // home layout: raj in the centre, each finding's chain runs outward on its own spoke
  const placed = new Set(['raj']), N = nodes.get('raj'); N.hx = N.hy = 0;
  FINDINGS.forEach((f, fi) => {
    const ang = fi * 2 * Math.PI / FINDINGS.length, ids = [...f.chain.map(c => c[0]), ...f.extra.flat()].filter(id => nodes.has(id) && !placed.has(id) && placed.add(id));
    ids.forEach((id, j) => { const n = nodes.get(id), d = 100 + j * 95, o = j % 2 ? 34 : -34; n.hx = Math.cos(ang) * d - Math.sin(ang) * o; n.hy = (Math.sin(ang) * d + Math.cos(ang) * o) * .7; });
  });
  nodes.forEach(n => { n.x = n.hx; n.y = n.hy; });
  return { nodes: [...nodes.values()], links };
}
function initGraph() {
  const el = $('graph'), st = $('stage');
  el.addEventListener('mousemove', e => { lastMouse = e; if (hov) tip(e, hov.id, itemRows(hov.id), inSel(hov) ? SEV[FINDINGS[sel].sev] : null); });
  G = ForceGraph()(el).width(st.clientWidth).height(st.clientHeight).backgroundColor('rgba(0,0,0,0)')
    .graphData(buildGraph()).nodeRelSize(9).autoPauseRedraw(false).enableZoomInteraction(false)
    .cooldownTicks(160)
    .onNodeDragEnd(n => { n.fx = n.x; n.fy = n.y; })
    .onNodeClick(n => { if (!n.fs.has(sel)) select(Math.min(...n.fs)); })
    .nodeLabel(() => '')
    .onNodeHover(n => { hov = n; el.style.cursor = n ? 'pointer' : ''; if (!n) untip(); else tip(lastMouse, n.id, itemRows(n.id), inSel(n) ? SEV[FINDINGS[sel].sev] : null); })
    .linkCanvasObjectMode(() => 'replace')
    .linkCanvasObject((l, ctx, s) => {
      const vis = findingOn(FINDINGS[l.f]) && nodeOn(l.source) && nodeOn(l.target), hotL = HOT && (l.source.id === HOT || l.target.id === HOT);
      ctx.globalAlpha = !vis ? .06 : HOT && !hotL ? .2 : 1;
      const a = l.source, b = l.target, on = vis && l.f === sel, dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len, r = 11;
      const sx = a.x + ux * r, sy = a.y + uy * r, ex = b.x - ux * r, ey = b.y - uy * r, L = len - 2 * r;
      ctx.lineCap = 'round';
      if (on) { ctx.strokeStyle = 'rgba(59,130,246,.22)'; ctx.lineWidth = 7 / s; ctx.beginPath(); ctx.moveTo(sx, sy); ctx.lineTo(ex, ey); ctx.stroke(); }
      ctx.strokeStyle = on ? tok('--flow') : 'rgba(148,163,184,.25)'; ctx.lineWidth = (on ? 1.8 : 1) / s;
      ctx.beginPath(); ctx.moveTo(sx, sy); ctx.lineTo(ex, ey); ctx.stroke();
      if (!on || L <= 0) { ctx.globalAlpha = 1; return; }
      const chev = (px, py, sz, c, w) => { ctx.strokeStyle = c; ctx.lineWidth = w / s; ctx.beginPath(); ctx.moveTo(px - ux * sz - uy * sz, py - uy * sz + ux * sz); ctx.lineTo(px, py); ctx.lineTo(px - ux * sz + uy * sz, py - uy * sz - ux * sz); ctx.stroke(); };
      chev(ex, ey, 5 / s * 1.2, tok('--flow'), 2);
      const t = performance.now() / 1000;
      for (let k = 0; k < 2; k++) { const p = ((t * 26 / L) + k / 2) % 1, d = p * (L - 8); chev(sx + ux * d, sy + uy * d, 3 / s * 1.1, tok('--chev'), 1.5); }
      ctx.font = `${10 / s}px Plex`; ctx.fillStyle = tok('--flow2'); ctx.textAlign = 'center'; ctx.fillText(l.verb, (a.x + b.x) / 2, (a.y + b.y) / 2 - 5 / s);
      ctx.globalAlpha = 1;
    })
    .nodeCanvasObject((n, ctx, s) => {
      const vis = nodeOn(n), on = vis && inSel(n), col = on ? C(SEV[FINDINGS[sel].sev]) : tok('--t4'), r = 11, hot = HOT === n.id;
      ctx.globalAlpha = !vis ? .07 : HOT && !hot ? .2 : on ? 1 : .45;
      if (hot) { const p = (performance.now() / 1100) % 1; ctx.beginPath(); ctx.arc(n.x, n.y, r + 2 + p * 14, 0, 2 * Math.PI); ctx.strokeStyle = col; ctx.globalAlpha = 1 - p; ctx.lineWidth = 2 / s; ctx.stroke(); ctx.globalAlpha = 1; }
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 2 * Math.PI); ctx.fillStyle = tok('--bg'); ctx.fill(); ctx.lineWidth = 2 / s; ctx.strokeStyle = col; ctx.stroke();
      if (n.fx != null) { ctx.beginPath(); ctx.arc(n.x + r * .75, n.y - r * .75, 2.5 / s + 1, 0, 2 * Math.PI); ctx.fillStyle = tok('--blue2'); ctx.fill(); }
      ctx.save(); ctx.translate(n.x - 6.5, n.y - 6.5); ctx.scale(13 / 24, 13 / 24); ctx.strokeStyle = col; ctx.lineWidth = 2.6; ctx.lineCap = ctx.lineJoin = 'round'; ctx.stroke(ICON2D[n.glyph] || ICON2D['▤']); ctx.restore();
      ctx.fillStyle = on || hot ? tok('--t1') : tok('--t3'); ctx.font = `11px PlexMono`; ctx.textAlign = 'center'; ctx.textBaseline = 'top'; ctx.fillText(n.id, n.x, n.y + r + 3);
      ctx.globalAlpha = 1;
    });
  G.d3Force('charge').strength(-90); G.d3Force('link').distance(80).strength(.3);
  // live, but each node is held near its home sector so findings never tangle
  let ns = [];
  const home = a => ns.forEach(n => { n.vx += (n.hx - n.x) * a * .25; n.vy += (n.hy - n.y) * a * .25; });
  home.initialize = n => { ns = n; };
  G.d3Force('home', home);
  // ponytail: O(n²) spacing pass, fine for tens of nodes; swap for d3.forceCollide if graphs grow
  const collide = () => { for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) { const a = ns[i], b = ns[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, m = 120; if (d < m) { const k = (m - d) / d * .5, fa = a.fx == null, fb = b.fx == null; if (fa) { a.x -= dx * k; a.y -= dy * k; } if (fb) { b.x += dx * k; b.y += dy * k; } } } };
  G.d3Force('collide', collide);
  setTimeout(() => G.zoomToFit(0, 90), 60);
  $('zin').onclick = () => G.zoom(G.zoom() * 1.25, 250);
  $('zout').onclick = () => G.zoom(G.zoom() / 1.25, 250);
  $('fit').onclick = () => G.zoomToFit(400, 90);
  $('unpin').onclick = () => { G.graphData().nodes.forEach(n => { n.fx = n.fy = undefined; }); G.d3ReheatSimulation(); };  // nodes drift back to their home sector
}

function tab(graph) {
  $('tFlow').classList.toggle('on', !graph); $('tGraph').classList.toggle('on', graph);
  $('flow').style.display = graph ? 'none' : ''; $('legend').style.display = graph ? 'none' : '';
  $('graph').style.display = graph ? '' : 'none'; $('gtools').style.display = graph ? 'flex' : 'none'; $('ghint').style.display = graph ? 'block' : 'none';
  if (graph && !G) initGraph();
}
$('tFlow').onclick = () => tab(false);
$('tGraph').onclick = () => tab(true);

function select(i) { if (!findingOn(FINDINGS[i])) { const v = FINDINGS.findIndex(findingOn); if (v >= 0) i = v; } sel = i; renderList(); renderFlow(); renderStory(); }
select(+(location.hash.match(/f(\d)/) || [0, 0])[1]); tab(/[?#]graph/.test(location.href));
addEventListener('resize', () => { renderFlow(); renderStory(); if (G) G.width($('stage').clientWidth).height($('stage').clientHeight); });

function applyTheme(t) {
  document.documentElement.dataset.theme = t; TOK = {};
  $('thL').classList.toggle('on', t === 'light'); $('thD').classList.toggle('on', t === 'dark');
}
$('thL').onclick = () => { applyTheme('light'); try { localStorage.setItem('fs-theme', 'light'); } catch {} };
$('thD').onclick = () => { applyTheme('dark'); try { localStorage.setItem('fs-theme', 'dark'); } catch {} };
{ let t = null; try { t = localStorage.getItem('fs-theme'); } catch {} applyTheme(t || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')); }
