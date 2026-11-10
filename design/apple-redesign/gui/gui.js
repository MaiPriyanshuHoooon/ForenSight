// Shared shell: theme, icons, sidebar, titlebar, footer, toggles. Pages hold only content.
const IC = {
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
  shieldok: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  check: '<path d="M5 12l4 4 10-10"/>', x: '<path d="M6 6l12 12M18 6L6 18"/>',
  laptop: '<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 20h20"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18h2"/>',
  usb: '<circle cx="12" cy="19" r="2"/><path d="M12 17V4M9 7l3-3 3 3M12 11l-4 2v2M12 9l4 2v1.5"/>',
  play: '<path d="M7 4l13 8-13 8z"/>', stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9L7 7M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v4M12 17.5v.01"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  hdd: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M5 13l2-8h10l2 8M7 16.5h.01"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/>',
  doc: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 13h6M9 17h6"/>',
  chev: '<path d="M9 6l6 6-6 6"/>', arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>', back: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  ext: '<path d="M14 4h6v6M20 4l-9 9M18 14v5H5V6h5"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  db: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  bolt: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
  image: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="1.5"/><path d="M3 17l5-5 4 4 3-3 6 6"/>',
  memory: '<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 11v2M11 11v2M15 11v2M7 17v2M11 17v2M15 17v2"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14 4l2-2M20 20v-5h-5"/>',
  net: '<path d="M5 12a10 10 0 0 1 14 0M8 15a6 6 0 0 1 8 0"/><circle cx="12" cy="19" r="1"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/>',
  sliders: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  event: '<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 9h8M8 13h8M8 17h4"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M4 16V6a2 2 0 0 1 2-2h10"/>',
};
const ic = (n, c = '') => `<svg class="ic ${c}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${IC[n] || ''}</svg>`;
const Q = new URLSearchParams(location.search);
document.documentElement.dataset.theme = Q.get('theme') || 'blue';
const store = { get(k, d) { try { const v = localStorage.getItem('fs.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } }, set(k, v) { try { localStorage.setItem('fs.' + k, JSON.stringify(v)); } catch {} } };
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];

const STEPS = [['setup', 'Case'], ['scope', 'Scope'], ['modules', 'Modules'], ['scan', 'Scan'], ['done', 'Report']];
function buildShell() {
  const b = document.body, page = b.dataset.page, win = $('.win'), main = $('.main'), cur = STEPS.findIndex(s => s[0] === page);
  const lic = b.dataset.lic === 'error';
  const steps = STEPS.map((s, i) => `<a class="nav-item ${cur > i ? 'done' : ''}" href="${s[0]}.html" ${cur === i ? 'aria-current="page"' : ''}><span class="stepno">${cur > i ? ic('check') : i + 1}</span><span>${s[1]}</span>${page === 'scan' && cur === i ? '<span class="live"></span>' : ''}</a>`).join('');
  const tools = [['licence', 'Licence', 'key'], ['settings', 'Settings', 'gear']].map(t => `<a class="nav-item" href="${t[0]}.html" ${page === t[0] ? 'aria-current="page"' : ''}>${ic(t[2])}<span>${t[1]}</span></a>`).join('');
  win.insertAdjacentHTML('afterbegin', `<aside class="sidebar"><div class="tl"><i></i><i></i><i></i></div>
    <div class="sb-brand"><div class="sb-mark">${ic('shield')}</div><div><div class="w6">ForenSight</div><div class="t-caption c-3">On-site triage</div></div></div>
    <div class="sb-case"><div class="t-caption c-3">Case</div><div class="w6 num">${store.get('case', '2026-CF-0905')}</div><div class="t-footnote c-3">DESKTOP-69AG4NE</div></div>
    <div class="sb-scroll"><div class="sb-h">New scan</div>${steps}<div class="sb-sep"></div><div class="sb-h">App</div>${tools}</div>
    <div class="sb-foot"><a href="licence.html" class="pill ${lic ? 'bad' : 'ok'}" style="width:100%;justify-content:center">${ic(lic ? 'alert' : 'shieldok')}${lic ? 'Licence problem' : 'Licence valid'}</a></div></aside>`);
  main.insertAdjacentHTML('afterbegin', `<div class="tbar"><div class="ctx"><span>${ic('laptop')}${b.dataset.crumb || 'Windows 11 Pro, this computer'}</span><span>${ic('user')}P. Malik</span></div><div class="sp"></div>
    <span class="pill tint">${ic('shield')}Elevated</span></div>`);
  if (b.dataset.next) main.insertAdjacentHTML('beforeend', `<div class="foot">${b.dataset.back ? `<a class="btn" href="${b.dataset.back}">${ic('back')}Back</a>` : ''}<span class="note" id="footnote">${b.dataset.note || ''}</span><div class="sp"></div>
    ${b.dataset.skip ? `<a class="btn" href="${b.dataset.skip}">${b.dataset.skiplabel}</a>` : ''}<a class="btn primary lg" id="nextbtn" href="${b.dataset.next}">${b.dataset.nextlabel || 'Continue'}${ic('arrow')}</a></div>`);
}
function wire() {
  $$('[data-ic]').forEach(e => { e.insertAdjacentHTML('afterbegin', ic(e.dataset.ic)); });
  $$('.sw').forEach(s => s.addEventListener('click', () => { if (s.disabled) return; s.setAttribute('aria-checked', s.getAttribute('aria-checked') !== 'true'); s.dispatchEvent(new Event('change', { bubbles: true })); }));
  $$('.chk').forEach(s => { s.innerHTML = ic('check'); s.addEventListener('click', () => { s.setAttribute('aria-checked', s.getAttribute('aria-checked') !== 'true'); s.dispatchEvent(new Event('change', { bubbles: true })); }); });
  $$('.sg').forEach(g => g.addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; $$('button', g).forEach(x => x.setAttribute('aria-pressed', x === b)); g.dispatchEvent(new CustomEvent('pick', { detail: b.dataset.v, bubbles: true })); }));
  $$('[data-single]').forEach(g => g.addEventListener('click', e => { const o = e.target.closest('.opt'); if (!o) return; $$('.opt', g).forEach(x => x.setAttribute('aria-pressed', x === o)); g.dispatchEvent(new CustomEvent('pick', { detail: o.dataset.v, bubbles: true })); }));
  $$('.chip[aria-pressed]').forEach(c => c.addEventListener('click', () => c.setAttribute('aria-pressed', c.getAttribute('aria-pressed') !== 'true')));
  $$('.slider').forEach(sl => { // 1:1 pointer-captured drag, value snaps to integers
    const min = +sl.dataset.min, max = +sl.dataset.max, set = v => { v = Math.max(min, Math.min(max, Math.round(v))); sl.dataset.v = v; const p = (v - min) / (max - min) * 100; $('.fl', sl).style.width = p + '%'; $('.kn', sl).style.left = p + '%'; sl.dispatchEvent(new CustomEvent('val', { detail: v })); };
    const at = e => { const r = sl.getBoundingClientRect(); set(min + (e.clientX - r.left) / r.width * (max - min)); };
    sl.addEventListener('pointerdown', e => { sl.setPointerCapture(e.pointerId); at(e); sl.onpointermove = at; }); sl.addEventListener('pointerup', () => sl.onpointermove = null); set(+sl.dataset.v);
  });
}
document.addEventListener('DOMContentLoaded', () => { buildShell(); wire(); if (window.init) init(); });
