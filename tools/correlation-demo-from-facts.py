# Swap demo v3-findings fictional case for a real scan's correlation output (scratch view only; P4 builds the real page).
# Usage: python3 -I tools/correlation-demo-from-facts.py <facts.json> <dir holding demo v3 app.js/views.js/summary.js>
import json, re, sys, collections
from datetime import datetime, timezone
facts, d = sys.argv[1], sys.argv[2]
ACQ = datetime(2026, 10, 17, 19, 20, tzinfo=timezone.utc)  # ponytail: laptop scan time and account hardcoded; take from footprint when reused
ACCT = 'Manisha Malik'
chains, days = [], collections.defaultdict(lambda: [0]*24)
for line in open(facts, encoding='utf-8'):
    f = json.loads(line); fl = f['Fields']
    if f['SubArtifact'] == 'Correlated Finding' and fl.get('rule_id') == 'COR-CHAIN-01': chains.append(fl)
    if f['SubArtifact'] == 'Activity Day':
        q = [int(x) for x in fl['quarter_hour_counts'].split(',')]
        h = days[fl['day_utc']]
        for i, v in enumerate(q): h[i // 4] += v
ICON = {'Ran': '▶', 'Flagged': '▤', 'Set to start automatically': '⚙', 'Was opened': '▤'}
def at(s):
    t = s.get('act_utc')
    if t:
        dt = datetime.fromisoformat(t.replace('Z', '+00:00')[:26] + ('+00:00' if '+' not in t[19:] else ''))
        if dt.year == 2026: return [dt.month - 1, dt.day, dt.hour, dt.minute]
    return [ACQ.month - 1, ACQ.day, ACQ.hour, ACQ.minute]   # undated or pre-2026 bound: shown at acquisition
F = []
for c in chains:
    steps = json.loads(c['steps'])
    name = re.sub(r'^Linked activity: ', '', c['title'])
    obj = name.split(' — ')[0]
    stages = name.split(' — ')[1] if ' — ' in name else ''
    chain, idx = [], {}
    for s in steps:
        key = s['sub_artifact']
        if key not in idx: idx[key] = len(chain); chain.append([f"{s['sub_artifact']}", ICON.get(s['step'], '▤')])
    st = [{'t': f"{s['step']}: {s['item'].split(chr(92))[-1]}" + ('' if s.get('act_utc') else ' (no time recorded)'),
           'mod': s['module'], 'rec': s['sub_artifact'], 'node': idx[s['sub_artifact']], 'at': at(s),
           'dash': s['link_type'] != 'record', 'proc': s.get('process') or s['item']} for s in steps]
    st.sort(key=lambda s: s['at'])
    F.append({'name': f'Linked activity: {obj}', 'sev': 'M', 'obj': obj, 'when': '', 'short': stages,
              'chain': chain, 'verbs': ['same file'] * (len(chain) - 1), 'extra': [[ACCT, chain[0][0], 'ran']], 'steps': st})
app = open(f'{d}/app.js', encoding='utf-8').read()
a0 = app.index('const FINDINGS = ['); a1 = app.index('// who did each step')
app = app[:a0] + 'const FINDINGS = ' + json.dumps(F, ensure_ascii=False) + ';\n' + app[a1:]
app = re.sub(r"const PARENT = .*?\n", "", app)
app = app.replace("FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => { s.who = 'raj'; s.parent = PARENT[fi][k]; }));", f"FINDINGS.forEach(f => f.steps.forEach(s => {{ s.who = '{ACCT}'; s.parent = ''; }}));")
app = app.replace("FINDINGS[3].steps[2].who = 'svc_backup';", "")
app = app.replace("const MODID = {", "const MODID = new Proxy({}, { get: (_, k) => k }); const MODID_OLD = {")
app = app.replace("let T0 = Date.UTC(2026, 8, 28), T1 = Date.UTC(2026, 9, 4)", "let T0 = Date.UTC(2026, 9, 11), T1 = Date.UTC(2026, 9, 18)")
app = app.replace("a[0] === 9 && a[1] === 3 && a[2] === 10 && a[3] === 15", f"a[0] === {ACQ.month-1} && a[1] === {ACQ.day} && a[2] === {ACQ.hour} && a[3] === {ACQ.minute}")
app = app.replace("const ACQ = Date.UTC(2026, 9, 3, 10, 15);", f"const ACQ = Date.UTC(2026, 9, {ACQ.day}, {ACQ.hour}, {ACQ.minute});")
app = app.replace("'raj'", f"'{ACCT}'")
open(f'{d}/app.js', 'w', encoding='utf-8').write(app)
v = open(f'{d}/views.js', encoding='utf-8').read()
v = v.replace("END = Date.UTC(2026, 9, 3)", f"END = Date.UTC(2026, 9, {ACQ.day})")
v0 = v.index('// fictional year of activity'); v1 = v.index('FINDINGS.forEach((f, fi) => f.steps.forEach((s, k) => {')
real = json.dumps({k: h for k, h in days.items()})
v = v[:v0] + f"const REAL = {real};\nconst DAYS = [...Array(365).keys()].map(i => {{ const t = START + i * DAY; return {{ t, dow: new Date(t).getUTCDay(), hours: (REAL[new Date(t).toISOString().slice(0, 10)] || Array(24).fill(0)).slice(), steps: [], svc: Array(24).fill(0) }}; }});\n" + v[v1:]
v = v.replace("d.hours[s.at[2]] += 25;", "")
v = v.replace("['all', 'raj', 'svc_backup']", f"['all', '{ACCT}']")
v = v.replace("let r0 = 359, r1 = 364", "let r0 = 358, r1 = 364")
open(f'{d}/views.js', 'w', encoding='utf-8').write(v)
s = open(f'{d}/summary.js', encoding='utf-8').read()
s = s.replace("function renderSummary() { renderChanged(); renderRare(); renderEndpoints(); }", "function renderSummary() { }  // fictional tables: not built from real data yet (P4b)")
open(f'{d}/summary.js', 'w', encoding='utf-8').write(s)
print(len(F), 'findings;', len(days), 'activity days;', sum(map(sum, days.values())), 'acts')
