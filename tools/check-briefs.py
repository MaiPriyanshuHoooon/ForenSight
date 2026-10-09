#!/usr/bin/env python3
# Lists sub-artifact names emitted in src/ForenSight.Modules that have no "About this artifact" brief. Exit 1 if any.
# ponytail: regex over source, so names built at runtime (rule.Category, event-log buckets) are skipped; check those by hand.
import glob, json, re, sys
briefs = set(json.load(open('src/report-template/src/modules/sub-artifact-briefs.json')))
src = {f: open(f).read() for f in glob.glob('src/ForenSight.Modules/**/*.cs', recursive=True)}
consts = {}
for f, s in src.items():
    for m in re.finditer(r'(?:const|static readonly)\s+string\s+(\w+)\s*=\s*"([^"]+)"', s):
        consts.setdefault(m.group(1), {})[f] = m.group(2)
names = {}
for f, s in src.items():
    for m in re.finditer(r'new(?:\s+Fact)?\(\s*\w+,\s*([^,]+?),\s*FactClassification', s):
        a = m.group(1).strip()
        for lit in re.findall(r'"([^"]+)"', a) or [None]:
            if lit: lit[0].isupper() and names.setdefault(lit, f); continue
            c = consts.get(a.split('.')[-1], {})
            v = c.get(f) or next(iter(c.values()), None)
            if v: names.setdefault(v, f)
missing = sorted(n for n in names if n not in briefs)
for n in missing: print(f'{n!r:45} {names[n]}')
print(f'{len(names)} emitted, {len(missing)} without a brief')
sys.exit(1 if missing else 0)
