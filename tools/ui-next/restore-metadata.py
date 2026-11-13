#!/usr/bin/env python3
"""Dev-only: a verdict-preview report lost its scan header on regeneration; copy the original scan's header back in."""
import json, re, base64, gzip, sys
prev, orig, out = sys.argv[1:4]
PAT = r'(<script id="forensight-data" type="application/json">)([A-Za-z0-9+/=]+)'
dec = lambda b: json.loads(gzip.decompress(base64.b64decode(b)))
s = open(prev, encoding="utf8").read(); m = re.search(PAT, s)
sh, o = dec(m.group(2)), dec(re.search(PAT, open(orig, encoding="utf8").read()).group(2))
meta = dict(o["ScanMetadata"])
meta["SubArtifactStats"] = sh["ScanMetadata"]["SubArtifactStats"]  # stats must describe the islands actually shipped
meta["FactsFileFactCount"] = sum(x["CompleteCount"] for x in meta["SubArtifactStats"])
ids = {x["Id"] for x in meta["ModulesRun"]}
meta["ModulesRun"] += [x for x in sh["ScanMetadata"]["ModulesRun"] if x["Id"] not in ids]
sh["ScanMetadata"], sh["FootprintEntries"] = meta, o["FootprintEntries"]
blob = base64.b64encode(gzip.compress(json.dumps(sh).encode())).decode()
open(out, "w", encoding="utf8").write(s[:m.start(2)] + blob + s[m.end(2):])
print(out, meta["CaseNumber"], len(meta["ModulesRun"]), "modules")
