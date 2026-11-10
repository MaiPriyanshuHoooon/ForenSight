#!/usr/bin/env python3
"""Dev-only: move a finished report's data islands into another template (old vs new UI, same data)."""
import re, sys
TOKEN = "__FORENSIGHT_DATA_JSON__"
src, template, out = sys.argv[1:4]
html = open(src, encoding="utf8").read()
start = html.index('<script id="forensight-data" type="application/json">') + len('<script id="forensight-data" type="application/json">')
# islands run up to the template's own closing </script> after the last island
last = [m.end() for m in re.finditer(r'<script id="forensight-data[^"]*" type="application/json">[A-Za-z0-9+/=]*', html)][-1]
blob = html[start:last]
tpl = open(template, encoding="utf8").read()
assert tpl.count(TOKEN) == 1, "template must carry exactly one token"
open(out, "w", encoding="utf8").write(tpl.replace(TOKEN, blob))
print(out, len(blob), "bytes of islands")
