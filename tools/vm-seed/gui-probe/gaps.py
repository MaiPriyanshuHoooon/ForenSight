import json, sys, datetime as dt
d = json.load(open(sys.argv[1]))
def find(o):
    if isinstance(o, list) and o and isinstance(o[0], dict) and any(k.lower() == 'timestamputc' for k in o[0]): return o
    if isinstance(o, dict):
        for v in o.values():
            r = find(v)
            if r: return r
    return None
e = find(d)
g = lambda x, k: next(v for kk, v in x.items() if kk.lower() == k)
prev = None
for x in e:
    t = dt.datetime.fromisoformat(g(x, 'timestamputc').replace('Z', '+00:00'))
    if prev and (t - prev[0]).total_seconds() > 2:
        print(f"{(t - prev[0]).total_seconds():6.1f}s after: {prev[1][:220]}")
    prev = (t, g(x, 'detail'))
