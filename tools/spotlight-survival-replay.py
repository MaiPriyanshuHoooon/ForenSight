import json, os, re, collections, sys
R = "/Users/priyanshu/Desktop/Forensic Tool/ForenSight/reports/"
NEW = R + "spotlight-r4/2026-CF-0910/facts.json"
OLD = R + "lab-timing-2/2026-CF-0907/facts.json"
STORE = "AF897562"
rules = json.load(open("/Users/priyanshu/Desktop/Forensic Tool/ForenSight/src/ForenSight.Modules/Resources/noise-rules.json"))["rules"]

def glob_re(g):
    out, i = "", 0
    while i < len(g):
        if g.startswith("**/", i): out += "(?:.*/)?"; i += 3
        elif g.startswith("**", i): out += ".*"; i += 2
        elif g[i] == "*": out += "[^/]*"; i += 1
        elif g[i] == "?": out += "[^/]"; i += 1
        else: out += re.escape(g[i]); i += 1
    return re.compile("^" + out + "$", re.I)
for r in rules:
    r["_re"] = glob_re(r["glob"]); r["_ex"] = glob_re(r["except"]) if r.get("except") else None
sp_rules = [r for r in rules if r.get("sub") == "Spotlight Store"]
unscoped = [r for r in rules if not r.get("sub") and r.get("os") in (None, "macos", "any", "all") ]

def match(path, rs):
    p = path.lstrip("/")
    for r in rs:
        if (r["_re"].match(p) or r["_re"].match(path)) and not (r["_ex"] and (r["_ex"].match(p) or r["_ex"].match(path))):
            return r["id"]
    return None

def spot(p):
    with open(p) as f:
        for line in f:
            if '"Spotlight Store"' in line and STORE in line:
                yield json.loads(line)["Fields"]

new = {}
for F in spot(NEW):
    if F.get("item_id"): new[F["item_id"]] = F
old = {}
for F in spot(OLD):
    if F.get("item_id") and F.get("file_name") is not None: old[F["item_id"]] = F
print("data-volume rows: new", len(new), "baseline", len(old))

# anchors: full paths from the new run, plus each parent's dirname
anchor = {}
for i, F in new.items():
    p = F.get("reconstructed_path")
    if p:
        anchor[i] = p
        if F.get("parent_id"): anchor.setdefault(F["parent_id"], os.path.dirname(p))
parent = {i: (F.get("parent_id"), (F.get("file_name") or "").replace("\x16\x02", "")) for i, F in old.items()}
for i, F in new.items():
    parent.setdefault(i, (F.get("parent_id"), F.get("file_name") or ""))

def resolve(i):
    parts, cur = [], i
    for _ in range(300):
        if cur in anchor: return anchor[cur].rstrip("/") + ("/" + "/".join(reversed(parts)) if parts else "")
        if cur is None or (cur.lstrip("-").isdigit() and 0 <= int(cur) <= 2): return "/" + "/".join(reversed(parts))
        if cur not in parent: return None
        pid, name = parent[cur]
        if not name: return None
        parts.append(name); cur = pid
    return None

HOME = "/Users/priyanshu/"
ROOTS = ["Documents", "Downloads", "Desktop", "Music", "Movies", "Pictures"]
S1 = [r for r in sp_rules if r["id"].startswith("mac-sp-s1-")]
SCRIPT = re.compile(r"\.(sh|zsh|bash|py|rb|pl|js|ps1|command|applescript|scpt)$", re.I)

lost = [i for i in old if i not in new]
resolved = {i: resolve(i) for i in lost}
print("baseline rows absent from new run:", len(lost), "resolved paths:", sum(1 for v in resolved.values() if v))

by_rule = collections.Counter(); unexplained = collections.defaultdict(list); per_root_rule = collections.defaultdict(collections.Counter)
for i, p in resolved.items():
    if not p: continue
    rid = match(p, sp_rules)
    root = next((r for r in ROOTS if p.startswith(HOME + r + "/")), None)
    script = bool(SCRIPT.search(p)) and p.startswith(HOME) and not match(p, S1)
    if rid: by_rule[rid] += 1
    if root or script:
        key = root or "user-scripts"
        if rid: per_root_rule[key][rid] += 1
        else: unexplained[key].append(p)
print("\n== lost rows explained by S-rules (all locations):", sum(by_rule.values()))
for k, v in by_rule.most_common(): print(f"   {k}: {v}")
print("\n== user folders: lost rows, by rule")
for k in ROOTS + ["user-scripts"]:
    print(f"  {k}: rules={dict(per_root_rule[k])} unexplained={len(unexplained[k])}")
    for p in unexplained[k][:8]: print("      ?", p, "| exists now:", os.path.lexists(p.replace("/Users/", "/Users/", 1)))

# where_froms survival
wf_old = {i for i, F in old.items() if F.get("where_froms")}
wf_new = {i for i, F in new.items() if F.get("where_froms")}
print("\n== where_froms rows: baseline", len(wf_old), "new", len(wf_new), "lost:", sorted(wf_old - wf_new)[:20])
for i in sorted(wf_old - wf_new)[:20]: print("    ", resolved.get(i), "rule:", match(resolved.get(i) or "", sp_rules))

# path completeness
files = [F for F in new.values() if F.get("file_name") is not None]
comp = sum(1 for F in files if F.get("path_complete") == "True")
print(f"\n== path_complete: {comp}/{len(files)} = {comp/len(files):.1%}")
for want in ["/Users/priyanshu", "/Users/priyanshu/Downloads", "/Users/priyanshu/Documents", "/Users/priyanshu/Desktop"]:
    hit = sum(1 for F in new.values() if (F.get("reconstructed_path") or "").startswith(want + "/"))
    print(f"   rows under {want}/: {hit}")
fid = collections.Counter((F.get("path_fidelity") or "")[:70] for F in files if F.get("path_complete") != "True")
print("   incomplete reasons:", fid.most_common(5))

# unscoped rules on real Spotlight paths under user folders (kept rows + reconstructed lost rows)
allp = [F["reconstructed_path"] for F in new.values() if F.get("reconstructed_path")] + [p for p in resolved.values() if p]
un = collections.defaultdict(list)
for p in allp:
    if not p.startswith(HOME): continue
    rid = match(p, unscoped)
    if rid: un[rid].append(p)
print(f"\n== {len(unscoped)} unscoped rules, hits on real Spotlight paths under {HOME}:")
for k, v in sorted(un.items(), key=lambda kv: -len(kv[1])):
    print(f"   {k}: {len(v)}  e.g. {v[0]}")
    for p in v[1:4]: print("        ", p)

print("\n== UNRESOLVED lost rows")
un_lost = [i for i, p in resolved.items() if not p]
def top(i):
    cur, chain = i, []
    for _ in range(300):
        if cur not in parent: return cur, chain
        pid, name = parent[cur]; chain.append(name); cur = pid
    return cur, chain
tops = collections.Counter(); exts = collections.Counter(); owners = collections.Counter(); samp = collections.defaultdict(list)
for i in un_lost:
    t, chain = top(i)
    key = "/".join(reversed(chain[-3:]))
    tops[(t, key)] += 1
    owners[old[i].get("owner_uid")] += 1
    exts[os.path.splitext(old[i].get("file_name") or "")[1].lower()] += 1
print(" count", len(un_lost), "owners", owners.most_common(5))
print(" exts", exts.most_common(20))
for (t, k), n in tops.most_common(25): print(f"   {n:6d}  missing ancestor id {t} above  {k}")
wf = "120777549"
print("\n== lost where_froms row:", {k: str(v)[:150] for k, v in old[wf].items() if v})
t, chain = top(wf); print("   chain (leaf first):", chain, "-> missing ancestor", t)
