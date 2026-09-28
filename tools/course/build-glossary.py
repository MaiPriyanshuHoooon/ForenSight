import re,glob,os
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "course"))
terms={}
for f in sorted(glob.glob("[0-1][0-9]-*.md")):
    lines=open(f).read().splitlines(); inside=False
    for l in lines:
        if re.match(r"^#{1,4} .*\bTerms\b",l): inside=True; continue
        if inside and re.match(r"^#{1,4} ",l): inside=False
        if inside and l.startswith("|") and not re.match(r"^\|\s*-",l):
            cells=[c.strip() for c in l.strip().strip("|").split("|")]
            if len(cells)<2 or cells[0].lower() in ("term","**term**"): continue
            t=cells[0].strip("* "); m=cells[1]
            key=re.sub(r"[`*]","",t).lower()
            e=terms.setdefault(key,{"t":t,"m":m,"ch":[]})
            if len(m)>len(e["m"]): e["m"]=m
            e["ch"].append(f[:2])
out=["# Glossary","","Every technical term from the course, A to Z. The chapter numbers link to where it is explained in depth.",""]
cur=None
for k in sorted(terms, key=lambda k: re.sub(r"[^a-z0-9]","",k) or k):
    first=(re.sub(r"[^a-z0-9]","",k)[:1] or "#").upper()
    if first.isdigit(): first="0-9"
    if first!=cur:
        cur=first; out+=["",f"## {cur}","","| Term | Meaning | Chapters |","|---|---|---|"]
    e=terms[k]; chs=", ".join(f"[{c}]({[g for g in glob.glob(c+'-*.md')][0]})" for c in sorted(set(e["ch"])))
    out.append(f"| {e['t']} | {e['m']} | {chs} |")
open("99-glossary.md","w").write("\n".join(out)+"\n")
print(len(terms),"terms from",len(glob.glob("[0-1][0-9]-*.md")),"chapters")
