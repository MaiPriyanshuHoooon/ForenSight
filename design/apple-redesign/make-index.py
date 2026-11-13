#!/usr/bin/env python3
"""Regenerates index.html by scanning top/*.html and artifacts/*.html. Run: python3 design/apple-redesign/make-index.py"""
import os, re, html
root = os.path.dirname(os.path.abspath(__file__))
VAR = ("-error", "-why", "-hover", "-drawer", "-fde", "-filtered", "-chapter", "-open", "-expanded", "-variant")
def scan(d):
    out = []
    p = os.path.join(root, d)
    if not os.path.isdir(p): return out
    for f in sorted(os.listdir(p)):
        if not f.endswith(".html"): continue
        t = open(os.path.join(p, f), encoding="utf-8").read(4000)
        m = re.search(r"<title>(.*?)</title>", t, re.S)
        title = re.sub(r"\s*-\s*ForenSight\s*$", "", m.group(1).strip()) if m else f[:-5]
        out.append((f, title, f[:-5].endswith(VAR)))
    return out
def block(name, d, blurb):
    items = scan(d)
    if not items: return ""
    ORD = ['dashboard', 'correlation', 'story', 'machine-summary']
    if d == 'top': items.sort(key=lambda i: ORD.index(i[0][:-5]) if i[0][:-5] in ORD else 99)
    mains = [i for i in items if not i[2]]; vars_ = [i for i in items if i[2]]
    rows = ""
    for f, t, _ in mains:
        base = f[:-5]
        vs = [v for v in vars_ if v[0].startswith(base + "-")]
        chips = "".join(f'<a class="chip" href="{d}/{v[0]}">{html.escape(v[0][len(base)+1:-5])}</a>' for v in vs)
        rows += f'<div class="tile"><a class="tl" href="{d}/{f}"><span class="tn">{html.escape(t)}</span><span class="tf">{d}/{f}</span></a><div class="vs">{chips}</div></div>'
    loose = "".join(f'<a class="chip" href="{d}/{v[0]}">{html.escape(v[0][:-5])}</a>' for v in vars_ if not any(v[0].startswith(m[0][:-5] + "-") for m in mains))
    return f'<section><h2>{name}</h2><p class="lead">{blurb}</p><div class="tiles">{rows}</div>{("<div class=vs>"+loose+"</div>") if loose else ""}</section>'
page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ForenSight report redesign</title><link rel="stylesheet" href="foundation.css">
<style>.wrap{{max-width:980px;margin:0 auto;padding:64px 32px 96px;position:relative;z-index:1}}h1{{margin:0 0 8px;font-size:var(--fs-title1);letter-spacing:var(--tr-title1)}}.lead{{color:var(--label-2);margin:0 0 20px}}section{{margin-top:48px}}h2{{font-size:var(--fs-title3);letter-spacing:var(--tr-title3);margin:0 0 4px}}
.tiles{{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}}.tile{{padding:20px;border-radius:var(--r-card);background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.028));box-shadow:0 0 0 1px var(--hairline) inset}}.tl{{display:block}}.tn{{display:block;font-size:var(--fs-headline);font-weight:620}}.tf{{display:block;color:var(--label-3);font-size:var(--fs-footnote);font-family:var(--font-mono);margin-top:2px}}.tl:hover .tn{{color:var(--tint-strong)}}.vs{{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}}</style></head>
<body><div class="wrap"><h1>ForenSight report, redesign mockups</h1><p class="lead">Open any screen; they are interactive. States such as an open drawer have their own link. All offline, no network.</p>
{block("Top screens","top","Dashboard, Correlation, Story, Machine summary.")}<section><h2>Colour themes</h2><p class="lead">Twelve themes side by side. Every screen also has a theme dropdown in its toolbar.</p><div class="tiles"><div class="tile"><a class="tl" href="themes.html"><span class="tn">Theme gallery</span><span class="tf">themes.html</span></a></div></div></section>{block("Desktop app (GUI)","gui","The Avalonia app, redesigned in ForenSight Blue: case, scope, modules, live scan, report, licence, settings.")}{block("Artifact pages","artifacts","One page per artifact family, grouped in the app by investigator intent.")}
<p class="t-footnote c-3" style="margin-top:56px">Regenerate this list after adding pages: python3 design/apple-redesign/make-index.py</p></div></body></html>'''
open(os.path.join(root, "index.html"), "w", encoding="utf-8").write(page)
print("index.html written")
