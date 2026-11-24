# Course style guide (for chapter writers)

The reader is the person who built ForenSight with AI agents. He is a developer who wants to
**understand, from first principles, everything this project taught** — well enough to rebuild it,
defend its decisions in an interview, and do better next time. Write for him: clear, direct,
second person ("you"), no marketing, no filler. Assume he knows basic programming, and nothing else.
Explain every technical term the first time it appears.

## Every chapter has exactly these parts, in this order

1. **Title + one-paragraph "why this chapter matters"** — tie it to a real moment in this project.
2. **Learning goals** — 4-8 bullets: "after this chapter you can …".
3. **Prerequisites** — links to earlier chapters.
4. **Theory, basic → advanced** — build the concept from zero. Use small diagrams (ASCII or Mermaid
   fenced blocks) where a picture helps. Go deep: the advanced sections should be genuinely advanced.
5. **In ForenSight: the practical story** — what problem we actually hit, what we measured, what we
   decided and why. Use REAL numbers from the repo's docs (handoffs, *-VM-PROGRESS.md,
   CROSS-OS-PARITY-CHECKLIST.md, PLAN-*.md, decisions/). Quote them; don't invent.
6. **In the code** — real excerpts from this repo with `path/to/File.cs:line` references. Explain the
   code line by line where it matters. Keep excerpts short (5-40 lines). Verify every path/line exists.
7. **Terms** — a table: Term | Plain-English meaning | Where it shows up in ForenSight.
8. **What we could have done differently** — honest alternatives, trade-offs, and what you'd pick next
   time. Include industry comparisons (e.g. KAPE, Velociraptor, Magnet OUTRIDER, EZ tools) where relevant.
9. **Common mistakes & how we caught them** — real bugs from this project (git log, handoffs, reviews).
10. **Self-check** — 8-15 questions from easy to hard, with short answers in a collapsed
    `<details><summary>Answer</summary>…</details>` block.
11. **Hands-on exercises** — 3-6 things to try in this repo or on a VM (read-only, never on evidence).
12. **Further reading** — 5-12 high-quality external links you actually looked up (official docs,
    specs, well-known papers/books/talks). One line each saying why it's worth reading.

## Rules

- Markdown only, GitHub-flavoured. One chapter per file, `NN-kebab-title.md`.
- Depth over breadth, but each chapter should stand alone. Target 4,000-9,000 words per chapter.
- Accuracy is non-negotiable: check claims against the code and docs; for external facts, research
  on the web and cite. If unsure, say so.
- Never paste secrets: nothing from `dev-provisioning.json`, `production-anchors/`, licence files or keys.
- Cross-link other chapters by filename (e.g. `[Chapter 9](09-performance-engineering.md)`).
- Do not modify any file outside `docs/course/`.
