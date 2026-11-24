# Report AMENDMENT: Alternate Views (Table ⇄ View toggle)

> **Status:** ✅ **APPROVED 2026-11-05 by the operator — all 16 views, Gallery dropped.**
> Amends the report front-end (`src/report-template`). Presentation only: no collector, analyzer,
> fact schema or output-file change. Mockup: `docs/mockups/alt-views.html`.
>
> **Inherits, does not re-argue:** offline-only report (no CDN, no tiles, no network), UI.md tokens,
> blur on static chrome only, HTML-escaping of every target-controlled string, print fallback.

## 1. The question

Every sub-artifact renders as a table. Tables are the evidentiary record, but some evidence reads
naturally in another shape: a chat as a conversation, persistence by when it fires, processes as a
tree. Should the report offer a second view, and how?

## 2. How others do it

- **Magnet AXIOM / AXIOM Examine** — the closest analog: one dataset, switchable views (Column,
  Row, Conversation, Timeline, Media, World map). Conversation view is the standard way chats are read.
- **Cellebrite Physical Analyzer, Oxygen Forensic Detective** — chat bubbles, call lists, contact
  cards, app grouping by category.
- **Magnet OUTRIDER** — on-scene triage; flat result lists, no alternate views. ForenSight's report
  is read later at HQ too, so it sits between OUTRIDER and AXIOM here.
- **Open source (KAPE + Timeline Explorer, Velociraptor notebooks)** — table only.

## 3. Options

- **A. Separate pages per view** — duplicates navigation and filters; two sources of truth.
- **B. Toggle in the sub-artifact header (Recommended, approved)** — `Table | <View>`; same rows
  after global filters, same record drawer. Table is the default and always available.
- **C. Replace tables with views** — rejected: the table is the evidentiary record.

## 4. Locked rules

1. Table stays the default; the view is a lens over the identical row set.
2. Clicking an item opens the existing record-detail drawer — no second detail renderer.
3. One registry maps sub-artifact name(s) → renderer; each view lives in its own file.
4. Views virtualise at scale (343 k WhatsApp rows on the reference phone).
5. All field values go through the existing escape helper — message bodies and paths are attacker input.
6. Print falls back to the table (or a flattened view), never to a blank page.
7. No view invents data: anything shown is derived from fields already in `facts.json`.

## 5. Approved views

Chat · Recents · Person card · Group roster · Reader · Browser sessions · Day timeline · File
explorer · Terminal replay · Device shelf · Process tree · Connection map · Startup board ·
Calendar heatmap · Hits in context · App shelf. **Gallery dropped** — the report carries photo
records, not images, so a gallery would be placeholder tiles. Sub-artifact mapping: mockup §3.
