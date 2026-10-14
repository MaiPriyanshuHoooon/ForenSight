# Handoff: correlation dashboard design round (2026-10-14)

**Read this first in the next chat.** It records where the five-variant design exploration stands and how to continue it.

## Where things are

- **Branch:** `demo/correlation-viz`. This is a separate worktree; `main` was never touched.
- **Session folder:** the worktree lived in the session scratchpad (`…/scratchpad/demo-wt`), and that path is session-scoped. In a new chat, check out the branch:

  ```
  git worktree add <dir> demo/correlation-viz
  ```

  or open `demos/correlation-dashboard/` on the branch directly.
- **What the folder holds:**
  - `index.html`: v1 demo (single page, small static Cytoscape graph). Superseded.
  - `DESIGN-BRIEF.md`: the shared brief all five designers worked from (research digest, hard constraints, process).
  - `shared/case-data.js`: the one fictional case every variant inlines (`window.CASE`). Each lead has `short`; each evidence line has `join: record|value`.
  - `v2-<slug>/CONCEPT.md` plus `v2-<slug>/index.html`, one folder per variant.

## Decisions already made by Priyanshu

- **Kept:**
  - the correlation graph, live and moving (VirusTotal-style)
  - the storyline
  - the lead cards (correlated summary)
  - the old dashboard as a "Collection summary"
- **Removed:** MITRE ATT&CK, entirely. The 7 triage groups replace it (named after the artefact).
- **Deferred:** the LLM/chat layer, to a separate MVP.
- **Graph engine:** force-graph 1.51.4 (the engine VirusTotal Graph uses).

## Priyanshu's first-look verdict on all five (2026-10-14), the input for the judging round

All five feel **too cluttered**:
- too much text
- nothing clear at a glance
- it reads like you need a one-hour lecture to understand the UI

Elements sit too close together. Scrolling the page is not smooth:
- the graph captures the wheel and zooms instead of the page scrolling
- the timeline gets in the way

**Next chat task:** judge every variant and produce a list of what should be better. Then iterate.

## The five variants

| Slug | Look | Strategy, and the question its main view answers | Built by |
|---|---|---|---|
| canvas | Minimal | Full-width live graph is the hero. *What is connected to X?* | designer agent |
| workstation | Informative | Three panes, plus a lead × source evidence matrix. *How strong is the evidence?* | designer agent |
| briefing | Natural | Scroll-driven case briefing. *What happened, and when?* | designer agent (polish unfinished) |
| provenance | Fancy | Left-to-right flow: module → record → entity → lead. *How did it get here?* | orchestrator, after the agent limit hit |
| dossier | Cinematic | Account-centred dossier. *Who did what?* | designer agent (polish unfinished) |

**Known open defects:**
- briefing: the overview graph is clipped at its edges and the centre labels overlap.
- dossier: the graph is cramped.
- provenance: the flow scrolls inside its own pane, and the storyline has no range brush yet.
- canvas and workstation: minor label collisions.

## How to relaunch the designers

The designer agents were session-bound, so a new chat cannot resume them. Relaunch them with this prompt:

> You are the `<slug>` designer. Read `DESIGN-BRIEF.md`, `v2-<slug>/CONCEPT.md` and `shared/case-data.js`, then the current `v2-<slug>/index.html`. Apply this feedback: … Write only inside `v2-<slug>/`.

The judging list from the next chat becomes the "…".

**Screenshot check:** use the headless shell at `~/Library/Caches/ms-playwright/chromium_headless_shell-1228/…/chrome-headless-shell`, with these flags:

```
--blink-settings=preferredColorScheme=0   (dark; 1 = light)
--window-size=1440,800
--virtual-time-budget=8000
--screenshot=…
```

## Constraint noted

On 2026-10-13 the subagents hit Anthropic's weekly usage limit (resets at 9:30am IST). Round 3 polish never ran.
