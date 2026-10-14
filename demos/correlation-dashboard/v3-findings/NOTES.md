# v3-findings: decisions from the 2026-10-15 judging round

Open `index.html` directly. It loads fonts and the logo from `src/report-template`, and force-graph from jsdelivr (demo only; a real build vendors it).

## Kept
- **Base:** the provenance (fancy) version. The flow runs module → record → what it connects, joined by wires.
- **Findings are the leads.** Each one is named in plain words, e.g. "Possible malware dropper", never a rule code.
- **Flow first, with a Graph tab.** Both tabs share the selected finding.
- **The selected chain:** it glows blue, and small `>` chevrons flow along it continuously. The chevrons stay between the circles and never draw over them.
- **The finding card:** a title, then 3–5 short evidence lines, each with its source record.
- **The storyline:** it sits below the fold, with one solid line per finding, and clicking a line selects that finding.
- **The real app chrome:** a 264px sidebar, a 100px navbar and 32px padding.
- **The graph:**
  - Dragged nodes stay where they are dropped.
  - Each finding has its own spoke out from raj.
  - Wheel zoom is off, so the page scrolls; zoom uses the + and − buttons.

## Removed
- **Coloured background areas** behind groups, including on the selected finding.
- **Machine posture** and the collection summary. The summary may move elsewhere later.
- **Faded mini-chains** of the other findings, drawn inside the flow.
- **The "not a normal app" chips.**
- **Clicks that scroll the page** to show something.
