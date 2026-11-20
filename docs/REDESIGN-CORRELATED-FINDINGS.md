# Correlated Findings redesign — proposal (round 1, 2026-11-20)

Follows `docs/REPORT-REDESIGN-PRINCIPLES.md` §3. Seen on the Mac, Linux and Windows sample reports reinjected with today's template (`/Volumes/exFAT/ForenSight-runs/wording-check/cor-r1/`, screenshots in `shots/`). Status: **awaiting operator approval.**

## 1. Change table

### Page head and counts
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 1 | Lead line | "31 correlated findings. Select one to see its steps." | Delete. Replace with stat cards: **Correlated Findings 31 · High 8 · Medium 23 · Rules Checked 47 · Not Checked 13**. Severity cards filter the list; Rules Checked / Not Checked open the rules panel at that section. | 4, 11, 13 |
| 2 | Footline | "Checks: 47 rules · 19 found · 15 no match · 13 not evaluable · 587 unlinked artefacts" | Delete; moved into the cards (#1) and the rules panel (#30). | 11 |
| 3 | Count mismatch | Sidebar 32, page 31, rules panel "Correlated findings 30" | One count everywhere; trace and fix. | 17 |
| 4 | "Showing 31 of 31, most severe first" | Always shown | Show only while a filter is on: "Showing 8 of 31". | 4 |

### Group cards
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 5 | Group "Flagged File Matches" | Engine word "flagged" | **Hash and Keyword Matches** (the Dashboard area name) | 3 |
| 6 | Group "Deleted or Cleared Items" | Also holds Tor, VPN, wallet posture | **Anti-Forensics and Concealment** | 3 |
| 7 | Group subtitle | "11 findings, 3 High or Critical" | "11 findings · 3 High" (exact tiers, no "or") | 1 |

### Finding row
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 8 | Title, chain rule | "Linked activity: svchost-update.exe — set to start automatically → ran" | **"Program Set to Start and Run — svchost-update.exe"** | 1, 3 |
| 9 | Title, match rules | "Flagged file arrived from outside: /Users/…/ForenSight Feature List - Updated.docx" | **"Keyword Match in Downloaded File — ForenSight Feature List - Updated.docx"**; the second line names the match: *Matched keyword 'Encrypted Container' on list financial-crime-terms*. Hash and YARA the same way. Never a bare "flagged". | 1, handoff §0.1 item 4 |
| 10 | Title, posture rule | "Concealment signals across this machine (6)" | **"Anonymity and Anti-Forensic Tools — Tor (bridges), BleachBit, VPN profiles, crypto wallet, +2"** with every object listed on the second line | 1, 15 |
| 11 | Title style | "Account abuse: p2-admin" | "Account Abuse — p2-admin" (Title Case rule name, dash, object) — same as the Dashboard | 2 |
| 12 | Long titles | Cut with "…" | Leaf name in the title, full path on the second line; wrap, never cut | 5 |
| 13 | Step chain line | "File seen (file-system record) → File seen (file-system record) → File seen … → +10 more" | Collapse repeats: "File seen ×3 → Arrived → Ran ×4 → Set to start"; show it all, wrapped | 5, 12 |
| 14 | Severity | Colour dot only | Severity word pill (Low/Medium/High/Critical) | 8 |
| 15 | Account column | "not recorded"; "localsystem, p2-ad…" | "Not recorded"; every account, wrapped, deduped case-insensitively | 5 |
| 16 | Time | "No time" | "No time recorded" (one pattern) | — |
| 17 | Duplicate rows | Linux: the same "settlement-instructions.eml in a cloud-sync folder" twice | Merge identical object + rule + account into one row; find the engine cause | 14 |

### Expanded finding (in place under its row)
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 18 | "Open Details" button + separate sheet | The sheet repeats the steps the strip shows | **Merge**: the expanded panel shows the Steps list (the readable sheet content) beside/under the flow strip. Delete the button and the sheet; print uses the same list. | 7 |
| 19 | Flow Strip / Graph toggle | A second view of the same 2–13 nodes | Delete the Graph view; keep the strip | alt-view rule |
| 20 | Strip on long findings | 13 steps scaled to ~6 px text | Never scale below 100 %; the strip pans horizontally | 10 |
| 21 | Connector labels | "named in the artefact" cut to "amed in the artef"; "next step" | Name the shared value: "same file: p5tool", "same account: p2-admin"; wrap to two lines; posture findings draw no connectors (nothing links them) | 1, 5 |
| 22 | Linked-item labels | "curl -s -o /home/priyanshu/Downloads/p…" | Two-line wrap, then full value in the hover | 5 |
| 23 | Step hover | Source "windows.eventlogs.lab › Service Installs"; "Correlated finding" row repeats the title; Link row wraps | Module display name; drop the repeated row; wide one-line card | 6, 16 |
| 24 | Reading line + "Esc closes this panel." | Description and control hint | Delete both | 4 |

### Steps list (now inside the panel)
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 25 | Time line | "2026-09-09 01:44:57 UTC, 2026-09-09 07:14:57 +05:30. Account: priyanshu" | One time in the zone the header toggle selects; Account as its own field | 4 |
| 26 | "2 of 3 steps (1 optional)" | Rule mechanics | "2 of 3 steps found" | 4 |
| 27 | Match step | "Flagged file" + chip "Keyword Hit (Medium)" | "Keyword Match — 'Encrypted Container', list financial-crime-terms" (from the cited artefact's `matched_value` / `list_name`) | handoff item 4 |
| 28 | Merged step | "p2-admin (6 artefacts merged)" | "6 failed sign-ins", clickable, opens those 6 artefacts | 13 |
| 29 | Per-step "Link: same account", "Account: Priyanshu" | Repeated on every step | Link names the value ("same account: p2-admin"); Account only when it differs from the finding's | 1, 4 |
| 30 | Step source link | Opens the artefact drawer *replacing* the sheet, no way back | Opens the artefact with a Back button to the finding | 9 |
| 31 | Other Explanations | "Received from a colleague or vendor in good faith." etc. | **Delete** (caveat) — screen and print | 4 |
| 32 | Cited by N artefacts | Repeats the step source links | Delete | 4 |
| 33 | Footer | "COR-FLAGIN-01 Flagged file arrived from outside · Investigative lead · not an evaluative opinion" | "Rule COR-FLAGIN-01"; caveat label dropped from display (kept in data) | 4 |
| 34 | Buttons | Open in Search · Show in Timeline · Open Keyword Hit | **Show in Timeline** only (lands on the finding); the others repeat the step links | 7 |

### Rules panel (from the cards)
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 35 | Header fields | Artefacts observed, Dated artefacts counted, Latest dated artefact | Delete (engine mechanics) | 4 |
| 36 | Rule rows | "Account abuse · 1 found · evaluated, 1 found; a clear by SYSTEM…" (paragraphs, "B2c", "--target", "sidecar", "owner_command") | Three sections: **Matched** (rule name, count that lands on its findings) · **No Match** · **Not Checked** (one-line reason). Limitation prose deleted from display; C# status strings shortened to match. | 4, 13, writing §1 |
| 37 | Unlinked artefacts list | Title from the engine, rows "step · item · sub-artifact" | "Single Signals (587)" opened from its card; rows show the object first | 8 |

### All-in-one graph
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 38 | "Show All in One Graph" | Unlabelled hairball; control-hint subtitle | **Delete** (answers no officer question that the grouped list does not) | alt-view rule |

### Shared artefact drawer (fix the class on every screen)
| # | Element | Now | Change | Rule |
|---|---|---|---|---|
| 39 | Classification chip | "SystemContextMetric", "ThreatAnomaly" | Delete | writing §1 |
| 40 | "Finding Refs" field | "COR-CHAIN-01#873c7655,…" | Hidden (Cited By already shows the findings) | 6 |
| 41 | "Original value: crossplatform.contentextraction" | Module id under Source Module | Delete the id line | 6 |
| 42 | Raw values | Field "text_content", Match Type "keyword" | "Document Text", "Keyword" | writing §1 |

## 2. C# vocabulary to match (analyser agent, after approval)
- `CorrelationEngine.cs:2189` titles: "Linked activity: …" → "<Rule Name> — <object>"; rule names Title Case; "Flagged file …" rules renamed to Keyword/Hash/YARA Match wording.
- Rule status strings (#36): one short result plus a one-line not-checked reason; developer references removed.
- Link labels (#21): carry the shared value.
- Machine-read markers (`not evaluable`, `did not run`, `0 rows`, `not applicable`) stay byte-identical.

## 3. Open questions
1. **Other Explanations (#31):** delete everywhere, including the print exhibit? They are the only counter-hypothesis text in the report.
2. **Merge the details sheet into the expanded panel (#18)?** Alternative: keep the sheet, delete only its repeats.
3. **Delete both graph views (#19, #38)?**
4. **Group names (#5, #6):** reuse the Dashboard area names, or keep the current group titles?
