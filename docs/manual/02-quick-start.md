# 2 — Quick start

---

## 2.1 The minimum command

```bash
triage scan \
  --module all \
  --target / \
  --output /Volumes/EVIDENCE/reports \
  --case-number "2026-CF-0042" \
  --license ./license.forensight
```

Four things are required and there is no default for any of them:

| Flag | Why it is required |
|---|---|
| `--module` / `--template` | Explicit scope. Nothing runs implicitly |
| `--target` | The volume or path being examined |
| `--output` | The only location the tool may write to |
| `--case-number` | Chain of custody. It names the folder the report lands in |
| `--license` | The gate. Fails closed |

Output lands in `/Volumes/EVIDENCE/reports/2026-CF-0042/`.

---

## 2.2 Understanding `--target`

**This is the single most common misunderstanding, so it is worth being blunt: `--target` is not a
folder to search.**

ForenSight is an artefact collector, not a file scanner. Each module knows where its own evidence
lives:

| Module | What it reads |
|---|---|
| `crossplatform.contentextraction` | **Walks `--target`** — the main consumer |
| `crossplatform.carving` | Reads `--target` as a **raw surface** (image, device or file) |
| `crossplatform.filecategory` | Walks **catalog locations** (home, OS paths, removable) — *never* `--target` |
| `crossplatform.encryption` | Mounted volumes, plus triage layered on the File Category walk |
| `crossplatform.browser` | Browser profile roots at OS locations |
| Everything else | Fixed OS artefact locations and live system state |

So pointing `--target` at a folder of documents exercises content extraction and the analyzers that
feed on it. It does **not** make File Category scan that folder.

---

## 2.3 Three common runs

### On-scene triage — fast, minimal footprint

```bash
triage scan --module all \
  --target / --output /Volumes/EVIDENCE \
  --case-number "2026-CF-0042" --license ./license.forensight
```

Live Triage. Metadata, headers, bounded samples. Minutes.

### On-scene with volatile capture

```bash
triage scan --module all \
  --target / --output /Volumes/EVIDENCE \
  --case-number "2026-CF-0042" --license ./license.forensight \
  --capture-ram --screenshot --encryption-file-triage
```

Adds memory capture, a desktop screenshot and encrypted-container triage. **`--capture-ram` loads a
driver on Windows and a kernel module on Linux** — fully disclosed, and the image is written only to
`--output` or external media, never the target.

### Lab examination — everything

```bash
triage scan --module all --lab \
  --target /Volumes/EVIDENCE/image.dd --output ~/cases \
  --case-number "2026-CF-0042" --license ./license.forensight \
  --content-extraction --encryption-file-triage \
  --carve-unallocated \
  --export-index --index-passphrase "<passphrase>"
```

Full document parsing, OCR, free-space carving and an encrypted searchable index. Swap
`--carve-unallocated` for `--carve-whole-disk` to carve allocated space too.

---

## 2.4 Using a template instead of `-m`

```bash
triage scan --template quick-triage \
  --target / --output ~/cases \
  --case-number "2026-CF-0042" --license ./license.forensight
```

Built-in templates: `quick-triage`, `full-forensic-sweep`, `usb-device-focus`.

A template is a **request**, not an override. It expands to the same module ids and flags you could
type by hand, and the result still passes the licence and host-OS gate. A template naming a module
you are not entitled to, or one unsupported on this host, is **skipped and disclosed** — never a
hard failure of the whole run.

Resolution order: `<sidecar>/templates/triage_profile.json` (your USB override, searched first) →
the embedded catalog → the value as a literal path to a single-template JSON file.

---

## 2.5 After the scan

```
~/cases/2026-CF-0042/
├── report.html        ← open this
├── facts.json         the complete record (JSON Lines: one fact per line)
└── footprint.json     every side effect
```

**Read the footprint log, not just the report.** It states what was skipped and why — a module that
returned nothing because it lacked permission looks identical, in the report, to one that returned
nothing because there was nothing there. The footprint is what distinguishes them.

### Re-running the same case

The new run nests under `2026-CF-0042/run-<UTC-timestamp>/` rather than overwriting. A completed
exhibit is never destroyed by a repeat scan, and the nesting is recorded in the footprint.

---

## 2.6 Post-scan, without re-scanning

Both commands read the files a completed scan already wrote. Neither touches the target again.

```bash
# Filter collected facts by term
triage filter --facts ~/cases/2026-CF-0042/facts.json --term "hawala"

# Query a persisted content index (Lab, --export-index)
triage search --index ~/cases/2026-CF-0042/content-index.fts.db --query "ledger"
```
