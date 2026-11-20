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

Five options are required and none has a default:

| Flag | Why it is required |
|---|---|
| `--module` / `--template` | Explicit scope. Nothing runs implicitly |
| `--target` | The volume or path being examined |
| `--output` | The only location ForenSight writes to |
| `--case-number` | Chain of custody. It names the folder the report lands in |
| `--license` | The gate. Fails closed |

Output lands in `/Volumes/EVIDENCE/reports/2026-CF-0042/`.

---

## 2.2 Understanding `--target`

**`--target` is not a folder to search.**

ForenSight is an artefact collector, not a file scanner. Each module reads its own evidence
locations:

| Module | What it reads |
|---|---|
| `crossplatform.contentextraction` | **Walks `--target`** — the main consumer |
| `crossplatform.carving` | Reads `--target` as a **raw surface** (image, device or file) |
| `crossplatform.filecategory` | Walks **catalog locations** (home, OS paths, removable) — *never* `--target` |
| `crossplatform.encryption` | Mounted volumes, plus triage layered on the File Category walk |
| `crossplatform.browser` | Browser profile roots at OS locations |
| Everything else | Fixed OS artefact locations and live system state |

Pointing `--target` at a folder of documents runs content extraction and the analysers that
read its output. It does not make File Category scan that folder.

---

## 2.3 Three common runs

### On-scene triage: fast, minimal footprint

```bash
triage scan --module all \
  --target / --output /Volumes/EVIDENCE \
  --case-number "2026-CF-0042" --license ./license.forensight
```

Live Triage reads metadata, headers and bounded samples. It takes minutes.

### On-scene with volatile capture

```bash
triage scan --module all \
  --target / --output /Volumes/EVIDENCE \
  --case-number "2026-CF-0042" --license ./license.forensight \
  --capture-ram --screenshot --encryption-file-triage
```

Adds memory capture, a desktop screenshot and encrypted-container triage. `--capture-ram` loads a
driver on Windows and a kernel module on Linux. The Scan Activity Log records the load, and the image is written only to
`--output` or external media, never the target.

### Lab examination: everything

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

A template is a request, not an override. It expands to the same module ids and flags that can be
typed by hand, and the result still passes the licence and host-OS gate. A template naming a module
that the licence does not cover, or one unsupported on this host, is skipped and recorded in the
Scan Activity Log. The run continues.

Resolution order: `<sidecar>/templates/triage_profile.json` (the USB override, searched first) →
the embedded catalog → the value as a literal path to a single-template JSON file.

---

## 2.5 After the scan

```
~/cases/2026-CF-0042/
├── report.html        ← open this
├── facts.json         the complete record (JSON Lines: one artefact per line)
└── footprint.json     the Scan Activity Log: every side effect
```

Read the Scan Activity Log as well as the report. It states what was skipped and why. A module that
returned nothing for lack of permission looks the same in the report as one that found nothing.
The Scan Activity Log separates the two.

### Re-running the same case

The new run nests under `2026-CF-0042/run-<UTC-timestamp>/` rather than overwriting. A repeat scan never overwrites a completed
exhibit, and the Scan Activity Log records the nesting.

---

## 2.6 Post-scan, without re-scanning

Both commands read the files a completed scan already wrote. Neither touches the target again.

```bash
# Filter collected artefacts by term
triage filter --facts ~/cases/2026-CF-0042/facts.json --term "hawala"

# Query a persisted content index (Lab, --export-index)
triage search --index ~/cases/2026-CF-0042/content-index.fts.db --query "ledger"
```
