# ForenSight — Documentation

**ForenSight** is a cross-platform digital-forensic triage tool for Windows, macOS and Linux. It
collects evidence from a target system read-only, correlates and scores it offline, and produces a
single self-contained HTML report that opens without a network connection.

> **Version:** see `Directory.Build.props` · **Platforms:** `win-x64`, `osx-arm64`, `osx-x64`, `linux-x64`
> **Runtime:** .NET 8, self-contained single-file publish — no runtime install on the target

---

## Documentation map

Written to the structure a technical product is normally documented in: task-oriented guides first,
reference material second, assurance material last.

### Getting started

| Document | Read it when |
|---|---|
| [01 — Installation](01-installation.md) | Preparing the tool medium for the first time |
| [02 — Quick start](02-quick-start.md) | Running a first scan |
| [03 — Concepts](03-concepts.md) | Artifacts, modules, findings and severity |

### Using the tool

| Document | Read it when |
|---|---|
| [04 — CLI reference](04-cli-reference.md) | You need the exact syntax of a command or flag |
| [05 — GUI guide](05-gui-guide.md) | Working through the desktop application |
| [06 — Reading the report](06-report-guide.md) | Interpreting output, including what it says it missed |
| [07 — Sidecar provisioning](07-sidecar-provisioning.md) | Setting up keyword lists, hashsets, YARA rules |

### Reference

| Document | Read it when |
|---|---|
| [08 — Architecture](08-architecture.md) | Extending the tool or reviewing its design |
| [09 — Licensing](09-licensing.md) | Issuing, binding or troubleshooting a licence |
| [10 — Troubleshooting](10-troubleshooting.md) | Something returned empty or refused to run |
| [11 — Glossary](11-glossary.md) | You hit an unfamiliar term |

### Assurance

| Document | Read it when |
|---|---|
| [12 — Forensic soundness](12-forensic-soundness.md) | Preparing to testify, or evaluating the tool for adoption |
| [13 — Validation and testing](13-validation-and-testing.md) | Validating ForenSight for a specific environment |
| [14 — Release packaging](14-release-packaging.md) | Cutting a release — what must be in the bundle, per OS |
| [15 — Bundling Tesseract](15-bundling-tesseract.md) | Preparing a USB stick — provisioning the OCR binary per OS/arch |
| [16 — The signing station](16-signing-station.md) | **Vendor only** — running the offline machine that mints customer licences |

### Feature catalogue

| Document | Covers |
|---|---|
| [Live Triage features](../FEATURES-LIVE-TRIAGE.md) | Every module and sub-module in the default mode |
| [Lab Mode features](../FEATURES-LAB-MODE.md) | Everything `--lab` adds |

---

## What ForenSight is for

An investigator arrives at a scene with a running computer and a warrant. Within minutes they need
to know:

- **Is this disk encrypted, and is it unlocked right now?** — because that decides whether the
  machine can be powered off
- **What kind of machine is this?** — Tor, wallets, torrent clients, VPNs, encryption tools
- **Who used it, and what did they do?** — accounts, logons, browser history, executed programs
- **Is anything running that should not be?** — processes, connections, persistence

ForenSight answers those on-scene in **Live Triage** mode, then answers *"what is actually in it"*
later in **Lab Mode** — deep document parsing, OCR, carving, full timelines.

## What ForenSight is not

- **Not an imaging tool.** It does not acquire disk images. Use it alongside one.
- **Not a full suite.** It is a triage tool: it generates leads for a full examination, it does not
  replace one.
- **Not a malware sandbox.** It matches hashes and YARA rules; it does not execute or analyse
  behaviour.
- **Not a decryption tool.** It detects encryption and records its state. It never attempts a
  password and never decrypts.

---

## The four guarantees

Every module upholds these. A violation is a bug regardless of what a feature request asks for.

**1. Read-only, always.** ForenSight never creates, modifies or deletes anything on the target. It
does not cache to the target disk. It writes no application logs, crash dumps or telemetry.

**2. No timestamp mutation.** Accessing an artifact must not change its `atime`, `mtime` or `ctime`.
Raw volume and sector reads are preferred over standard file APIs wherever feasible.

**3. Offline-first.** Licensing, report generation and every module work with zero network
connectivity. No CDN, no web fonts, no external request anywhere in the shipped product. The one
exception is `--external-ip`, which is opt-in, off by default, and recorded in the Scan Activity Log
both when used **and when deliberately not used**.

**4. Honest disclosure of side effects.** Where zero-footprint is not achievable — loading a memory
acquisition driver, mounting a snapshot, the Windows prefetch entry created merely by running the
executable — it is documented in the report rather than hidden. **The Scan Activity Log (`footprint.json`) is a deliverable,
not a debug artifact.**

---

## Output

Each scan writes into `<--output>/<case-number>/`:

| File | What it is |
|---|---|
| `report.html` | The exhibit. Self-contained; opens offline in any browser |
| `facts.json` | **The complete record** — never truncated, never capped. JSON Lines: one artifact per line, so `wc -l` is the artifact count and `grep`/`jq -c` stream it |
| `footprint.json` | Every side effect the run caused, including capabilities it did not use (the Scan Activity Log) |
| `carved/` | Carved file bodies, if `--carve-unallocated` or `--carve-whole-disk` |
| `content-index.fts.db` | Encrypted searchable index, if `--export-index` |
| `*.png` | Desktop screenshot, if `--screenshot` |
| Memory image | If `--capture-ram` — written here or to external media, never the target |

`report.html` prints as a **summary** by default; a full-record print of a real scan runs to roughly
1,700 pages. The summary therefore cites the complete record by artifact count and SHA-256 — hashed
**after** the write, from the bytes actually on disk — so a reviewer can verify the exhibit refers to
a file that genuinely exists.

---

## Support

| Need | Where |
|---|---|
| A module returned nothing | [Troubleshooting](10-troubleshooting.md) — start here; empty can be correct |
| A design decision's rationale | `docs/gateways/` — every module has an approved design review |
| Non-negotiable constraints | `CLAUDE.md` and `Planning.md` §3–4 |
| Design tokens | `UI.md` — the locked design system |
