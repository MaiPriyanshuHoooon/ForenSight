# ForenSight documentation

The single index to every document. Start with the group that matches the reader.

**ForenSight** is a cross-platform digital-forensic triage tool for Windows, macOS and Linux. It collects evidence read-only, correlates and scores it offline, and produces one self-contained HTML report. What it is for, and what it is not, is in [3 — Concepts](manual/03-concepts.md#38-what-forensight-is-for-and-what-it-is-not).

## Where everything is

```
docs/
├── README.md                 this index
├── RELEASE-CHECKLIST.md      everything to do, decide or confirm before a customer release
│
├── manual/                   the product manual, 23 chapters in reading order
│   │  Using the tool
│   ├── 01-installation.md            preparing the USB tool medium
│   ├── 02-quick-start.md             a first scan, and the files a scan writes
│   ├── 03-concepts.md                artifacts, modules, findings, severity, Live vs Lab, what the tool is not
│   ├── 04-cli-reference.md           every command and flag
│   ├── 05-gui-guide.md               the desktop application, screen by screen
│   ├── 06-report-guide.md            reading the HTML report, screen by screen
│   ├── 07-sidecar-provisioning.md    keywords, hash sets, YARA rules, indicators, HQ rule packs
│   ├── 08-troubleshooting.md         empty or refused modules, and what to check
│   │  What the tool does
│   ├── 09-feature-list.md            the customer-facing feature list and its stated limits
│   ├── 10-module-reference.md        every module per OS: what it reads, how it decides, Live and Lab tiers
│   ├── 11-findings-and-severity.md   why a finding is Low, Medium, High or Critical
│   ├── 12-data-formats.md            the report data contract and the shared field vocabulary
│   │  How it is built and shipped
│   ├── 13-architecture.md            pipeline, registry, parallel scan, content identity, hashing
│   ├── 14-forensic-soundness.md      read-only guarantees, footprint disclosure, testimony support
│   ├── 15-validation-and-testing.md  test suite and the real-host verification gate
│   ├── 16-licensing.md               USB-bound licences: issuing, binding, troubleshooting
│   ├── 17-release-packaging.md       what each per-OS bundle contains
│   ├── 18-bundling-tesseract.md      building the OCR program per OS and architecture
│   ├── 19-signing-station.md         vendor only: the offline machine that mints licences
│   ├── 20-trust-anchor-ceremony.md   vendor only: generating the production signing keys
│   │  Reference
│   ├── 21-glossary.md                every term used in the product
│   ├── 22-open-source-compliance.md  every third-party component, its licence and the release procedure
│   └── 23-writing-and-design-standard.md  how every user-facing word and report screen is written
│
├── internal/                 not for customers
│   └── FEATURE-LIST-EVIDENCE.md      the code and real-host proof behind every feature-list line
│
├── decisions/                one design record per module or feature, approved and declined (list below)
├── product/                  customer PDFs: User Guide, Technical Specifications, Brochure
├── presentation/             demo Q&A, technical question bank, presenter guide (HTML), phone-triage PDFs
├── course/                   a chapter-by-chapter course that teaches the project from the ground up
└── dist/                     the READMEs the release workflow packages into every bundle (do not move)
```

Outside `docs/`, at the repository root: `CLAUDE.md` (working rules), `Planning.md` (founding spec),
`UI.md` (design system), `THIRD-PARTY-NOTICES.md` and `third-party-licenses/` (shipped licence texts).

## By reader

| If you are | Start at |
|---|---|
| An operator running a scan | [Operators](#operators-running-a-scan) |
| An examiner reading a report | [Examiners](#examiners-reading-a-report) |
| A maintainer changing the tool | [Maintainers](#maintainers-changing-the-tool) |
| Preparing a release or answering a legal question | [Legal and release](#legal-and-release) |

## Operators: running a scan

| Document | Read it when |
|---|---|
| [1 — Installation](manual/01-installation.md) | Preparing the tool medium for the first time |
| [2 — Quick start](manual/02-quick-start.md) | Running a first scan, and what a scan writes |
| [3 — Concepts](manual/03-concepts.md) | Artifacts, modules, findings, severity, the Scan Activity Log and the case folder |
| [4 — CLI reference](manual/04-cli-reference.md) | You need the exact syntax of a command or flag |
| [5 — GUI guide](manual/05-gui-guide.md) | Working through the desktop application |
| [7 — Sidecar provisioning](manual/07-sidecar-provisioning.md) | Setting up keyword lists, hash sets, YARA rules, indicator lists and HQ correlation rule packs |
| [8 — Troubleshooting](manual/08-troubleshooting.md) | A module returned empty or refused to run; empty is not automatically wrong |
| [9 — Feature list](manual/09-feature-list.md) | You need the one-page list of what the product does and its stated limits |

## Examiners: reading a report

| Document | Read it when |
|---|---|
| [6 — Reading the report](manual/06-report-guide.md) | Interpreting each screen, including what the report says it did not examine |
| [10 — Module reference](manual/10-module-reference.md) | You need to know what a module reads, how it decides and what it leaves out, in Live Triage and in Lab Mode, per operating system |
| [11 — Findings and severity](manual/11-findings-and-severity.md) | You need to know why a finding is Low, Medium, High or Critical |
| [14 — Forensic soundness](manual/14-forensic-soundness.md) | Preparing to testify, or evaluating the tool for adoption |
| [21 — Glossary](manual/21-glossary.md) | You hit an unfamiliar term |

## Maintainers: changing the tool

| Document | Read it when |
|---|---|
| [13 — Architecture](manual/13-architecture.md) | Extending the tool or reviewing its design |
| [12 — Data formats](manual/12-data-formats.md) | Changing the report data contract or adding fields to the common vocabulary |
| [15 — Validation and testing](manual/15-validation-and-testing.md) | Validating a module, or setting up the real-host verification gate |
| [23 — Writing and design standard](manual/23-writing-and-design-standard.md) | Writing any user-facing text, or redesigning a report screen |
| [10 — Module reference](manual/10-module-reference.md) | Changing a collector or analyser, to check what it is meant to do |
| [Design decisions](decisions/) | The rationale for a module or feature: every Gateway Review, approved and declined (list below) |
| [Course](course/README.md) | Learning the project from the ground up: a chapter-by-chapter course on the problem, the design and the code |

Governing documents at the repository root: [`CLAUDE.md`](../CLAUDE.md) (working rules and non-negotiable constraints), [`Planning.md`](../Planning.md) (master architecture and governance; §3 and §4 hold the forensic-integrity constraints) and [`UI.md`](../UI.md) (the locked design system for the GUI and the report).

## Legal and release

| Document | Read it when |
|---|---|
| [Release checklist](RELEASE-CHECKLIST.md) | **Before every customer release.** Everything still to do, decide or confirm |
| [16 — Licensing](manual/16-licensing.md) | Issuing, binding or troubleshooting a licence |
| [17 — Release packaging](manual/17-release-packaging.md) | Cutting a release: what must be in the bundle, per operating system |
| [18 — Bundling Tesseract](manual/18-bundling-tesseract.md) | Provisioning the OCR binary per operating system and architecture |
| [19 — The signing station](manual/19-signing-station.md) | **Vendor only.** Running the offline machine that mints customer licences |
| [20 — The trust-anchor ceremony](manual/20-trust-anchor-ceremony.md) | **Vendor only.** Generating and pinning the production signing keys, once |
| [22 — Open-source compliance](manual/22-open-source-compliance.md) | The licence position of every bundled component; pair with `THIRD-PARTY-NOTICES.md` at the repository root |
| [Feature list evidence](internal/FEATURE-LIST-EVIDENCE.md) | **Internal, not for customers.** The verification record behind every `[ID]` reference in the feature list |
| [`dist/`](dist/) | `ForenSight-Installation-Guide.pdf`, the customer guide the release workflow ships at the drive root. Do not move this folder |

## Presentation material

| Document | What it is |
|---|---|
| [User Guide (PDF)](product/ForenSight-User-Guide.pdf) | The customer user guide: GUI, report and command line, with annotated screenshots |
| [Technical Specifications (PDF)](product/ForenSight-Technical-Specifications.pdf) | Tender compliance table (Sl No, Parameter, Specification, Compliance, Solution Proposed) with a closing page of stated limits |
| [Brochure (PDF)](product/ForenSight-Brochure.pdf) | The four-page product brochure; the cover leads with On-site, Offline, Read-only and the supported OS logos |
| [Installation Guide (PDF)](dist/ForenSight-Installation-Guide.pdf) | Installation and licence activation, shipped at the drive root |
| [Demo Q&A](presentation/DEMO-QA.md) | Questions and answers for a product demonstration |
| [Technical question bank](presentation/TECHNICAL-QA.md) | Technical questions an evaluator may ask, with answers |
| [Product guide (HTML)](presentation/forensight-guide.html) | A self-contained illustrated guide to the product |
| [Phone triage architecture (PDF)](presentation/ForenSight-Phone-Triage-Architecture.pdf) | The phone-triage design on one document |
| [Phone triage brief (PDF)](presentation/ForenSight-Phone-Triage-Brief.pdf) | A short brief on phone triage for non-specialists |

## Design decisions

One record per module or feature, written before the code. Each states the options considered and the one chosen, and the declined ones stay as a record. Check here first: a proposal may already have been settled.

| Record | Topic |
|---|---|
| [os-artifacts-metrics.md](decisions/os-artifacts-metrics.md) | Gateway 1: OS artifacts and operating-system metrics |
| [browser-artifacts.md](decisions/browser-artifacts.md) | Gateway 2: browser artifacts |
| [file-category.md](decisions/file-category.md) | Gateway 3: file category scanner |
| [user-file-list-and-app-history.md](decisions/user-file-list-and-app-history.md) | User file list, and applications no longer on a Mac |
| [keyword-hash.md](decisions/keyword-hash.md) | Gateway 4: keyword hits and hash matching |
| [encryption-fde.md](decisions/encryption-fde.md) | Gateway 5: encryption and full-disk-encryption detection |
| [live-ioc.md](decisions/live-ioc.md) | Gateway 6: live system artifacts and indicator radar |
| [ram-acquisition.md](decisions/ram-acquisition.md) | Gateway 7: per-OS RAM acquisition |
| [ram-acquisition-windows-acquirer-amendment.md](decisions/ram-acquisition-windows-acquirer-amendment.md) | Gateway 7 amendment: the Windows acquirer |
| [ram-acquisition-dumpit-amendment.md](decisions/ram-acquisition-dumpit-amendment.md) | Gateway 7 amendment 3: DumpIt as the Windows acquirer |
| [ram-acquisition-forenram-amendment.md](decisions/ram-acquisition-forenram-amendment.md) | Gateway 7 amendment 4: ForenRam, a first-party Windows kernel acquirer |
| [licensing.md](decisions/licensing.md) | Gateway 8: USB-bound offline licensing and binary self-integrity |
| [doc-ocr-content-extraction.md](decisions/doc-ocr-content-extraction.md) | Gateway 9: document and OCR content extraction (Lab) |
| [doc-ocr-content-extraction-entity-amendment.md](decisions/doc-ocr-content-extraction-entity-amendment.md) | Gateway 9 amendment: entity extraction, provenance and content scoping |
| [content-search-index.md](decisions/content-search-index.md) | Gateway 10: persistent full-text search index (Lab) |
| [deleted-file-recovery.md](decisions/deleted-file-recovery.md) | Gateway 11: deleted-file recovery |
| [deleted-file-recovery-filevault-amendment.md](decisions/deleted-file-recovery-filevault-amendment.md) | Gateway 11 amendment: FileVault recovery through a mounted file system |
| [deleted-file-recovery-quicklook-thumbnails.md](decisions/deleted-file-recovery-quicklook-thumbnails.md) | Gateway 11 feature spec: QuickLook thumbnail-cache recovery (snapshot creation declined) |
| [deleted-file-recovery-xfs-btrfs-amendment.md](decisions/deleted-file-recovery-xfs-btrfs-amendment.md) | Gateway 11 amendment: XFS and Btrfs deleted-file recovery |
| [unallocated-carving.md](decisions/unallocated-carving.md) | Gateway 12: unallocated-space signature carving (Lab) |
| [filter-search-live-triage.md](decisions/filter-search-live-triage.md) | Gateway 13: filter search utility |
| [encrypted-content-sweep.md](decisions/encrypted-content-sweep.md) | Gateway 14: encrypted-content sweep |
| [filesystem-system-artifacts.md](decisions/filesystem-system-artifacts.md) | Gateway 15: filesystem and system-artifacts suite (Windows, macOS, Linux) |
| [filesystem-system-artifacts-fsevents-live-amendment.md](decisions/filesystem-system-artifacts-fsevents-live-amendment.md) | Gateway 15 amendment: bounded FSEvents tier in Live Triage |
| [filesystem-system-artifacts-page-hibernation-amendment.md](decisions/filesystem-system-artifacts-page-hibernation-amendment.md) | Gateway 15 amendment: page, hibernation and swap files |
| [filesystem-system-artifacts-vss-amendment.md](decisions/filesystem-system-artifacts-vss-amendment.md) | Gateway 15 amendment: Volume Shadow Copies |
| [critical-hits-thumbnails.md](decisions/critical-hits-thumbnails.md) | Gateway 16: critical hits UI and thumbnail previews |
| [gui-live-scan-facts-grid.md](decisions/gui-live-scan-facts-grid.md) | Gateway 17: GUI live-scan facts grid |
| [scan-templates.md](decisions/scan-templates.md) | Gateway 18: predefined scan templates |
| [triage-noise-reduction.md](decisions/triage-noise-reduction.md) | Gateway 19: triage noise reduction |
| [windows-event-logs.md](decisions/windows-event-logs.md) | Gateway 20: Windows event logs |
| [linux-container-artifacts.md](decisions/linux-container-artifacts.md) | Gateway 21: Linux container artifacts |
| [linux-container-log-volume-amendment.md](decisions/linux-container-log-volume-amendment.md) | Gateway 21 amendment: container-log volume |
| [spotlight-store.md](decisions/spotlight-store.md) | Gateway 22: Spotlight store |
| [browser-network-correlation.md](decisions/browser-network-correlation.md) | Gateway 23: browser and network temporal correlation (declined) |
| [triage-collection-scope.md](decisions/triage-collection-scope.md) | Gateway 24: triage collection scope on large volumes |
| [windows-macos-container-artifacts.md](decisions/windows-macos-container-artifacts.md) | Gateway 25: container artifacts on Windows and macOS |
| [macos-unified-logs.md](decisions/macos-unified-logs.md) | Gateway 25: macOS unified logs |
| [android-phone-triage.md](decisions/android-phone-triage.md) | Gateway 26: Android phone triage |
| [ios-phone-triage.md](decisions/ios-phone-triage.md) | Gateway 27: iPhone triage |
| [sqlite-deleted-row-recovery.md](decisions/sqlite-deleted-row-recovery.md) | Gateway 28: deleted-row recovery for non-browser SQLite stores |
| [correlation-engine.md](decisions/correlation-engine.md) | Correlation engine and activity heatmap |
| [triage-verdict.md](decisions/triage-verdict.md) | Triage Assessment and insight layer |
| [machine-posture.md](decisions/machine-posture.md) | Machine posture analyser (superseded by the correlation engine) |
| [crypto-watchlist.md](decisions/crypto-watchlist.md) | Crypto address watchlist |
| [macos-keychain-wifi-passwords.md](decisions/macos-keychain-wifi-passwords.md) | macOS keychain Wi-Fi password recovery |
| [nsrl-yara-scale-plan.md](decisions/nsrl-yara-scale-plan.md) | NSRL known-good at scale and the YARA tier |
| [report-alternate-views.md](decisions/report-alternate-views.md) | Report alternate views (table and view toggle) |
| [outrider-parity.md](decisions/outrider-parity.md) | Magnet OUTRIDER feature-parity checklist |
