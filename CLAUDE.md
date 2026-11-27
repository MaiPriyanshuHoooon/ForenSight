# CLAUDE.md

Guidance for Claude Code (claude.ai/code) when working in this repository.

## Repository state

ForenSight is **complete and in maintenance mode**: 23 collector modules and 5 analyzers (registered in
`src/ForenSight.Modules/ModuleRegistration.cs`), behind a CLI, an Avalonia GUI, an xUnit suite and a
Vite-built single-file HTML report. No new features are planned. Work here is bug fixes, wording fixes and
keeping docs accurate.

Two founding documents remain: `Planning.md` (original architecture and governance prompt) and `UI.md` (design
system; shipped tokens live in the report and GUI style files, see its status note). Where they differ from
this file or the code, this file and the code win.

### Where things are

| Path | Contains |
|---|---|
| `src/ForenSight.Core` | Fact model, module registry, ephemeral store, `ScanRunner`, report generator, `CaseNumber` rules |
| `src/ForenSight.Modules` | Every collector and analyzer, plus shared parsers (`common/`), `licensing/` and `search/` |
| `src/ForenSight.Cli` | The `triage` command surface |
| `src/ForenSight.Gui` | Avalonia shell |
| `src/report-template` | Vite + Tailwind + Chart.js, built to one inlined `template.html` |
| `tests/ForenSight.Tests` | xUnit: functional plus the forensic-integrity suite |
| `docs/manual/` | The manual: installation through the writing standard, in reading order (see `docs/README.md`) |
| `docs/internal/` | The feature-list evidence appendix (legal backing, not for customers) |
| `docs/presentation/` | Demo and technical Q&A, the product guide and the phone-triage PDFs |
| `docs/decisions/` | Every Gateway Review, approved and declined: the decision record |
| `docs/course/` | The teaching course (cites working notes since removed; they remain in git history) |
| `docs/dist/` | The shipped Installation Guide PDF, packaged by the release workflow |
| `docs/product/` | Customer PDFs: User Guide, Technical Specifications, Brochure |
| `sidecar/` | Operator-supplied inputs: keywords, hashsets, YARA, acquirers, OCR, OUI |
| `tools/` | Packaging, bundling, sidecar provisioning, VM seed and verify scripts |

### Reference docs

`docs/README.md` is the single index to every document, grouped by reader.

- `docs/manual/23-writing-and-design-standard.md`: the writing standard for every user-facing string (23.1 to 23.8) and how report screens are structured (23.9).
- `docs/manual/11-findings-and-severity.md`: the severity tiers and the two-axis hit rating (code: `HitRater.cs`).
- `docs/manual/12-data-formats.md`: the JSON shape the report front-end consumes (12.1) and one field vocabulary for laptop and phone artifacts (12.2).
- `docs/manual/09-feature-list.md`: the customer-facing feature list (backed claim-by-claim by `docs/internal/FEATURE-LIST-EVIDENCE.md`).
- `docs/manual/10-module-reference.md`: what each module reads, its Live and Lab tiers and its disclosed ceilings.
- `docs/manual/13-architecture.md`: architecture, scan pipeline and cross-cutting mechanisms (parallel scheduling, content identity, hit aggregation, collected-file hashing).

### Commands

```bash
dotnet build ForenSight.sln -c Release
dotnet test tests/ForenSight.Tests -c Release
dotnet publish src/ForenSight.Cli -c Release -r osx-arm64   # or win-x64 / linux-x64
```

The .NET build does **not** depend on npm. When the report front-end changes, rebuild `template.html` by hand
and commit the checked-in copy. `dist-next/` is gitignored and the copy under `Resources/` is the build input:

```bash
cd src/report-template && npm run build:next
cp dist-next/template.html ../ForenSight.Core/Resources/template.html
```

Real-host verification runners: `tools/vm-seed/verify-windows-module.sh`, `tools/vm-seed/verify-linux-module.sh`.

## Global standards: every touched module meets all of these

A cross-cutting improvement applies to **every** module, not just the one it was built for. A change that
misses one is a defect even if its tests pass.

| Standard | What a module must do | Reference |
|---|---|---|
| Parallel scan | Declare `LoadFor` (`ModuleLoad.VolumeScan` / `BulkOutput` / `VolatileFirst`) correctly. Inner loops take their degree from `context.Workers` or `context.CapWorkers(formula)`, never a bare constant or raw `Environment.ProcessorCount`, so `--workers` and the GUI Settings page reach them. | `ICollectorModule.cs`, manual 8.7a |
| Performance | Stream, don't buffer. Read each store once. No per-row re-reads or child-process spawns in a loop. | manual 8.7a |
| Noise reduction | Apply the Forensic Relevance Standard below, per sub-artifact. | below |
| "About this artifact" brief | Every sub-artifact name needs an entry (`summary` / `shows` / `matters`, plain language) in `src/report-template/src/modules/sub-artifact-briefs.json`. Then rebuild `template.html`. | that file |
| Correlation projection | Every sub-artifact is either projected in `CorrelationTable.cs` or listed there as not-an-act with a reason. A tripwire test fails on any brief key that is neither. | `docs/decisions/correlation-engine.md` |
| Content identity | A module that reads, extracts, OCRs or YARA-scans file bodies takes the digest from `ContentIdentity` (`common/ContentIdentity.cs`, SHA-256 once per scan, `ReadOnlyOpen`) and reads one file per content. Live Triage never hashes the walk. | manual 8.7a |
| Collected-file paths | Every sub-artifact is either resolved in `common/FactFilePaths.cs` or listed under `NoLiveFile` with a reason, so `--hash-collected` can hash it. A tripwire test enforces it. | manual 8.7a |
| Wording | Every user-facing string follows `docs/manual/23-writing-and-design-standard.md`: neutral third person, British/Indian spelling (write "artifact", never "artefact"), glossary terms, Title Case labels. Machine-read footprint prefixes stay byte-identical. | `docs/manual/23-writing-and-design-standard.md` |
| Real-host verification | The gate below. | below |

## The Gateway Rule

A genuinely **new artifact family** still needs an approved Gateway Review before any code (`Planning.md`
section 0.1): analyse tier-one tools (Magnet OUTRIDER, KAPE, Velociraptor), the open-source baseline,
Magnet OUTRIDER specifically, then propose 2 to 3 options with one recommendation and stop for approval.
Check `docs/decisions/` first: every review lives there, including declined ones. A module whose gateway is
approved does not need re-approval to be fixed or extended.

## The Forensic Relevance Standard

ForenSight is an on-site, air-gapped, rapid triage tool for law enforcement, defence, incident responders and
forensic investigators. Its philosophy is a **high signal-to-noise ratio**: surface user intent and attacker
execution, and remove ambient OS noise.

### 1. Keep and parse: user intent and execution

- **User-generated data**: files under Desktop, Downloads, Documents, AppData\Local, `/home/*`, `~/*`; deleted user files, carved items, user-encrypted containers.
- **Execution and activity**: UserAssist, Prefetch, Amcache/Shimcache (non-standard binaries), LNK, Jump Lists, Shellbags, recent files, process execution tied to user sessions.
- **Identity and communications**: shell histories, browser profile data, chat and mail stores, saved Wi-Fi profiles, SSH keys, cloud-sync folders.
- **User-level persistence**: user startup entries, Run keys, cron, scheduled tasks, launch agents, custom scripts.
- **Targeted scanning hits**: YARA, regex and PII hits inside user files and non-system directories.

### 1a. The test is direct user interaction, not a user-controlled path

A path under `/Users`, `/home` or `~` is necessary but not sufficient. Ask: **does this record an act a person
performed** (opening, editing, saving, creating, deleting, downloading, running, plugging in, logging in)?
Machinery operating on a user's data (cloud-sync daemons, indexers, thumbnail generators, backup churn,
atomic-write staging, WAL/SHM sidecars, auto-update and telemetry) is noise even inside a home directory.
Heuristic: if the person had been asleep, would this row still exist? If yes, exclude it.

**Exception, checked before excluding:** where a background record is the only surviving evidence that a user
object existed (a sync log naming a deleted file, a backup catalogue entry for a wiped volume), keep it. Exclude
the daemon's bookkeeping, never a daemon's record that names a user object nothing else accounts for.

### 1b. A filter signal must describe the object or the actor, never the writer

macOS `_kMDItemOwnerUserID` names the **object**, so it is safe to filter on. Linux journald `uid` names the
process that **wrote** the line (`sshd-session` and `sudo` run as root while authenticating a human), so
filtering uid 0 would delete every sudo command. auditd `login_uid` names the actor but is unset during the very
login being recorded, so it is also unsafe. Before keying a rule on a uid, SID, owner or account field, state
whether it names the thing acted on, the person who acted, or merely the code that wrote the record; and for an
actor field, check its lifecycle.

### 1c. Reason from the investigator's chair

Before any noise rule, state: (a) the examiner's on-scene questions; (b) rows that answer them (kept); (c) rows
that never can, and why (removed); (d) the edge case where a boring row is key evidence (deleted traces, log
clearing or timestomping, encrypted containers, removable media, cloud-sync of deleted files) and how the rule
keeps it. A rule whose (d) is unanswered is not built. Data shape alone never justifies removal.

### 2. Exclude: system operational noise

Ambient OS and system logs, default OS binaries and libraries (`System32`, `/usr/bin`, `/System/Library`) unless
tampered or matched to an IOC, OS temp and installation caches (WinSxS, package-manager caches), and system
caches and service artifacts. Prefer a native OS signal over a hand-built denylist: for Linux installed
applications, keep what the user installed or what ships a desktop entry, and drop auto-installed libraries.

### 2a. How: system noise is removed, never hidden

Noise does not ship in `facts.json` or `report.html`; it is not stamped and hidden behind a toggle.

- **Hard-exclude at collection**: never parsed, never emitted. For high-volume zero-intent OS noise decidable from the path or record alone.
- **Classify, then drop**: `NoiseClassifier` stamps `noise_class` + `noise_reason`, and `ScanRunner.DropSystemNoise` removes every stamped fact. Use it where the judgement needs fields the collector cannot see, or where the bucket is suspect-writable (temp staging, third-party sandboxes). A stamped fact an analyzer scored **Medium or above**, and every Critical finding, is kept regardless.

Either way the removal is disclosed per sub-artifact, with counts, in the footprint log. A rule that removes zero rows on a real sweep must be visible as such.

### 2b. Reason per sub-module; do not pattern-match

Each sub-artifact needs its own judgement of what is relevant for that artifact. A pre-installed application the
suspect actually used is evidence, so "only manually installed packages" would be wrong.

### 2c. Aggregate multi-record events

One act is one row. When records share a correlating key (auditd `SYSCALL`+`PROCTITLE`+`PATH` on
(timestamp, serial); sudo/PAM session opened, command, closed on pid and time window), merge them into one row
with a `record_count` and every original `raw_line`, and decode payloads (auditd `PROCTITLE` is hex). One matched
value seen in many files or fields is one hit listing every place (`alsoFoundAt`, `records`, `occurrences`).

### 3. Module requirements

1. Path exclusions by default for stock OS directories in every file scanner, YARA module and carver.
2. Parsers over OS-maintained meta-artifacts (registry hives, system event logs) return only entries involving non-default, user-initiated or untrusted software and paths.
3. Speed and resource discipline; zero cloud or network.
4. Investigator-centric grouping: User Execution & Activity, User Files & Storage, Network & Communications, Persistence & Non-Standard Executables.

### 4. Column intelligence

Plain-language column names (no raw OS field names); decode flags, bitmasks and epochs; synthesise derived
columns (`Risk Indicator`, `Decoded Command Line`, `User Context`) instead of echoing rows; prune static and
mostly-empty columns. **Severity stays in the analyzer layer.** A collector emits `Severity = null` without
exception; a `Risk Indicator` is a decoded fact ("path is under `/tmp`"), never a score.

## Non-negotiable technical constraints

These apply to every module, always. Treat violations as bugs.

- **Read-only, always.** Never create, modify or delete anything on the target. No caching to the target disk, no app logs, crash dumps or telemetry in release builds.
- **No timestamp mutation.** Accessing an artifact must not change `atime`/`mtime`/`ctime`. Prefer raw volume reads and `ReadOnlyOpen` (`O_NOATIME` where available) over standard file APIs.
- **No hardcoded absolute paths** (`C:\Users\...`); resolve with `Environment.GetFolderPath(...)`.
- **Runtime OS gating.** A platform-specific feature checks the runtime OS and returns an empty result cleanly on the wrong platform, never throwing.
- **No shell string concatenation.** All process spawns use argument arrays.
- **Ephemeral state only.** The working store is in-memory or temp-scoped SQLite, wiped on exit. The optional `case.sqlite` copy is exported only into the operator-chosen report folder (`--no-db` skips it).
- **Scan only the selected volume.** No module touches a drive the operator did not select; `MountBoundary` is the shared rule.
- **Offline-first.** No CDN links, web fonts or external requests anywhere in the shipped product.
- **Honest footprint disclosure.** Where zero footprint is impossible (Prefetch or USBSTOR traces from running the exe), say so in the report.

### The network rule

A scan must never open a socket, with four approved, opt-in, disclosed exceptions. `ScanRunner` and every collector, analyzer and report path stay socket-free, and a forensic-integrity test enforces it.

1. **External IP lookup** (`ExternalIpProbe`, macOS and Linux live triage). One HTTPS GET to a public IP-echo endpoint, only when the operator opts in (`--external-ip`), disclosed in the footprint, zero facts when offline.
2. **Android Collector adb forward** (`CollectorSession`, Gateway #26). Loopback only: the host connects to `127.0.0.1:<port>`, the local end of `adb forward`. Runs only in a `--device android:<serial>` scan, authenticated with a per-run secret (`android-collector/PROTOCOL.md`).
3. **Reverse DNS** (`LiveNetworkEnrichment`, `--reverse-dns`). PTR lookups for live remote addresses, capped and time-limited, only when the operator opts in.
4. **Active network sweep** (`ActiveNetworkSweep`, `--active-network-sweep`). Probes the local subnet (no wider than /24, at most 1,024 addresses) to fill the neighbour table, only when the operator opts in.

Updates are applied from offline signed bundles only; there is no online update check in the product. Don't add a further network exception without the operator's say-so.

## The Real-Host Verification Gate: required for every OS-specific collector

A passing test suite does not mean a collector works. The rule "degrade to empty and disclose, never throw"
makes a broken collector and a correct-but-empty one indistinguishable, and synthetic fixtures never touch the
real OS path. `FsEventsCollector` once read `/.fseventsd`, which does not exist on any Catalina+ Mac, and
returned nothing for a week while every gate passed.

Before an OS-specific collector change is reported as done:

1. Run it on the real host via the CLI (elevated if needed) and look at the actual output.
2. Prove it reached real data, or that its empty result is verifiably legitimate.
3. Assert every candidate path resolves on the host; a collector whose paths all fail `Exists` is broken, not empty. Prefer a tripwire test that skips cleanly on other OSes.
4. Never trust an API to enumerate OS locations without checking it. `DriveInfo.GetDrives()` on macOS omits `/System/Volumes/Data`.
5. If you cannot run it on the real host, say so and state exactly what remains unverified.

### macOS System/Data volume split

Since Catalina `/` is the read-only System volume and user data lives on the Data volume. `.fseventsd`,
`.Spotlight-V100` and `.DocumentRevisions-V100` exist only on the Data volume; `/Users`, `/var/log/install.log`,
`/Library/LaunchAgents`, the TCC database and cron tabs are firmlinked and reachable from both. Never assume a
macOS artifact is under `/`. `Path.GetRelativePath` breaks across firmlinks. Resolve the holding volume with
`stat -f %Sd` then `diskutil info` (see `MacDeletedCollector.ResolveTargetAsync`), except in Gateway #15 modules,
which may not spawn child processes (`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`).

## Architecture shape

Single-process modular monolith, one-directional data flow:

```
Target System -> Collectors -> Ephemeral in-memory store -> Analyzers -> Report Generator -> Static HTML
```

- **Collectors** (`src/ForenSight.Modules/{windows,macos,linux,crossplatform}`) extract facts only. No scoring or judgment.
- **Analyzers** (`src/ForenSight.Modules/analyzers`) are OS-agnostic and apply correlation, scoring, PII and known-hash matching. They never touch the target.
- **Shared parsers live in `common/`.** Before writing a plist, SQLite, LNK, bencode or LevelDB reader, look there.
- **Module registry** does OS detection and filtering; the UI never hardcodes OS checks and renders only what `ForHost(os, entitlement)` exposes.
- **One composition root.** `ModuleRegistration.RegisterDefaults()` is the single place the shipped module set is registered, called identically by CLI and GUI. `Core` must not reference `Modules`; where Core needs module behaviour it takes a delegate (e.g. `NoiseClassifierDelegate`).
- **CLI-first.** Every module is invocable headlessly; the GUI is a thin shell over the same registry.

  ```bash
  triage scan --module windows.artifacts --target C: --output ./report \
    --case-number 2026-CF-0042 --license ./license.forensight
  ```

  `--case-number` and `--license` are required with no default. `--target` is not a search root: most modules read fixed OS locations; only `crossplatform.contentextraction` walks it and `crossplatform.carving` reads it as a raw surface.
- **Live Triage (default) vs Lab Mode** (`--lab`): Live does fast hashing, metadata and high-value directories; Lab unlocks heavy analysis (OCR, document parsers, deep indexing) meant for HQ.

## Tech stack (settled)

- C# / .NET 8+, self-contained single-file publish per OS (`win-x64`, `osx-arm64`/`osx-x64`, `linux-x64`); no universal runtime-detecting binary. Not NativeAOT. Python was rejected for packaging.
- Desktop GUI: Avalonia (XAML + MVVM).
- Report: static HTML, Tailwind (precompiled) + vendored Chart.js, Vite + `vite-plugin-singlefile` into one embedded `template.html`, JSON injected at generation time. Never load assets from a CDN.
- Storage: SQLite, in-memory or temp-scoped only.

## Design rules (UI.md)

- Severity has four fixed tiers (Low, Medium, High, Critical) with fixed colours used identically everywhere; never add a fifth. Critical carries two separable classes, `CriticalFde` (active full-disk encryption or a running encryptor) and `CriticalIoc` (a live indicator), shown in the same colour but distinguishable.
- Hit severity is two axes (`docs/manual/11-findings-and-severity.md`): confidence picks Weak/Plausible/Validated/Confirmed, inherent sensitivity picks the tier; Critical is never used for hits.
- `backdrop-filter`/blur is for static chrome only. Any surface that live-updates during a scan uses a solid-ish fill.
- Progress UI stays genuinely indeterminate: no artificial delays, no hardcoded percentages.
- One typeface for text and values: SF Pro on macOS, bundled Inter on Windows/Linux; no monospace; align digits with `tabular-nums`.
- No coloured borders or outline rings; neutral hairline edges, fill for state.
- The report needs a `@media print` fallback that flattens glass, blur and glow.
- Do not invent colours, blur values or hover timings; use the tokens in `src/report-template/src/next/styles/` and `src/ForenSight.Gui/Styles/Theme.axaml`.

## Licensing (built; `src/ForenSight.Modules/licensing/`)

USB-bound offline licensing: device fingerprint (storage-media controller serial, salted SHA-256), **Ed25519**
signature verification against an embedded public key, and a signed acquirer manifest verified before any RAM
acquirer runs. There is no binary self-hash at launch. Treat a change here as a security change.

- **The gate fails closed** at two independent sites: the CLI at launch and `ScanRunner` again before it creates `--output`. No free tier, no silent default. Tests opt out only through the greppable `UnenforcedLicenseGate.Instance` sentinel; don't add a second way out.
- **Entitlement filtering belongs in the registry** (`ForHost(os, entitlement)`), never as per-fact tier checks in module code. Lab tiers are separate module ids (`windows.artifacts.lab`).
- **`dev-provisioning.json` holds the Ed25519 private seed and content key.** It is gitignored and stays off-repo. A new module id also needs `assets/release-anchors/entitlements.bin` resealed and its pin updated, or a release refuses it. The public artifacts under `Modules/Resources` are safe to commit.
- **State the limits; never soften them:** clock rollback is detected, not prevented; a licensed attacker can memory-dump their own valid install; a spoofed known-legitimate serial remains possible. Never call it tamper-proof.

## Commit conventions

Commit messages are one imperative line. The author is Priyanshu Malik only: no `Co-Authored-By` trailer and no
Claude/Anthropic attribution. Commit named paths, not `-a`.
