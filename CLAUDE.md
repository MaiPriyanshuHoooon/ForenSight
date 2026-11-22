# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository state

ForenSight is **implemented**. 19 collector modules and 5 analyzers are registered in
`src/ForenSight.Modules/ModuleRegistration.cs`, behind a CLI, an Avalonia GUI, an xUnit suite and a
Vite-built single-file HTML report. Two documents remain the governing specs and outrank any code
you find:

- `Planning.md` — master architecture/design prompt (governance rules, system diagrams, module catalog, tech stack decisions). Read it in full before proposing a new module — it encodes hard constraints (forensic integrity, zero-footprint) that are easy to violate by accident.
- `UI.md` — design system v2 ("Dark Glass", cyan/blue glassmorphism), the single locked design system for both the Avalonia desktop GUI and the static HTML report. An earlier green-glass variant was explored and discarded; the cyan/blue palette is the one to build against.

### Where things are

| Path | Contains |
|---|---|
| `src/ForenSight.Core` | Fact model, module registry, ephemeral store, `ScanRunner`, report generator, `CaseNumber` rules |
| `src/ForenSight.Modules` | Every collector and analyzer, plus shared parsers (`common/`), `licensing/` and `search/` |
| `src/ForenSight.Cli` | The `triage` command surface |
| `src/ForenSight.Gui` | Avalonia shell — the six screens in UI.md §9 |
| `src/report-template` | Vite + Tailwind + Chart.js → one inlined `template.html` |
| `tests/ForenSight.Tests` | xUnit — functional plus the forensic-integrity suite |
| `docs/gateways/` | Every Gateway Review, approved and declined |
| `sidecar/` | Operator-supplied inputs: keywords, hashsets, YARA, acquirers, OCR, OUI |

### Reference docs — read these before re-deriving anything

- `docs/REPORT-REDESIGN-PRINCIPLES.md` — **how to analyse and restructure any report screen** (learnt from the Dashboard review). Read it before any module redesign round; propose the redesign yourself.

- `docs/FEATURES-LIVE-TRIAGE.md` and `docs/FEATURES-LAB-MODE.md` — the per-module reference: what each one reads, its algorithm, its per-OS behaviour, and its disclosed ceilings.
- `docs/FEATURE-MATRIX.md` — the formal feature matrix and capability specification.
- `docs/manual/` — installation, CLI reference, GUI guide, report guide, architecture, forensic soundness, validation, release packaging.
- `docs/report-data-contract.md` — the JSON shape the report front-end consumes.
- `docs/WHATS-LEFT.md`, `docs/CAPABILITY-GAPS.md`, `docs/PRIORITY-BUILD.md` — what is not built yet, and in what order.
- `docs/MODULE-INTELLIGENCE-PASS.md` — **the live checklist for the Forensic Relevance Standard pass
  (see that section below). Read it before touching any collector; update it as modules are done.**
  Linux and Windows are done (Phase 3, macOS, is next); the Phase 2 section carries the measured
  baseline, what was found, and what it teaches Phase 3.
- `docs/WINDOWS-VM-PROGRESS.md`, `docs/LINUX-VM-PROGRESS.md` — the per-artifact real-host verification
  log for each VM: what was run, the exact fact counts, and every bug the Real-Host Verification Gate
  caught. `tools/vm-seed/verify-windows-module.sh` / `verify-linux-module.sh` are the runners.

### Commands

```bash
dotnet build ForenSight.sln -c Release
dotnet test tests/ForenSight.Tests -c Release
dotnet publish src/ForenSight.Cli -c Release -r osx-arm64   # or win-x64 / linux-x64
```

The .NET build does **not** depend on npm. When the report front-end changes, rebuild
`template.html` by hand and commit the checked-in copy — `dist-next/` is gitignored and the copy under
`Resources/` is the build input:

```bash
cd src/report-template && npm run build:next
cp dist-next/template.html ../ForenSight.Core/Resources/template.html
```

## Global standards — every cross-cutting improvement applies to EVERY module (operator rule, 2026-10-09)

A major improvement introduced for one module (parallelism, performance, noise reduction, column
intelligence) is a **project-wide standard**, not a one-module fix. It applies to every existing
module and to every new feature from the day it lands. A module added later that misses a standard
is a defect, even if it passes its tests. The macOS Unified Logs collector (`74d716e`) is the
example. It shipped after the Spotlight and FSEvents noise rounds, but it has not been through the
Forensic Relevance pass or measured against the parallel scheduler.

**Done means all of these, for every new or touched module:**

| Standard | What a module must do | Reference |
|---|---|---|
| Parallel scan | Declare `LoadFor` (`ModuleLoad.VolumeScan` / `BulkOutput` / `VolatileFirst`) correctly. Parallelise CPU-bound inner work (record parsing, hashing, per-pid probes) where it is measured to help. Inner loops take their degree from `context.Workers` (fixed-width pools) or `context.CapWorkers(formula)` (core-scaled pools) — never a bare constant or raw `Environment.ProcessorCount`, so `--workers` / the GUI Settings page reach them. | `docs/PLAN-PARALLEL-SCAN.md`, `ICollectorModule.cs` |
| Performance | Stream, don't buffer. Read each store once. No per-row re-reads or child-process spawns in a loop. Measure the module's tier time on the real host and compare it with the last timing baseline (`reports/lab-timing*`). A regression is an open item, not a footnote. | `docs/HANDOFF-SCAN-PIPELINE-PERF.md` |
| Noise reduction | Apply the Forensic Relevance Standard below, §1 to §4, per sub-artifact. Record it as a row in `docs/MODULE-INTELLIGENCE-PASS.md`. | `docs/NOISE-REDUCTION-PLAYBOOK.md` |
| "About this artifact" brief | Every sub-artifact name the module emits needs an entry (`summary` / `shows` / `matters`, in plain language). Then rebuild `template.html`. | `src/report-template/src/modules/sub-artifact-briefs.json` |
| Correlation projection | Every sub-artifact the module emits is either projected in `CorrelationTable.cs` (event kind, the person's act time, its time kind `exact`/`list`/`range`/`bound`, join keys with their `JoinKeys` normaliser) or listed there as not-an-act with a reason. The tripwire test fails on any `sub-artifact-briefs.json` key that is neither. | `docs/gateways/correlation-engine.md` §3.2, §3.8 |
| Content identity | A module that reads, extracts, OCRs or YARA-scans file bodies takes the digest from `ContentIdentity` (`common/ContentIdentity.cs`, SHA-256 once per scan, `ReadOnlyOpen`) and reads one file per content; a byte-identical repeat is a light row, never a second extraction. Live Triage never hashes the walk. | `docs/PLAN-CONTENT-IDENTITY.md` |
| Collected-file paths | Every sub-artifact the module emits is either resolved in `common/FactFilePaths.cs` (which field names the live file or artifact store, and its resolver) or listed there under `NoLiveFile` with a reason, so the opt-in Hash Collected Files pass (`--hash-collected`) can hash it. The tripwire test fails on any `sub-artifact-briefs.json` key that is neither. | `docs/PLAN-NAMED-FILE-HASHING.md` |
| Wording | Every user-facing string (report, C# footprint/finding/status text, GUI, CLI, manual) follows the writing standard: neutral third person, British/Indian spelling, glossary terms (artifact, artifact type, finding, Triage Assessment, Scan Activity Log), no intent attribution, banned-word list, Title Case labels, fixed empty/error/loading patterns, 3-part artifact descriptions. Machine-read footprint prefixes stay byte-identical. Structure follows the redesign principles: specific objects, no caveats or hints, module display names, visible landing, Back in nested panels. | `docs/WRITING-STANDARD.md`, `docs/REPORT-REDESIGN-PRINCIPLES.md` |
| Real-host verification | The gate below. | — |

**When a new cross-cutting improvement lands:**
1. Add a row to the table above in the same session.
2. Add a back-fill item to `docs/MODULE-INTELLIGENCE-PASS.md` for every existing module it has not reached yet.

Don't wait to be asked.

## The Gateway Rule — read this before writing any code

`Planning.md` §0.1 imposes a strict workflow that overrides normal "just implement it" behavior:

**Do not generate implementation code for a new module until the user has explicitly approved a Gateway Review for it.** For every module/feature, the required sequence is:

1. Analyze how enterprise tier-one tools (Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase) handle this specific feature.
2. Analyze the open-source baseline (UAC, AutoMacTC, AVML, WinPmem, Eric Zimmerman's tools).
3. Cross-reference **Magnet OUTRIDER** specifically — it is the closest analog and carries the most weight.
4. Propose 2–3 concrete architectural options (footprint / speed / kernel-space vs. user-space tradeoffs), with one explicit "Recommended Option."
5. Stop and append this exact phrase, verbatim:
   > "Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch."

Only proceed to code for that module after explicit user approval. This applies per-module — approval for one module does not carry over to the next. High-risk modules (per-OS RAM acquisition in §8, licensing in §15) each get their own separate gateway review.

**Check `docs/gateways/` first.** Every review lives there, including amendments and the ones that were **declined** (browser/network temporal correlation, snapshot creation for QuickLook thumbnails) — so a proposal may already have been settled. A module whose gateway is approved does not need re-approval to be fixed or extended; a genuinely new artifact family does.
## The Forensic Relevance Standard — apply to every module you touch

ForenSight is an **on-site, air-gapped, rapid triage tool** for LEAs, defence, incident responders
and forensic investigators. Its design philosophy is a **high signal-to-noise ratio**: surface
**user intent and attacker execution**, aggressively filter out ambient OS background noise and
system defaults.

**This is an active work programme, not just a principle.** We are walking every module and
sub-module, one OS at a time, applying the rules below. **`docs/MODULE-INTELLIGENCE-PASS.md` is
the live checklist — read it at the start of any session that touches a collector, and update it
as modules are done.** Order: Linux → Windows → macOS.

**`docs/NOISE-REDUCTION-PLAYBOOK.md` is the PROCEDURE** — how the Windows pass was actually run,
and the one to follow for Linux and macOS. Opus 5.5 plans (never Fable; a section appended to
`docs/PLAN-SYSTEM-NOISE-FILTERING.md`, measured against a real sweep); Sonnet builds; the main
session owns the VM sweep, the survival gate and the calls a subagent must not make alone. Read it
before starting a new OS pass — it carries the rules each round cost a round to learn.

**No Gateway Review is required for this work.** These are modifications to modules whose gateways
are already approved — filtering, schema and intelligence changes, not new artifact families. A
genuinely new artifact family still needs its gateway. If a module is already clean, say so and
move on; do not modify for the sake of it.

### 1. HIGH PRIORITY — user intent and execution (KEEP and PARSE)

- **User-generated data** — files under `Desktop`, `Downloads`, `Documents`, `AppData\Local`,
  `/home/*`, `~/*`; user-created/modified documents, scripts, archives; deleted user files, carved
  user items, user-encrypted containers.
- **Evidence of execution and user activity** — UserAssist, Prefetch, Amcache/Shimcache (filtered
  to non-standard/user binaries), LNK files, Jump Lists, Shellbags, recent-file history, process
  execution tied to user sessions.
- **User identity and communications** — shell histories (`.bash_history`, `.zsh_history`,
  PowerShell history), browser profile data (history, cookies, downloads, stored credentials),
  chat/email stores (`.pst`, `.ost`, mbox, SQLite), saved Wi-Fi profiles, SSH keys (`~/.ssh`),
  cloud-sync folders.
- **User-level persistence** — user startup entries, user Run keys, user cron jobs/scheduled tasks,
  launch agents/daemons, custom scripts.
- **Targeted scanning hits** — YARA, regex and PII hits **inside user files and non-system
  directories**.

### 1a. The relevance test is DIRECT USER INTERACTION, not merely a user-controlled path (2026-09-13)

**A path under `/Users`, `/home` or `~` is necessary but NOT sufficient.** The question every row must
answer is narrower than "could a suspect have written here":

> **Does this record an act a PERSON performed?** — opening, editing, saving, creating, deleting,
> downloading, renaming, moving, running, printing, sharing, plugging in, logging in.

Background machinery operating *on* a user's data is still machinery, and it is noise even when every
byte of its path sits inside a home directory:

- **cloud-sync daemons** reading and rewriting a library's internal databases and staging areas
- **indexers, thumbnail and preview generators, media/photo analysis**
- **automatic backup, versioning and snapshot churn**
- **atomic-write staging, lock files, WAL/SHM/journal sidecars** — the write, not the document
- **application auto-update, licence checks and telemetry** writing under a user profile

**The heuristic, and it is a good one:** *if the person had been asleep, would this row still exist?*
If yes, it is machinery, not interaction — exclude it regardless of where it sits.

The worked example this rule came from: on a real sweep, `Users/x/Downloads/Screenshot 2026-09-11 at
8.57.53 PM.png` and `Users/x/Pictures/Photos Library.photoslibrary/resources/cpl/cloudsync.noindex/…`
share a home directory. The first is a person pressing a key. The second is `cloudphotod` talking to a
database. Only the first is evidence, and a path rule alone cannot tell them apart.

**The one exception, and it must be checked before excluding:** where a background record is the ONLY
surviving evidence that a user object existed — a sync log naming a file since deleted, a backup
catalogue entry for a wiped volume — it IS evidence, because the act it attests to is the user's even
though the writer was a daemon. Exclude the daemon's *bookkeeping*, never a daemon's record that names
a user object nothing else in the scan accounts for.

### 1b. A filtering signal must describe the OBJECT or the ACTOR — never the WRITER

The macOS ownership rule was the biggest single win this programme has produced: `_kMDItemOwnerUserID`
below 500 removed **65% of the Spotlight artifact in one line** and subsumed a content-type filter two
rounds had failed to justify. The obvious next move was to port it to Linux, where uid conventions are
the same. **Measured on the real Linux sweep, that port would have been a catastrophe**, and the reason
generalises:

| Field | Describes | Safe to filter on |
|---|---|---|
| macOS `_kMDItemOwnerUserID` | the OWNER of the indexed file — the **object** | ✅ yes |
| Linux journald `uid` | the uid of the **process that wrote the log line** | ❌ **never** |
| Linux auditd `login_uid` (auid) | the **actor**, followed through su/sudo | ⚠️ see below |

**`uid=0` on 2,231 of 3,480 journald auth rows looks exactly like "root noise". It is not.** The
processes are `sshd-session` (2,019) and `sudo` — both of which run *as root* while authenticating or
elevating **a human being**. Filtering uid=0 there would delete every sudo command on the box: the
single highest-value artifact a Linux triage produces, and the one `docs/MODULE-INTELLIGENCE-PASS.md`
already singles out as "a complete attacker playbook".

**auditd's `login_uid` is the right KIND of field — it names the actor — and is still not safe here.**
`4294967295` (unset) reads as "no login session, therefore a daemon", but 1,746 of those 1,874 rows are
`event_type=login`: auid is simply **not yet assigned during the login that is being recorded**. The
same ordering trap `PLAN-SYSTEM-NOISE-FILTERING.md` §8.1 already documents for `ses`. Filtering it
would delete real logins, including the seeded ones.

**So before keying any rule on a uid, SID, owner or account field, answer in one sentence: does this
field name the thing that was acted on, the person who acted, or merely the code that wrote the
record?** Only the first two can carry a filter, and the second needs its lifecycle checked — a field
that is unset *during* the very event you care about is a trap, not a signal.

Both Linux auth giants therefore stay unfiltered by ownership, on measured evidence. That is a
DECLINE, recorded as a result — not a gap waiting to be closed.

### 1c. Reason from the investigator's chair (operator, 2026-11-14)

Before any noise rule, state for the sub-artifact: (a) the examiner's on-scene questions; (b) rows
that answer them (kept); (c) rows that never can, and why an examiner would skip them (removed);
(d) the edge case where a boring row is key evidence (deleted traces, log clearing/timestomping,
encrypted containers, removable media, cloud-sync of deleted files) and how the rule keeps it. A rule
whose (d) is unanswered is not built. Data shape alone never justifies removal. Rule tables carry an
"investigator's view" column. Practical value counts too: a large bucket kept only for a remote chance
(14,592 unpathed Spotlight rows "in case of a deleted folder") is classified away, with the analyzer
Medium+ safety net as its (d).

### 2. EXCLUDE — system operational noise (DO NOT PARSE)

System-created operational files carry no direct triage value on-scene. Modules must actively skip:

- **Ambient OS and system logs** — OS update logs, telemetry caches, standard OS event logs with no
  user attribution, kernel background traces.
- **Default OS binaries and libraries** — `C:\Windows\System32\*`, `/usr/bin/*`,
  `/System/Library/*` — unless verified tampered or matched against a threat IOC.
- **OS temp and installation caches** — WinSxS, Windows Installer caches, font/theme caches,
  package-manager build caches (apt, brew, pip).
- **System caches and service artifacts** — driver caches, icon/thumbnail caches (a *user* image
  thumbnail is in scope), generic system crash dumps.

The Linux "installed applications" folder is the canonical failure this programme exists to fix: it
listed hundreds of distro-shipped packages the user never installed. Report what the **user** put
on the machine.

### 2a. How to exclude — system noise is REMOVED, never hidden (operator decision, 2026-09-13)

**System noise does not ship in the output. It is removed — from `facts.json` AND from
`report.html` — not stamped and hidden behind a toggle.** An earlier build classified some buckets
and left them in the payload behind a one-click "Show N system-noise fact(s)" control; that is no
longer the policy. If a rule says a row is OS churn, the row goes.

Two mechanisms implement that one policy. Which one an artifact gets is a per-artifact decision
about *where* the removal is cheapest, not about whether it happens:

**HARD-EXCLUDE at collection** — never parsed, never emitted, never reaches the store. For
high-volume, zero-intent OS operational noise: kernel/ring-buffer journald lines, OS package caches,
stock system library directories, dpkg status-machine lines, distro plumbing packages, application
bundle interiors. This is what slashes scan time as well as report size, so prefer it whenever the
decision can be made from the path or record alone.

**CLASSIFY, THEN DROP** — `NoiseClassifier` (Gateway #19) stamps `noise_class` + `noise_reason`, and
`ScanRunner.DropSystemNoise` then removes every stamped fact from the run's output. Use this where
the judgement needs fields a collector cannot see at parse time, or where one shared rule file is
easier to reason about than a constant buried in a collector. The end state is identical: the row is
in neither output file.

**The one thing classification still buys:** a stamped fact that an analyzer scored **Medium or
above**, and every Critical finding, is kept regardless of the rule that matched it. A hard-exclude
at collection has no such safety net, because the fact never exists to be scored. So when a bucket is
suspect-writable — `private/var/folders` and other temp staging, user-space files, third-party app
sandboxes — classify rather than hard-exclude, not to hide it, but so a scored hit inside it can
still surface. Everything the OS purely says to itself can be hard-excluded outright.

Whichever mechanism is used, the removal is **disclosed, per sub-artifact, with counts**, in the
footprint log. A rule that removes zero rows on a real sweep must be visible as such — silently
absorbing it is the failure mode the Real-Host Verification Gate exists to catch.

### 2b. Reason about relevance per sub-module — do not pattern-match

Each sub-artifact needs its own judgement about what "relevant" means *for that artifact*, not a
blanket rule applied mechanically. The worked example, and the standard to reason to:

**Installed Applications collected 1,515 packages on a stock Ubuntu VM.** Almost all were distro
plumbing — `acl`, `3cpio`, `libc6`, `adwaita-icon-theme`. Naively, "keep only manually-installed
packages" looks like the fix. It is not quite right: **a pre-installed application the suspect
actually used is evidence** (Firefox ships with Ubuntu; the suspect still browsed in it). So the
correct rule for this artifact is:

- **Keep** — packages the user explicitly installed (`/var/lib/apt/extended_states` does not mark
  them `Auto-Installed`).
- **Keep** — pre-installed packages that are *usable applications*, i.e. they ship a desktop entry
  in `/usr/share/applications`. A human can launch it, so it is in scope.
- **Hard-exclude** — auto-installed **and** no desktop entry: libraries, fonts, icon themes, kernel
  modules, base utilities. Nothing a person interacts with; nothing to hide in.

Note both signals are maintained by the OS itself — apt's own auto-installed marker and the
freedesktop desktop-entry convention. Prefer a native signal the OS already keeps over a hand-built
denylist of package names, which rots and is distro-specific.

Apply the same quality of reasoning to every sub-module: ask what an investigator would actually
use from *this* artifact, and exclude what is unrelated to that question.

### 2c. Aggregate multi-record events — never inflate one act into many rows

**One thing a person did is ONE row.** Many artifact formats decompose a single act into several
atomic sub-records that share an id, a pid or a timestamp. Emitting one fact per sub-record inflates
the count several times over, buries the act among its own bookkeeping, and makes two artifacts look
busier than the machine actually was. This is artificial inflation, and it is a defect.

Measured examples that drove this rule:

- **auditd** writes `SYSCALL` + `PROCTITLE` (+ `CWD`, `PATH`, `EXECVE`, `AVC`) for one syscall, and
  `USER_ACCT` + `CRED_ACQ` + `LOGIN` + `USER_START` for one login — 7-10 rows per act. They share
  `msg=audit(<time>:<serial>)`. Correlate on **(timestamp, serial)**, never the serial alone: the
  serial resets and collides across timestamps.
- **sudo/PAM** writes `session opened` → `COMMAND=…` → `session closed` for one elevation, sharing
  a pid within seconds. One row, with the command as the headline.

**The rule:** when records share a correlating key (event id, pid + time window, session id), merge
them into a single consolidated row that synthesises the fields an investigator wants — who, what
executed, in what context, and whether it succeeded — and carry a `record_count` plus every original
`raw_line` so **100% of the evidentiary record survives**. Decode sub-record payloads into the
merged row rather than leaving them raw (auditd's `PROCTITLE` is a hex-encoded command line; decode
it, per §4A).

**Check for this in every module you touch.** If an artifact's rows share a key and describe steps
of one act, aggregate them. Ask: *would an investigator call this one event or several?* If one,
emit one row.

**Same rule across places:** one matched value (an email, a number, a keyword) seen in many files, records or fields is one hit listing every place (`alsoFoundAt`, `records`, `occurrences`) — never one row per file or per field (`docs/PLAN-HIT-VALUE-AGGREGATION.md`).

### 3. Module architectural requirements

1. **Path exclusions by default.** Every file scanner, YARA module and carving routine takes default
   exclusion rules for stock, unmodified OS system directories — for runtime as much as for clutter.
2. **Filtered parsers.** A parser over an OS-maintained meta-artifact (registry hives, system event
   logs) returns **only entries involving non-default, user-initiated or untrusted software/paths**.
3. **Speed and resource discipline.** Maximum execution speed, low memory, zero cloud/network.
4. **Investigator-centric grouping.** Organise findings by actionable risk and user intent:
   *User Execution & Activity* · *User Files & Storage* · *Network & Communications* ·
   *Persistence & Non-Standard Executables*.

### 4. Column intelligence, usability and noise reduction

Applies to every data schema, report table, column header and module output.

**A. Plain-language column names.** No raw OS field names or cryptic acronyms — never
`dwFileAttributes`, `mft_record_number`, `dwControlFlags`, `szExeName`. Use `File Path`,
`Execution Time`, `User Account`, `File Size`, `Source Folder`. Decode hex flags, bitmasks and raw
epoch timestamps into human-readable values, or show the decoded value alongside the raw one.

**B. Intelligence over raw dumps.** Do not echo database rows. Synthesise actionable forensic
intelligence into the output — derived columns such as:
- `Risk Indicator` / `Anomaly Flag` — "Executed from Temp", "Unsigned Binary", "Non-Standard Path"
- `First/Last Activity Summary`
- `Decoded Command Line` — surfacing obfuscated/base64 content
- `User Context` — SID/UID resolved to a human account name

**Intelligence consultation:** before finalising a schema, ask whether extra derived fields would
lift the module from a data dump to a triage asset. If so, propose them explicitly.

**C. Prune low-value and empty columns.** Drop columns that are static, redundant, or hold the same
value for ~99% of rows (internal handle IDs, standard offsets). Suppress columns that are
predominantly empty/NULL/N-A, unless legally required for chain of custody. Every surviving column
must answer a triage question: **Who did it? What was run? When? Where is the evidence? Why is it
suspicious?**

**Severity stays in the analyzer layer.** A collector still emits `Severity = null` without
exception — a `Risk Indicator` field is a decoded *fact* about the artifact ("path is under
`/tmp`", "binary is unsigned"), never a score. Scoring remains the analyzers' job.

## Non-negotiable technical constraints (Planning.md §3–4)

These apply to every module, always — treat violations as bugs regardless of what a feature request seems to ask for:

- **Read-only, always.** Never create, modify, or delete anything on the target system. No caching to the target disk, no app logs/crash dumps/telemetry in release builds.
- **No timestamp mutation** — accessing an artifact must not change `atime`/`mtime`/`ctime`. Prefer raw volume/sector-level reads over standard OS file APIs where feasible.
- **No hardcoded absolute paths** (`C:\Users\...`) — resolve via `Environment.GetFolderPath(Environment.SpecialFolder.*)` so paths map correctly across Windows/macOS/Linux.
- **Runtime OS gating, not build-time assumptions** — a platform-specific feature (BitLocker extraction, EVTX parsing) must check the runtime OS and cleanly return an empty result set on the wrong platform, never throw or blindly execute.
- **No shell string concatenation for process invocation** — all process spawns use argument arrays to eliminate injection vectors.
- **Ephemeral state only** — the working store is an in-memory/temp-scoped SQLite database wiped on exit. An optional copy of the final fact list (`case.sqlite`, on by default, `--no-db` to skip) is exported ONLY into the operator-chosen report folder, never anywhere else and never to the target. Only that report folder persists.
- **Offline-first** — licensing, report generation, and module logic must work with zero network connectivity. No CDN links, Google Fonts, or any external request anywhere in the shipped product (desktop app or HTML report) — see UI.md §0 and §10.
- **The one permitted network call: the HQ update check** (amended 2026-09-22, superseding the blanket ban above). ForenSight is used in two places, and they have different rules:
  - **On-scene / live triage — zero network, with ONE approved exception.** A scan must never open a socket. Not for licensing, not for telemetry, not for an update check, not "just to see if one is available". `ScanRunner` and every collector, analyzer and report path stay socket-free, and that is enforced, not merely intended.
  - **The exception: the External IP lookup** (`ExternalIpProbe`, macOS and Linux live triage, gateways `os-artifacts-metrics.md` §5 #2 and `live-ioc.md`). It sends one HTTPS GET to a public IP-echo endpoint.
    - It runs only when the operator opts in (`context.ExternalIpOptIn`).
    - It is disclosed in the footprint, and it degrades to zero facts when the machine is offline.
    - The operator kept it on 2026-10-09.
    - Don't add a further exception without the operator's explicit say-so. Any no-socket integrity test must allow for this opt-in path, not quietly drop it.
  - **The second exception: the Android Collector app's adb forward** (`CollectorSession`, Gateway #26, approved by the operator 2026-10-26).
    - The host connects to `127.0.0.1:<port>` — the local end of `adb forward`, which carries the bytes over the USB cable to the app's abstract socket. Loopback only: no network interface, no remote host, and the app holds no INTERNET permission.
    - It runs only in a `--device android:<serial>` scan, is disclosed in the footprint with the port, and is authenticated (a per-run secret; `android-collector/PROTOCOL.md` v2).
    - Any no-socket integrity test must allow exactly this loopback path for `mobile.android`, not quietly drop it.
  - **At HQ — an explicit, operator-clicked "Check for Updates" is allowed**, and only that. This is what Magnet OUTRIDER does (Manage → Check for Updates on an internet-connected HQ workstation, then refresh the field USB from it), and it is the reason customers actually receive fixes instead of staying on the build they were first shipped.

  The rule that keeps both true: **the updater is a separate code path that never runs during a scan, never runs automatically, and never runs without the operator asking.** No background timer, no startup ping, no "phone home on launch". If `triage scan` is running, nothing in the process is allowed to touch the network. A test asserting the scan path opens no socket belongs in the forensic-integrity suite. The offline bundle path (§Part 1 of `docs/PLAN-SHIP-UPDATES-LICENSING-PUBLISHING.md`) remains fully supported for labs that forbid network access on every machine — the online check is a convenience, never the only route.
- **Honest footprint disclosure** — where zero-footprint isn't fully achievable (e.g., Windows prefetch/USBSTOR traces from merely running the exe), document it transparently in the report rather than pretending it doesn't happen.

## The Real-Host Verification Gate — REQUIRED for every OS-specific collector

**A passing test suite does not mean a collector works.** This codebase's correct-for-forensics rule —
*degrade to empty and disclose, never throw* — means a **broken collector and a correct-but-empty
collector are indistinguishable**: no exception, no failed test, just "nothing found", which is a
legitimate forensic result. Synthetic-fixture tests build their own directories and therefore never
touch the real OS path, so they pass either way. **This class of bug is invisible by construction.**

It has already shipped through all three gates undetected. `FsEventsCollector` read `/.fseventsd`
(committed 2026-07-30, `806e86d`) — a path that does not exist on any Catalina+ Mac, because the store
lives on the Data volume and is **not** firmlinked to `/`. It returned zero facts on every modern Mac
for a week, silently, having passed test-engineer, code-reviewer and security-auditor.

**So, before ANY OS-specific collector is reported as done:**

1. **Run it on the real host** via the CLI (elevated if the artifact needs it) and paste the actual
   output. Not a unit test — the real binary against the real machine.
2. **Prove it reached real data**, or that its empty result is *verifiably* legitimate. "It returned
   empty and empty is allowed" is NOT verification — that is exactly what the bug looks like.
3. **Assert every candidate path actually resolves on the host.** A collector whose paths ALL fail
   `Directory.Exists`/`File.Exists` is broken, not empty. Prefer a tripwire test that fails when no
   candidate path resolves on the matching OS (skip cleanly on other OSes).
4. **Never trust an API to enumerate OS locations without checking it on the host.** Verified example:
   `DriveInfo.GetDrives()` on macOS omits `/System/Volumes/Data` *and* reports an unmounted
   `/Volumes/Macintosh HD`. It matches neither the mount table nor reality.
5. **If you cannot run it on the real host** (no sudo, wrong OS), say so plainly and state exactly what
   remains unverified. Do not report it as working.

### macOS specifically — the System/Data volume split

Since Catalina, `/` is the read-only **System** volume and user data lives on a separate **Data**
volume. Some paths are firmlinked back onto `/` and some are not — verified on a real host:

| Path | at `/` | on Data volume |
|---|---|---|
| `.fseventsd`, `.Spotlight-V100`, `.DocumentRevisions-V100` | ❌ MISSING | ✅ EXISTS |
| `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, TCC db, cron tabs | ✅ (firmlinked) | ✅ |

Never assume a macOS artifact is reachable under `/`. `Path.GetRelativePath` also breaks here: a
firmlinked `/Users/x` relative to `/System/Volumes/Data` yields `../../../Users/x` (escapes the
volume) even though both paths are the **same inode**. Resolve the volume actually holding a path with
`stat -f %Sd` → `diskutil info` (see `MacDeletedCollector.ResolveTargetAsync`), except in Gateway #15
modules, which are barred from spawning child processes (`OsArtifactsCliIntegrityTests
.No_gateway15_module_spawns_a_child_process`) — there, name the fixed OS location explicitly.

## Architecture shape

Single-process modular monolith (no microservices, no localhost API surface). One-directional data flow:

```
Target System → Collectors → Ephemeral in-memory store → Analyzers → Report Generator → Static HTML
```

- **Collectors** (`src/ForenSight.Modules/{windows,macos,linux,crossplatform}`) extract structured *facts* only — no scoring or judgment calls. Every collector-produced fact carries `Severity = null`, without exception.
- **Analyzers** (`src/ForenSight.Modules/analyzers`) are OS-agnostic and apply correlation/scoring/regex-PII/known-hash matching on top of collected facts. Keep this separation — don't let a collector make a severity judgment, and don't let an analyzer touch the target system directly.
- **Shared parsers live in `common/`**, not duplicated per OS. Before writing a plist/SQLite/LNK/bencode/LevelDB reader, look there — the reader you need probably already exists.
- **Module Registry** does OS detection + filtering; the UI never hardcodes OS checks, it only renders what `ForHost(os, entitlement)` exposes for the detected host OS + license tier + live-vs-offline target.
- **One composition root.** `ModuleRegistration.RegisterDefaults()` is the single place the shipped module set is registered, called identically by the CLI and the GUI. Register a new module there and nowhere else. `Core` **must not** reference `Modules` — where Core needs module behaviour it takes a delegate (e.g. `NoiseClassifierDelegate`).
- **CLI-first**: every module must be invocable/verifiable headlessly before GUI wiring. The GUI is a thin shell over the same CLI-callable registry — no divergent code paths.

  ```bash
  triage scan --module windows.artifacts --target C: --output ./report \
    --case-number 2026-CF-0042 --license ./license.forensight
  ```

  `--case-number` and `--license` are required and have no default. **`--target` is not a search root** — most modules ignore it and read fixed OS locations; only `crossplatform.contentextraction` walks it and `crossplatform.carving` reads it as a raw surface.
- **Live Triage Mode (default) vs. Lab Mode** (`--lab`/`-l` flag): Live Triage does fast hash calc/metadata/high-value-dirs only; Lab Mode unlocks heavy analysis (OCR, document parsers, deep indexing) meant to run later at HQ, not on-scene.

## Tech stack (settled decisions — see Planning.md §12, §14 for the "why not X" reasoning)

- **Backend/logic:** C# / .NET 8+, NativeAOT self-contained single-file publish. Python was tried previously and rejected for packaging/distribution pain — don't reintroduce it.
- **Desktop GUI:** Avalonia UI (XAML + MVVM), not Electron/WPF/Qt.
- **Report output:** static HTML, Tailwind CSS (precompiled) + vendored Chart.js, built via Vite + `vite-plugin-singlefile` into one embedded-resource file (`template.html`), injected with a JSON data blob at generation time in C#. Never load report assets from a CDN.
- **Storage:** SQLite, in-memory/temp-scoped only.
- **Bundling:** per-OS dedicated self-contained binaries (`win-x64`, `osx-arm64`/`osx-x64`, `linux-x64`) via `dotnet publish ... /p:PublishSingleFile=true` — no single universal runtime-detecting binary.

## Design system (UI.md)

Single locked theme: **v2 "Dark Glass"** — cyan/blue accent, glassmorphic cards, horizontal marquee indeterminate progress bar. `UI.md` is the sole source of truth for both the Avalonia desktop GUI and the HTML report; don't reintroduce the green-glass variant that was tried and dropped.

`UI.md` is a locked token source — don't invent new colors, blur values, or hover timings ad hoc. Key rules that are easy to miss:

- Severity has four fixed tiers (Low/Medium/High/Critical) with fixed colors, used identically everywhere (badges, chart segments, table flags) — never recolor per component, and never add a fifth. **Critical carries two separable finding classes on that one tier** — `CriticalFde` (active full-disk encryption or a running encryptor) and `CriticalIoc` (a live indicator: a known-bad image running, or an ESTABLISHED socket to a known-bad endpoint) — rendered in the same color but kept distinguishable in tables and charts.
- Hit severity is two axes (2026-11-12, `docs/HIT-SEVERITY-RULES.md`, code `HitRater.cs`): confidence (points from validation checks: checksum, issuer range, placeholder and sequence vetoes, label context) gives Weak/Plausible/Validated/Confirmed; inherent sensitivity (secret > financial > national ID > contact > technical) picks the tier; a hit outside a user's own file drops one tier, a known-public value is Low, Critical is never used for hits. Each hit records `confidence` and `severity_basis`; case-linked High (watchlist/hash/YARA) is decided elsewhere.
- `backdrop-filter`/blur is for **static chrome only** (sidebar, header, modals, non-live dashboard cards). Any surface that live-updates during a scan (log stream, running counters, progress panel) uses a solid-ish fill with no backdrop-filter, for performance.
- Progress UI must stay genuinely indeterminate — no artificial delays, no hardcoded percentages, no implying a known total when item count is unknown up front.
- Fonts: ONE typeface for text and values alike — SF Pro (system, not bundled) on macOS, Inter (OFL, bundled `.woff2` in the report, embedded TTF in the GUI) on Windows/Linux. No monospace and no IBM Plex anywhere; align digits with `tabular-nums` (operator, 2026-11-13). The bundled font must have verified rendering — declaring a font without confirming it loads was a real bug in a prior build.
- The HTML report needs a `@media print` fallback that flattens glass/blur/glow for clean evidence-document exports.

## Licensing model (Planning.md §15 — gateway approved, BUILT)

Implemented in `src/ForenSight.Modules/licensing/`. USB-bound offline licensing: device fingerprint
(storage-media controller serial, salted SHA-256) + **Ed25519** signature verification against a
licence file checked with an embedded public key, plus binary self-integrity (self-hash at launch)
and a signed acquirer manifest verified before any RAM acquirer executes.

Treat a change to any of these as a security change, not a refactor:

- **The gate fails closed**, at two independent sites: the CLI at launch, and `ScanRunner` again before it creates `--output`. There is no degraded free tier and no silent default that runs modules. A caller that forgets the argument runs nothing, never everything. Tests opt out through the greppable `UnenforcedLicenseGate.Instance` sentinel — don't add a second way out.
- **Entitlement filtering belongs in the registry**, composed with OS gating in `ForHost(os, entitlement)` — never as per-fact tier checks scattered through module code. That is why Lab tiers are separate module ids (`windows.artifacts.lab`) rather than flags inside their Live siblings.
- **`dev-provisioning.json` holds the Ed25519 private seed and content key.** It is gitignored and must stay off-repo. The public artifacts under `Modules/Resources` (public key, sealed entitlements, signed manifest) are safe to commit.
- **The limitations are stated in the product and must not be softened**: clock rollback is detected, not prevented; a licensed attacker can memory-dump their own valid install; a spoofed known-legitimate serial remains possible. Never describe it as tamper-proof.
