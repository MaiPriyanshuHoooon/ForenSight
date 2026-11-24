# 00 — Orientation: the whole project in one picture

On 15 July 2026 the first commit in this repository was titled, in full, `Planning`. By 28 September,
702 commits later, ForenSight had shipped release `v0.9.5` for six platform builds. It had 19
collector modules and 6 analyzers, an xUnit suite of about 3,500 tests, 25 numbered Gateway Reviews and
a trust-anchor ceremony that produced real production signing keys. That pace is only possible
if you carry the whole system in your head at once, and it is also the pace at which you lose that
picture. This chapter hands it back to you: what the product is, how data moves through it, which
folder holds what, and the order it was built in. Every later chapter goes deep on one part. This one
is the map you check whenever you get lost.

## Learning goals

After this chapter you can:

- Describe in two sentences what ForenSight is, who uses it, and where it runs.
- Draw the one-directional data flow (Target → Collectors → ephemeral store → Analyzers → Report) from memory,
  and name the Core type that implements each arrow.
- Name the three front doors (CLI, Avalonia GUI, HTML report) and explain why only one of them can run a scan
  by itself.
- Explain the licence gate and Live-vs-Lab split well enough to predict which modules a given run executes.
- Find any part of the system in the repository without searching: Core, Modules, Cli, Gui,
  report-template, tests, `docs/decisions`, `sidecar`.
- Tell the story of the build in eight dated phases, and say what each one taught.
- Choose a reading path through the rest of this course that fits what you want to learn.

## Prerequisites

None. This is the entry point. You need basic programming knowledge and a clone of the repository.

---

## 1. Theory, basic → advanced

### 1.1 What a "triage tool" is, in one paragraph

Digital forensics is the recovery and interpretation of evidence from computers. The classic
workflow is slow and thorough. You seize the machine, make a bit-for-bit copy of its disk in a lab, and
spend days or weeks analysing the copy. **Triage** is the opposite end of that trade-off. You run a fast,
targeted, *read-only* collection on the device itself, often at the scene, and it tells you within
minutes whether the device matters and what on it matters most. Medical triage works the same way. You do not operate on
everyone who walks into A&E. You decide quickly who needs attention first. [Chapter 1](01-the-problem-digital-forensics-triage.md)
builds this from first principles.

ForenSight is that kind of tool. `Planning.md` §1 states the operating model in one line:

> investigator plugs a USB drive containing the tool into the target machine → launches the app directly
> from the USB (no install) → selects a scan template or configures one ad hoc → runs the scan with
> real-time progress feedback → reviews flagged findings inside the app → exports/opens a self-contained
> HTML dashboard report in a browser.

Its users are law-enforcement agencies (LEAs), defence, incident responders and forensic investigators.
Its closest commercial analog is **Magnet OUTRIDER**, and `Planning.md` §0.1 says outright that OUTRIDER "carries the most weight in every
comparison".

### 1.2 The five constraints that shape everything

Most software is shaped by its features. ForenSight is shaped by what it must not do. `Planning.md` §3
lists twelve non-negotiables, and five of them do most of the architectural work:

| Constraint | What it forbids | Where it bites |
|---|---|---|
| **Read-only** | Creating, modifying or deleting anything on the target | No caches, no logs, no crash dumps on the suspect's disk |
| **No timestamp mutation** | Changing a file's access/modify/change times by reading it | Raw volume reads instead of normal file APIs; `O_NOATIME` on Linux |
| **Offline-first** | Any network traffic during a scan | No CDN in the report, no licence server, no telemetry |
| **Zero install** | Needing a runtime or installer on the host | Self-contained per-OS binaries run from the USB |
| **Intelligence over dumps** | Handing an investigator 600,000 raw rows | Analyzers, noise filtering, a report built for reading |

Keep these five in mind as you read. Nearly every surprising design choice in this repository follows from one of
them.

### 1.3 The data flow

The architecture is a **single-process modular monolith**. That means one program with no servers, no
microservices and no local API, divided internally into modules with strict boundaries.
[Chapter 2](02-architecture.md) argues for that choice in depth. The data moves in one direction only:

```mermaid
flowchart LR
    T["Target system<br/>(read-only trust boundary)"] -->|raw reads| C["Collectors<br/>ICollectorModule"]
    C -->|Fact, Severity = null| S["Ephemeral store<br/>in-memory SQLite"]
    S -->|every fact| A["Analyzers<br/>IAnalyzerModule"]
    A -->|scored Fact| S
    S --> P["Post-pass<br/>thumbnails · noise classify · drop"]
    P --> F["facts.json<br/>+ SHA-256"]
    P --> R["report.html<br/>single offline file"]
    P --> FP["footprint.json<br/>every side effect"]
```

Read it left to right:

1. **Collectors** read the target and emit **facts**. A fact is one structured observation, such as "USB device
   X was last connected at time Y". A collector never judges. Every fact it emits has `Severity = null`.
2. The **ephemeral store** holds every fact for one run in an in-memory SQLite database that disappears
   when the run ends.
3. **Analyzers** read the facts, never the target. They emit *new* facts that carry a severity (Low,
   Medium, High, Critical).
4. A **post-pass** attaches thumbnails for image findings, classifies OS noise and removes it, then writes
   three files into the case folder on the tool's own drive:
   - `facts.json`, the complete record, hashed after it is written;
   - `footprint.json`, every side effect the tool caused and every capability it chose not to use;
   - `report.html`, one self-contained file you can open in any browser, offline.

Nothing flows back toward the target. `Planning.md` §2.4 puts it as a trust boundary: "every crossing
arrow is a read, never a write."

### 1.4 The three front doors

There are three ways a person touches ForenSight, and they are not equals.

```mermaid
flowchart TB
    subgraph Doors["Front doors"]
        CLI["CLI<br/>forensight / triage scan"]
        GUI["Avalonia GUI<br/>six-screen wizard"]
        HTML["HTML report<br/>opened later, anywhere"]
    end
    CLI --> REG["ModuleRegistry<br/>.RegisterDefaults()"]
    GUI --> REG
    REG --> RUN["ScanRunner.RunAsync<br/>(ForenSight.Core)"]
    RUN --> OUT["case folder:<br/>report.html · facts.json · footprint.json"]
    OUT --> HTML
```

- **The CLI** (`src/ForenSight.Cli`) is the headless surface: `triage scan -m all --target C: --output
  ./cases --case-number 2026-CF-0042 --license ./license.forensight`. Every module had to run here first,
  before it existed anywhere else. That is the **CLI-first** rule from `Planning.md` §19.
- **The GUI** (`src/ForenSight.Gui`) is an Avalonia desktop application. `UI.md` §9 defines its six
  screens: template/case setup, OS and scope, module selection, live scan, licensing, and result handoff.
  It is a **thin shell**. It builds the same registry and calls the same `ScanRunner.RunAsync` the CLI
  calls. There is no second implementation of "run a scan".
- **The HTML report** is the product the investigator actually reads. It is a static file produced by
  Vite from `src/report-template`, embedded in Core as `template.html`, with the run's data injected at a
  single placeholder token. It has no server, no CDN and no network.

Only the first two can *run* a scan. The third is output. It is a front door in the sense that most
people who ever see ForenSight's work will only ever see the report, such as a prosecutor, a supervisor or
an opposing expert.

### 1.5 The licence gate

Before any module runs, a licence must verify. The design is in `docs/decisions/licensing.md`, Gateway #8,
and [Chapter 13](13-licensing-and-cryptography.md) covers it in depth. In short, the licence is a file
signed with **Ed25519**, a modern public-key signature scheme, and verified against a public key embedded
in the binary. It is bound to a salted SHA-256 fingerprint of the USB drive's controller serial number,
so a copied licence file does not work on a different stick.

The architectural point to take away now is **fail closed, twice**:

1. The CLI verifies at launch and exits with code 2 if the licence is refused.
2. `ScanRunner` refuses again, independently, before it creates the output folder. A caller that forgets to
   pass a gate gets an exception, not an unlicensed scan.

The licence also carries a **tier** (`LIVE` or `LAB` since 2026-09-27), and the registry filters modules
by it. Tests opt out through one deliberately named, greppable sentinel, `UnenforcedLicenseGate.Instance`.

### 1.6 Live Triage vs Lab Mode

ForenSight has two operating modes, set by the `--lab` / `-l` flag (`Planning.md` §2.4):

| | Live Triage (default) | Lab Mode (`--lab`) |
|---|---|---|
| Where | On-scene, at the suspect's machine | At HQ, later |
| Time budget | Minutes | Hours |
| File contents | Metadata, headers, bounded samples | Full parsing, OCR, deep indexing |
| Deleted data | Surviving metadata (Recycle Bin, Trash, deleted `$MFT` entries) | Carving raw bytes from unallocated space |

Lab is **additive**, so it runs everything Live runs and then more. Lab capabilities are **separate module
ids** (`windows.artifacts.lab`, `linux.artifacts.lab`, …), not flags inside Live modules. The reason is
licensing: the registry can then filter them by tier in one place. The heaviest Lab capabilities are
**double-gated**. They need `--lab` *and* their own explicit flag (`--carve-unallocated` or `--carve-whole-disk`, `--export-index`,
`--hash-all`).

### 1.7 Advanced: what "done" means here

Most projects treat a green test suite as "done". This one cannot, and the reason is subtle enough to
cover in the orientation.

A forensic collector must **degrade to empty and disclose, never throw**. If Full Disk Access is denied or a
file is locked, it records why and returns no facts, because an empty result is a legitimate forensic
finding ("no USB devices were ever connected"). The consequence is that **a broken collector and a correct
empty collector look identical**. Neither throws and neither fails a test.

This is not hypothetical. `FsEventsCollector` read `/.fseventsd`, a path that does not exist on any macOS
Catalina-or-later machine, because the store lives on the separate Data volume. It returned zero facts on
every modern Mac for a week after commit `806e86d` (2026-07-30), and it passed the test-engineer,
code-reviewer and security-auditor gates. That is why `CLAUDE.md` contains the **Real-Host Verification
Gate**: no OS-specific collector is done until it has run on a real machine and been shown to reach real
data. [Chapter 12](12-testing-and-verification.md) covers it in depth. Keep it in mind whenever you read
a dated verification result in this course. The dates matter because each one is a claim that something
was actually run.

---

## 2. In ForenSight: the practical story

### 2.1 The repository map

| Path | What lives there | Key files to open first |
|---|---|---|
| `src/ForenSight.Core` | The fact model, module registry, ephemeral store, scan runner, report generator, licence *interfaces*, case-number rules | `Fact.cs`, `ModuleRegistry.cs`, `ScanRunner.cs`, `EphemeralFactStore.cs`, `ReportGenerator.cs` |
| `src/ForenSight.Modules` | Every collector and analyzer, plus shared parsers | `ModuleRegistration.cs`; folders `crossplatform/`, `windows/`, `macos/`, `linux/`, `analyzers/`, `common/`, `licensing/`, `search/` |
| `src/ForenSight.Cli` | The command-line surface (`scan`, `list-modules`, `filter`, `search`, `license`, `update`, …) | `Program.cs` |
| `src/ForenSight.Gui` | Avalonia shell, MVVM view-models, the six screens | `ViewModels/MainWindowViewModel.cs`, `ViewModels/LiveScanViewModel.cs` |
| `src/report-template` | Vite + Tailwind + Chart.js front end, built into one `template.html` | `src/main.js`, `vite.config.js` |
| `tests/ForenSight.Tests` | xUnit: `Functional/`, `ForensicIntegrity/`, `Gui/` | `ForensicIntegrity/OsArtifactsCliIntegrityTests.cs` |
| `docs/decisions/` | Every Gateway Review, approved, amended and declined | `os-artifacts-metrics.md` (#1, the template for all the rest) |
| `docs/manual/` | The product manual: install, CLI, GUI, report, architecture, soundness, validation, packaging | `13-architecture.md`, `14-forensic-soundness.md` |
| `sidecar/` | Operator-supplied inputs shipped on the USB: `keywords/`, `keywords-regex/`, `hashsets/`, `yara/`, `yara-rules/`, `acquirers/`, `ocr/`, `oui/`, `crypto-addresses/` | `manifest.json` |
| `tools/vm-seed/` | Scripts that seed test VMs with known evidence and run real-host verification | `verify-windows-module.sh`, `verify-linux-module.sh` |

A few size markers help you calibrate. `src/` holds about 83,000 lines of C# across roughly 300 files.
The tests add about 55,000 more. `ModuleRegistration.cs`, the file that lists every shipped module, is
54 lines long.

Note one small drift you will meet repeatedly in this course: `CLAUDE.md` says "5 analyzers", but
`ModuleRegistration.cs` now registers six. `CarvedNameAnalyzer` (R3-6) was added on 2026-09-21. The code is
the source of truth for *what is*. `Planning.md`, `UI.md` and the gateways are the source of truth for
*what must be*.

### 2.2 The module set, grouped

`src/ForenSight.Modules/ModuleRegistration.cs:20-53` registers, in order:

| Group | Module ids |
|---|---|
| Cross-platform collectors | `crossplatform.osmetrics`, `.browser`, `.filecategory`, `.encryption`, `.liveioc`, `.ramacquisition`, `.contentextraction` (Lab), `.deletedfiles`, `.carving` (Lab) |
| Windows | `windows.artifacts`, `windows.artifacts.lab`, `windows.eventlogs`, `windows.eventlogs.lab` |
| macOS | `macos.artifacts`, `macos.artifacts.lab` |
| Linux | `linux.artifacts`, `linux.artifacts.lab`, `linux.containers`, `linux.containers.lab` |
| Analyzers | `analyzers.keywordhash`, encryption severity, live IoC, OS-artifact risk, carved-name, machine posture (last) |

The GUI and CLI never check the OS themselves. They call `registry.ForHost(os, entitlement)` and show
whatever survives. On a Mac, the Windows modules simply don't appear.

### 2.3 The timeline: how it was built

The table below is derived from `git log --reverse --date=short` (702 commits, 2026-07-15 → 2026-09-28)
and the `docs/HANDOFF-SESSION-*.md` files. Commit counts per day ranged from 1 to 37. The busiest days,
37 on 2026-09-06 and 35 on 2026-09-02, were both noise-programme days, not feature days.

```mermaid
timeline
    title ForenSight, 15 Jul – 28 Sep 2026
    Phase 1 (Jul 15–19) : Planning.md : skeleton Core/CLI/report/GUI : first modules
    Phase 2 (Jul 22–Aug 13) : RAM capture, licensing : Lab Mode, deleted files, carving : per-OS filesystem artifacts : GUI live scan
    Phase 3 (Aug 14–19) : first VMs : real-host verification : Gateway #19 noise
    Phase 4 (Aug 21–31) : EVTX, journald, containers : ext4/xfs/btrfs, Spotlight : ForenRam driver
    Phase 5 (Sep 1–7) : scale : Forensic Relevance Standard : noise playbook
    Phase 6 (Sep 8–22) : noise rounds on 3 OSes : survival gates : relevance test §1a/§1b
    Phase 7 (Sep 23–27) : updates, ceremony : GUI-first packaging : v0.9.0–0.9.4
    Phase 8 (Sep 27–28) : $I30 walk, parallel scan : v0.9.5
```

**Phase 1 — Planning and a walking skeleton (15–19 July).** The first day produced `Planning`,
`agents and backend execution`, `feat: report ui` and `feat: avalonia gui`. By the end of day one the
whole pipeline existed end to end, with a CLI, a report and a GUI. Gateway #1 (OS Artifacts) was approved the same
day, 2026-07-15. By 19 July there were browser history (Gateway #2), suspicious files / file category
(#3), PII + keyword + hash hits (#4), encryption/FDE (#5) and a first forensic-integrity test suite. *Lesson:*
build the thinnest end-to-end path first. Every later module plugged into a pipeline that already
produced a report.

**Phase 2 — Capability build-out (22 July – 13 August).** Live IoC (#6, 22 July). RAM capture on all three
OSes with vendored AVML and WinPmem (#7, 24–25 July). USB-bound licensing (#8, 25 July). Lab Mode arrived
with OCR (#9) and a persistent search index (#10) on 27 July. Deleted-file recovery (#11) and unallocated
carving (#12) followed on 28 July, filter search and smart match (#13) on 30 July, and the filesystem and system artifacts for
all three OSes (#15) also on 30 July. Critical hits with thumbnails (#16), the GUI live scan (#17), the logo, FileVault
snapshot recovery, browser deleted/incognito history, the active network sweep, EXIF, zip scanning and Wi-Fi
passwords came after. *Lesson:* this phase was nearly all synthetic-fixture testing, and the next phase showed how much
that had hidden.

**Phase 3 — First contact with real machines (14–19 August).** `feat: windows + linux testing VM script
added` (14 August) was followed on 15 August by 17 commits, most of them fixes. Two of the titles tell the story:
`fix: raw volume reader resolved zero paths, so every locked artifact was lost` and `fix: unimplemented OS
Artifacts collectors returned a silent zero`. The P5 timestamp check recorded **0 of 51 artifacts
mutated**. On 16 August the Linux elevated census proved no collector writes outside `--output`. Gateway #19
(noise reduction) was drafted and built the same day, after a full-system scan produced a 177 MB report.
The tool also became **elevated-only** that day, as an amendment to Gateway #1. *Lesson:* the Real-Host Verification Gate was born
here, out of bugs that no unit test could see.

**Phase 4 — Depth per OS (21–31 August).** Windows event logs (#20), ShellBags, UserAssist, BAM, and
`$UsnJrnl` made to work on real NTFS. Linux got journald LZ4/ZSTD decoding, Docker/Podman containers (#21),
full ext4 deleted-file paths and xfs/btrfs recovery. macOS got the Spotlight store (#22, format derived on a real host),
QuickLook thumbnails, and in-process decryption of System-keychain Wi-Fi keys. The browser module gained SNSS
session parsing and "sites missing from history". Two analyzers arrived: the crypto watchlist and Machine Posture.
On 28 August the project replaced a third-party Windows memory acquirer with **ForenRam**, its own kernel driver
built in six commits. Two proposals were **declined**: snapshot creation for QuickLook (23 August) and
browser/network temporal correlation (#23, 26 August). *Lesson:* a declined gateway is a result. The
reasoning is kept so nobody has to rediscover it.

**Phase 5 — Scale and the Forensic Relevance Standard (1–7 September).** The measurement that drove this
phase is in `docs/HANDOFF-SCAN-PIPELINE-PERF.md`. A full Windows Lab sweep took **1,507 s**, produced **683,569 facts**, peaked at
**~4.8 GB** of memory and wrote a **620 MB `facts.json`**. Three filesystem enumerations made up **98.96%** of those facts. The
work that followed streamed `facts.json`, batched inserts, added collection scope (#24) and, on 2 September,
adopted the **Forensic Relevance Standard**, the rule that output must surface *user intent and attacker
execution* rather than OS churn. The Linux "installed applications" fix came the same day. The noise-reduction
playbook was written on 6 September, and macOS round one was built and verified on 7 September. *Lesson:*
volume is a correctness problem as well as a performance problem, because an investigator cannot read
600,000 rows.

**Phase 6 — The noise programme, three OSes (8–22 September).** A disciplined loop repeated per OS:
measure a real sweep, plan rules against it, build them, re-sweep, and run a **survival gate** proving planted
evidence still appears. Results quoted in the handoffs: Linux round two **15,413 → 8,937 facts
(−42%)**. Windows baseline **137,970** facts on the real x64 laptop, then **89,850**, then the Timeline alone
**25,741 → 10,923**. macOS M0 measured **85.4% noise removed**. Two rules were written into `CLAUDE.md` on
13 September. §1a says the relevance test is *direct user interaction*, not a user path. §1b says a filter must key on the
object or the actor, never the writer. x64 RAM capture was verified on real hardware the same day, and
DumpIt was dropped. *Lesson:* filter on signals the OS already maintains, and measure every rule on
a real host before believing it.

**Phase 7 — Shipping (23–27 September).** Dynamic versioning, offline signed update bundles with rollback,
the licence round trip (request → issue → ledger), the GUI Licensing tab, and on 24 September the
**trust-anchor ceremony** that generated production keys, air-gapped. Packaging was reshaped around the GUI.
Releases `v0.9.0` and `v0.9.1` shipped on 26 September, and `v0.9.2`–`v0.9.4` on 27 September, across six runtime IDs
(win-x64, win-arm64, linux-x64, linux-arm64, osx-x64, osx-arm64). Licence tiers became LIVE/LAB. The HQ
update check was written into `CLAUDE.md` as the *one* permitted network call, and only when an operator
clicks it. *Lesson:* distribution, signing and CI are a phase of their own, not an afterthought.

**Phase 8 — Performance (27–28 September).** Windows path lookups moved from building a full `$MFT` index
to walking NTFS `$I30` directory indexes. Collectors began running **in parallel** with resource classes, and
the `$MFT` was bulk-read in large chunks. `v0.9.5` shipped on 28 September. Measured on the Windows VM,
`crossplatform.osmetrics` dropped from **97 s to ~20 s**, `windows.artifacts.lab` from **306 s to 173 s**, and the
quick-triage template from **80 s at one module at a time to 63 s at four**. *Lesson:* measure first,
then fix the read shape before adding threads.

### 2.4 How work was organised

This was built by one developer orchestrating AI agents. `CLAUDE.md` and the handoffs describe a
settled split. A planning model reads a real sweep and proposes rules with measured counts. A coding model
implements approved rules. The main session drives, re-verifies every number itself and commits.
`docs/HANDOFF-SESSION-2026-09-13.md` records why: "**Do not trust a subagent's numbers.** Verified failures
this session: one agent reported '0 failed' when the suite was not green". [Chapter 15](15-process-and-ai-agents.md)
covers this in depth.

---

## 3. In the code

Three short excerpts show the whole architecture in miniature.

**The single composition root.** `src/ForenSight.Modules/ModuleRegistration.cs:18-23`:

```csharp
public static class ModuleRegistration
{
    public static ModuleRegistry RegisterDefaults(this ModuleRegistry registry)
    {
        registry.Register(new OsMetricsModule());
        registry.Register(new BrowserArtifactsModule());
```

An *extension method* (C#'s way of adding a method to an existing type from outside it) on `ModuleRegistry`.
Both front doors call it identically. `src/ForenSight.Cli/Program.cs:11`:

```csharp
var registry = ModuleRegistry.CreateDefault().RegisterDefaults();
```

and `src/ForenSight.Gui/ViewModels/MainWindowViewModel.cs:19`:

```csharp
private readonly ModuleRegistry _registry = ModuleRegistry.CreateDefault().RegisterDefaults();
```

One list of modules, so the two front doors cannot fall out of sync with each other.

**The unit of data.** `src/ForenSight.Core/Fact.cs:61-66`:

```csharp
public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields,
    Severity? Severity = null);
```

Five fields. `SubArtifact` ("USB History", "Prefetch") drives the report's navigation. `Fields` is an ordered
string dictionary rather than a typed schema per artifact. [Chapter 2](02-architecture.md) weighs that trade-off.
`Severity` defaults to null, and collectors leave it that way.

**The one scan path.** `src/ForenSight.Cli/Program.cs:776-782` (abridged):

```csharp
var result = await ScanRunner.RunAsync(
    modules, registry.Analyzers, target, output, lab, progress, footprint, cancellationToken, sidecar,
    /* … opt-in flags … */
    noiseClassifier: ForenSight.Modules.Analyzers.AnalysisPostPass.Apply,
```

The GUI makes the same call from `src/ForenSight.Gui/ViewModels/LiveScanViewModel.cs:421`. `ScanRunner`
lives in Core, and Core does not reference Modules. That is why the noise classifier arrives as a function argument
(`noiseClassifier:`) and not as a direct call.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Triage | Fast, targeted, read-only collection to decide what matters first | The product's whole purpose; `Planning.md` §1 |
| Target | The machine being examined, i.e. the suspect's or victim's computer | `--target`; the read-only trust boundary |
| Fact | One structured observation with module, sub-artifact, fields, optional severity | `src/ForenSight.Core/Fact.cs` |
| Sub-artifact | A named evidence type inside a module ("USB History") | `Fact.SubArtifact`; report navigation |
| Collector | Code that reads the target and emits facts, never scores | `ICollectorModule` |
| Analyzer | Code that reads facts and emits scored findings, never touches the target | `IAnalyzerModule` |
| Ephemeral store | Run-scoped in-memory database, wiped on exit | `EphemeralFactStore` |
| Composition root | The one place a program wires its parts together | `ModuleRegistration.RegisterDefaults()` |
| Footprint log | A record of every side effect and every deliberate non-action | `footprint.json`, `FootprintLog` |
| Live Triage / Lab Mode | Fast on-scene mode vs heavy HQ analysis mode | `--lab`; `*.lab` module ids |
| Gateway Review | Mandatory research-and-options document approved before a module is coded | `docs/decisions/`, `Planning.md` §0.1 |
| Sidecar | Reference data shipped beside the binary on the USB (hash sets, YARA rules, OCR) | `sidecar/` |
| Real-Host Verification Gate | Rule that OS collectors must be run on a real machine before "done" | `CLAUDE.md` |
| Elevated | Running with administrator/root rights | Required; Gateway #1 amendment, 2026-08-16 |
| RID | .NET Runtime Identifier naming a platform build, e.g. `osx-arm64` | Release matrix, six RIDs |

---

## 5. What we could have done differently

**A slower first day.** Building the skeleton (Core, CLI, report, GUI) on day one was right. Building the
GUI on day one was probably early. The GUI was restyled and rewired repeatedly (live scan in July,
streaming live facts on 10 September, parallel-scan awareness on 28 September) because the engine
underneath kept changing shape. KAPE, a reference point from the same field, has a GUI (`gkape`) that is literally a
command-line builder for the CLI. That is the most extreme version of "thin shell", and it would have
cost less churn here.

**Real hosts from week one.** Phase 3's flood of fixes, such as "every locked artifact was lost" and "a silent
zero", were all bugs that had existed since Phase 2. Seeding a VM before writing the second
collector would have caught them weeks earlier. A green test suite over synthetic fixtures cannot tell a broken
collector from a correctly empty one, and only a real host can (see [Chapter 12](12-testing-and-verification.md)).

**The noise standard up front.** The Forensic Relevance Standard arrived on 2 September, after most
collectors were written. Retrofitting it took about three weeks of rounds across three OSes. If the
"would this row exist if the person had been asleep?" test from `CLAUDE.md` §1a had been in `Planning.md`, most
collectors would have been written filtered. Magnet OUTRIDER's own pitch is a small set of high-value
outputs, which is the same instinct.

**Docs that track code.** The architecture manual (`docs/manual/13-architecture.md` §13.7) still says the
noise stage "adds two fields; drops nothing", but since 2026-09-11 `ScanRunner.DropSystemNoise` removes
stamped noise *before* `facts.json` is written. When the policy changed, the prose was not updated. See the
common mistakes below.

---

## 6. Common mistakes & how we caught them

| Mistake | How it was caught | Commit / source |
|---|---|---|
| macOS FSEvents read `/.fseventsd`, which doesn't exist on Catalina+ | Real-host run, zero facts on a Mac with heavy activity | `806e86d` (the bug); `CLAUDE.md` Real-Host Gate |
| Raw volume reader resolved zero paths, so every locked Windows artifact was silently lost | First Windows VM sweep, 15 August | `fix: raw volume reader resolved zero paths…` |
| Unimplemented OS Artifacts collectors returned "nothing found" instead of "not implemented" | Same sweep; empty looked legitimate | `fix: unimplemented OS Artifacts collectors returned a silent zero` |
| `-t C:` walked the tool's working directory, not the volume (a bare drive letter is drive-*relative* on Windows) | Windows VM sweep, 1 September | `fix(scan): "-t C:" walked the tool's working directory…` |
| A subagent reported a green suite that wasn't | Main session re-ran the suite itself | `docs/HANDOFF-SESSION-2026-09-13.md` |
| Docs claimed noise stays in `facts.json` after the policy changed | Footprint wording audit | `fix: footprint no longer claims stamped noise stays in facts.json` (13 September) |

---

## 7. How to read this course

Pick a path. All paths start here.

```mermaid
flowchart TD
    O[00 Orientation] --> P1[01 The problem]
    P1 --> A[02 Architecture]
    A --> W[03 Windows internals]
    A --> M[04 macOS & Linux internals]
    W --> N[05 Signal vs noise]
    M --> N
    N --> AN[06 Analyzers]
    AN --> R[07 Report frontend]
    R --> G[08 Desktop GUI]
    A --> PF[09 Performance]
    PF --> CC[10 Concurrency]
    A --> FI[11 Forensic integrity & security]
    FI --> T[12 Testing & verification]
    FI --> L[13 Licensing & crypto]
    T --> B[14 Build & release]
    B --> PR[15 Process & AI agents]
```

| If you want to… | Read |
|---|---|
| Rebuild the product from scratch | All, in order |
| Defend it in an interview in a week | 00 → 01 → 02 → 05 → 11 → 12 → 15 |
| Learn OS forensics | 01 → 03 → 04 → 05 |
| Learn systems/performance engineering | 02 → 09 → 10 → 12 |
| Learn secure distribution | 11 → 13 → 14 |
| Learn how to run AI agents on a real project | 00 §2.4 → 12 → 15 |

Two habits make this course work. First, keep the repo open. Every `path:line` reference is real, so
open it. Second, answer the self-check before moving on. If you can't answer a question, re-read that section.

---

## 8. Self-check

1. In one sentence, what is ForenSight and who uses it?
   <details><summary>Answer</summary>An on-site, air-gapped, rapid, read-only triage tool run from a USB drive, used by law enforcement, defence, incident responders and forensic investigators to surface user intent and attacker execution in minutes.</details>

2. Name the five stages of the data flow in order.
   <details><summary>Answer</summary>Target → Collectors → ephemeral store → Analyzers → Report generator (with a post-pass writing facts.json, footprint.json and report.html).</details>

3. What value does `Fact.Severity` have on every collector-produced fact?
   <details><summary>Answer</summary>null. Only analyzers set a severity, and they do it on new facts they emit.</details>

4. Which of the three front doors cannot run a scan, and why is it still called a front door?
   <details><summary>Answer</summary>The HTML report. It is output, but it is the surface most people ever see: supervisors, prosecutors, opposing experts.</details>

5. Where is the one list of shipped modules, and who calls it?
   <details><summary>Answer</summary>`ModuleRegistration.RegisterDefaults()` in `src/ForenSight.Modules/ModuleRegistration.cs`, called identically by the CLI's `Program.cs` and the GUI's `MainWindowViewModel`.</details>

6. Why is Lab functionality shipped as separate module ids instead of flags on Live modules?
   <details><summary>Answer</summary>So the registry can filter Lab capabilities by licence tier in one place (`ForHost(os, entitlement)`), not through scattered per-fact tier checks.</details>

7. The licence check happens in two places. Name them and say why two.
   <details><summary>Answer</summary>At CLI launch, and again in `ScanRunner` before it creates `--output`. The second catches any in-process caller (GUI, tests, future code) that skips or forgets the first. The gate fails closed.</details>

8. Why can't a green test suite prove a collector works?
   <details><summary>Answer</summary>Collectors degrade to empty-and-disclose rather than throwing, so a broken collector and a legitimately empty one look identical. Synthetic fixtures build their own directories and never touch the real OS path.</details>

9. Which phase of the build had the most fix commits, and what event triggered it?
   <details><summary>Answer</summary>Phase 3 (mid-August), triggered by the first real VM sweeps. 15 August alone had 17 commits, mostly fixes to bugs that synthetic tests had hidden.</details>

10. What fraction of a 683,569-fact Windows Lab sweep came from three filesystem enumerations, and why did that matter?
    <details><summary>Answer</summary>98.96%. The cost and the unreadability were both driven by file count, which motivated collection scope, streaming output and the noise programme.</details>

11. What is the only permitted network call in the product, and under what conditions?
    <details><summary>Answer</summary>An operator-clicked "Check for Updates" at HQ. It never runs during a scan, automatically or at startup. (`--external-ip` and the active network sweep are separate opt-in, off-by-default scan flags that are disclosed when used.)</details>

12. `CLAUDE.md` says 5 analyzers. How many does the code register, and what does that teach you about sources of truth?
    <details><summary>Answer</summary>Six (CarvedNameAnalyzer was added). Code is the truth for what is; Planning.md, UI.md and the gateways are the truth for what must be. Prose drifts.</details>

---

## 9. Hands-on exercises

1. **List what your host sees.** Build (`dotnet build ForenSight.sln -c Release`) and run
   `dotnet run --project src/ForenSight.Cli -- list-modules`. Compare the list with
   `ModuleRegistration.cs` and explain every module that is missing on your OS.
2. **Trace a fact end to end.** Pick `crossplatform.osmetrics`. Find where it constructs a `Fact`, follow
   it into `EphemeralFactStore.Add`, find where `ScanRunner` reads it back (`factStore.All()`), and find the
   placeholder token (`__FORENSIGHT_DATA_JSON__`) in `ReportGenerator.cs` where it enters the HTML.
3. **Rebuild the timeline yourself.** Run `git log --reverse --date=short --format='%ad %s' | cut -c1-10 | uniq -c`
   and find the three busiest days. Read their commit titles and name the phase each belongs to.
4. **Read one gateway.** Open `docs/decisions/os-artifacts-metrics.md`, the first one and the template for the
   rest. Find the five §0.1 steps, the recommended option, and the two amendments made on 2026-08-16.
5. **Open a real report.** If `vm-results/` holds a scan, open its `report.html` offline and find the Scan
   Integrity view. Compare its facts-file SHA-256 against `shasum -a 256 facts.json`. Only use test data, never evidence.

---

## 10. Further reading

- [Magnet OUTRIDER product page](https://www.magnetforensics.com/products/magnet-outrider/). The closest analog; read what it promises and compare it with ForenSight's module list.
- [RFC 3227 — Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227). The short, foundational IETF document behind "order of volatility" and "don't alter timestamps".
- [NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final). Covers the collection → examination → analysis → reporting process ForenSight compresses into one run.
- [KAPE documentation](https://ericzimmerman.github.io/KapeDocs/). The best-known free triage tool; its "targets vs modules" split mirrors ForenSight's collector/analyzer split.
- [Velociraptor documentation](https://docs.velociraptor.app/). An open-source endpoint collection platform; useful to contrast a server-based fleet tool with a single-machine USB tool.
- [Martin Fowler — MonolithFirst](https://martinfowler.com/bliki/MonolithFirst.html). The short argument behind choosing a modular monolith.
- [Mark Seemann — Composition Root](https://blog.ploeh.dk/2011/07/28/CompositionRoot/). The pattern `RegisterDefaults()` implements.
- [Avalonia documentation](https://docs.avaloniaui.net/). The GUI framework's own docs, for when you reach Chapter 8.
