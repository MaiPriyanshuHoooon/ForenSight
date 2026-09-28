# 02 — Architecture: one process, one direction, one list of modules

In early September a full Windows Lab sweep peaked at about **4.8 GB** of memory, and the fix was one
line: `analysisContext = null;`. The analyzers had finished, but a reference to the pre-analysis snapshot of
**683,569 facts at about 2.4 KB each** was still held across an `await`, so two full copies of the evidence sat in RAM
at once. That bug, and its one-line fix, only make sense once you know the shape of the system. There is one process,
one scan pipeline, facts flowing in one direction through an in-memory store, collectors that never judge
and analyzers that never touch the disk. This chapter builds that shape from first principles. It explains why each
boundary exists, how the code enforces it, and what was considered and rejected along the way.

## Learning goals

After this chapter you can:

- Compare microservices, a plain monolith and a **modular monolith**, and say why the last fits an on-scene
  forensic tool.
- Describe the `Fact` model and defend its "property bag" design against a typed schema per artifact.
- Explain the collector/analyzer split, why `Severity` is always null from a collector, and how the type
  system makes an analyzer unable to reach the target.
- Trace a scan through `ScanRunner.RunAsync` stage by stage and explain the four orderings that are
  load-bearing.
- Explain the **composition root** (`ModuleRegistration.RegisterDefaults`) and the dependency rule "Core
  must not reference Modules", including how delegates such as `NoiseClassifierDelegate` get around it.
- Explain how `ModuleRegistry.ForHost(os, entitlement)` composes OS gating and licence gating, and why Lab
  tiers are separate module ids.
- Justify the tech stack (C#/.NET, Avalonia, static HTML, in-memory SQLite, per-OS binaries) against the
  rejected alternatives, and say honestly where the shipped build still differs from the plan (NativeAOT).

## Prerequisites

- [Chapter 0 — Orientation](00-orientation.md), for the data flow and repository map.
- [Chapter 1 — The problem](01-the-problem-digital-forensics-triage.md), for read-only, order of
  volatility and chain of custody, which motivate most of the constraints here.

---

## 1. Theory, basic → advanced

### 1.1 What "architecture" means here

Software architecture is the set of decisions that are **expensive to change later**. That includes how the
system is split into parts, how the parts communicate, what may depend on what, and where data lives. For
ForenSight those decisions are forced mostly by constraints, not features:

| Constraint (from `Planning.md` §3–4) | Architectural consequence |
|---|---|
| Runs from a USB stick, no install | One self-contained executable per OS; no services, no runtime install |
| Read-only, no writes to target | All state in memory; only `--output` on the tool drive is writable |
| Offline | No server, no network dependency, report opens from disk |
| Defensible in court | Simple, explainable data flow; audit log of every side effect |
| Speed | In-process calls, no serialisation between parts, parallelism inside one process |
| Three OSes, one codebase | OS-specific code isolated behind a registry and runtime checks |

### 1.2 Monolith, microservices, modular monolith

**A monolith** is one deployable program. Every part runs in the same process and calls the others directly.
**Microservices** split a system into many small programs that talk over the network, usually HTTP or a message
queue, and are deployed and scaled independently.

Microservices buy independent deployment, independent scaling and team autonomy. They pay with network
latency, partial failures, distributed data, service discovery and operations overhead. Martin Fowler's
*MonolithFirst* observes that almost every successful microservice system started as a monolith that grew
too big, and that systems built as microservices from scratch often "ended up in serious trouble."

A **modular monolith** takes the best of both. It is one deployable, but internally split into modules with enforced
boundaries: who may reference whom, and which interfaces cross them. Shopify is the well-known large-scale example,
evolving its Rails monolith into components with statically checked boundaries.

For ForenSight the choice is not close. Every microservice benefit is irrelevant: one operator, one machine,
one run. Every microservice cost is actively harmful. `docs/manual/08-architecture.md` §8.1 says:

> The absence of a local API surface is a security property, not a simplification: a forensic tool that
> opens a listening socket on a seized machine has added an attack surface to the evidence.

`Planning.md` §2.4 adds the courtroom angle: "no localhost API surface to secure or explain in court."

### 1.3 Boundaries inside one process: layers and the dependency rule

Inside a monolith, the main tool for keeping modules apart is the **dependency rule**. Source-code
dependencies point in one direction only, towards the more stable and abstract parts. In .NET that is enforced
by *project references*: if project A does not reference project B, code in A cannot name B's types, and the
compiler says so.

ForenSight's projects form this graph:

```mermaid
flowchart BT
    Core["ForenSight.Core<br/>Fact, ICollectorModule, IAnalyzerModule,<br/>ModuleRegistry, ScanRunner, EphemeralFactStore,<br/>ReportGenerator, licence interfaces"]
    Modules["ForenSight.Modules<br/>every collector & analyzer,<br/>common/ parsers, licensing/, search/"]
    Cli["ForenSight.Cli"]
    Gui["ForenSight.Gui"]
    Tests["ForenSight.Tests"]
    Modules --> Core
    Cli --> Core
    Cli --> Modules
    Gui --> Core
    Gui --> Modules
    Tests --> Core
    Tests --> Modules
```

Arrows mean "references". **Core references nothing in the solution.** That single fact gives you three
properties:

1. The contracts (`Fact`, `ICollectorModule`, `IAnalyzerModule`) cannot accidentally depend on a particular
   artifact parser.
2. The scan pipeline (`ScanRunner`) is written only against interfaces, so it cannot special-case a module.
3. Any new front door (a future server-less batch runner, a test harness) reuses Core without dragging in parsers.

The cost is that when Core genuinely needs a behaviour that lives in Modules, it cannot call it. The answer,
covered in §1.8, is **inversion via delegates**.

### 1.4 The plugin/registry pattern

A **registry** is a runtime list of implementations of an interface, which callers query instead of
hard-coding. This is sometimes called the plugin pattern. ForenSight's `ModuleRegistry` holds every
`ICollectorModule` and `IAnalyzerModule`, and answers one question: *which modules apply here?* The UI and
CLI render whatever it returns and never check the OS themselves (`Planning.md` §5: "The UI never hardcodes
OS checks").

Why not `if (OperatingSystem.IsWindows())` in the GUI? Because then OS knowledge lives in two places, the module
and the UI, and they drift. With a registry, each module declares its own `SupportedOs` and the filter lives in
exactly one method.

### 1.5 The composition root

A **composition root** (Mark Seemann's term) is the single place in an application where the object graph is
assembled, where concrete implementations are chosen and wired together. Everything else receives its
dependencies and never constructs them. The benefit is that "what is in this build" is answerable by reading
one file.

ForenSight's composition root is `ModuleRegistration.RegisterDefaults()`, an extension method in Modules that
registers every shipped module onto a `ModuleRegistry`. Why is it in Modules and not in Core? Because Core
cannot reference Modules (§1.3). Why is it not in the CLI? Because then the GUI would need a copy, and
two copies of a module list is exactly the divergence `Planning.md` §19 forbids ("no divergent code paths").
So it is one method, in the one project both front doors already reference, called identically by both.

### 1.6 Pipes and filters, one direction

The scan is a **pipes-and-filters** pipeline, a classic architectural style in which data passes through a
sequence of processing stages, each consuming the previous stage's output. The stages here are
collect → analyze → post-process → persist → render. The defining rule is `Planning.md` §2.4's
**strict one-directional data flow**: nothing flows back toward the target.

One-directionality also shapes what each stage *may see*:

- A **collector** sees the target (through `CollectionContext`) and nothing downstream.
- An **analyzer** sees the collected facts (through `AnalysisContext`) and **not the target**. The context
  type has no target path at all.
- The **report** sees the final fact list and the footprint, and neither the target nor the store.

Restricting what each stage can see through the types themselves, rather than by convention, is sometimes
called *capability-based design*. A stage cannot misuse what it was never given.

### 1.7 The data model: typed schema vs property bag

There are two broad ways to model heterogeneous evidence, where a USB device, a Prefetch entry and a browser
cookie have nothing in common:

| | Typed schema per artifact | Uniform record + property bag |
|---|---|---|
| Shape | `class UsbDevice { string Serial; DateTime LastSeen; … }` for each | `Fact(ModuleId, SubArtifact, Fields: Dictionary<string,string?>)` |
| Compile-time safety | High | Low: field names are strings |
| Adding an artifact | New type, and every consumer updated | New field names; consumers unchanged |
| Generic consumers (search, PII scan, report) | Need reflection or per-type code | Iterate every field of every fact |
| Serialisation | Per-type contracts | One contract |

ForenSight chose the property bag deliberately. `docs/manual/08-architecture.md` §8.4 names the payoff:
"**Content extraction needed zero analyzer changes** to make document contents searchable — the analyzer was
already iterating every string field." The report renders any artifact without code changes. Its navigation
is generated from the `SubArtifact` values in the data.

The cost is real and you will meet it throughout this course. Field names drift between modules (the browser
module had to be fixed to "file every browser's visit time under one `visit_time_utc` key", 24 August), and a
typo in a field name is a runtime bug, not a compile error. `docs/report-data-contract.md` exists to hold the
shape the front end relies on.

### 1.8 Inversion of control with delegates

When a stable layer (Core) must invoke behaviour from a volatile layer (Modules), you invert the
dependency. Core declares *what shape* of behaviour it needs, and the caller supplies it. In OO terms that is an
interface. For a single function, a **delegate**, C#'s typed function reference, is lighter.

`ScanRunner` needs noise classification, but the classifier loads a rule file and lives in Modules. So Core
declares:

```csharp
public delegate IReadOnlyList<Fact> NoiseClassifierDelegate(
    IReadOnlyList<Fact> facts, HostOs hostOs, DateTimeOffset? staleBefore,
    string sidecarBaseDirectory, FootprintLog footprint);
```

The CLI and GUI pass `AnalysisPostPass.Apply` from Modules. Core never names Modules. A null delegate means
"classification off". The same trick carries the rotational-disk probe for the parallel scheduler.

### 1.9 Fault isolation (bulkheads)

A ship's **bulkheads** are watertight walls, so one breach floods one compartment, not the hull. In software the
term means containing a failure to the smallest unit that can fail. ForenSight processes hostile input (a
suspect's disk can contain deliberately malformed files), so it has three nested bulkheads
(`docs/manual/08-architecture.md` §8.7):

| Level | Code | Scope of a failure |
|---|---|---|
| Sub-artifact | `SubArtifactRunner` | One sub-artifact skipped; siblings unaffected |
| Tier | `ArtifactTierRunner` | One tier aborted; other tiers keep their facts |
| Module / analyzer | `ScanRunner` try/catch | One module skipped; the scan continues |

Each failure becomes a footprint entry. Cancellation is never swallowed: `catch (OperationCanceledException)
when (ct.IsCancellationRequested) { throw; }` appears at every level.

### 1.10 Fail closed

A security control **fails closed** when an error or a missing input results in denial, and **fails open** when it
results in access. The licence gate fails closed twice: at CLI launch, and again inside `ScanRunner` before
the output directory is created. `ModuleRegistry.ForHost(os, entitlement)` throws on a null entitlement rather
than treating null as "no filter". Tests that want no filtering must pass `UnenforcedLicenseGate.Instance`,
which is deliberately named so that `grep` finds every bypass.

### 1.11 Ephemeral state

An **ephemeral** store exists only for the lifetime of one operation. ForenSight uses SQLite with
`Data Source=:memory:`, a database that exists only while a connection to it is open. Disposing the store
destroys it, so nothing is ever written to the target and nothing survives except the exported report folder.

Why a database at all, instead of a `List<Fact>`? Early on, for queryability: filters, counts and a live grid that
polls mid-scan. The measured history in §2 shows that a database brings its own costs, such as locking,
serialisation and per-row commits, and that several of the biggest wins came from working *around* it.

### 1.12 CLI-first, GUI as a thin shell, MVVM

`Planning.md` §19: every module must be "invocable/verifiable headlessly before GUI wiring", and the GUI
is "a thin shell over the same CLI-callable registry." This is **headless-first** design, with three reasons
it matters here:

- **Testability.** A CLI run is a process with arguments and exit codes, so it is scriptable on VMs, in CI and
  in the Real-Host Verification runners.
- **Defensibility.** There is one code path to explain in court, not a CLI path and a subtly different GUI path.
- **Automation.** An examiner can batch it.

The GUI uses **MVVM** (Model–View–ViewModel), the standard XAML pattern. *Views* are declarative markup, and
*ViewModels* hold state and commands that views bind to. The ViewModel is what calls `ScanRunner`.
[Chapter 8](08-desktop-gui-avalonia.md) covers it in depth.

### 1.13 Advanced: concurrency inside the monolith

Microservices get parallelism by running many processes. A modular monolith gets it with threads. Since
0.9.5, `ScanRunner` runs up to `DefaultParallelModules = 4` collectors at once. Modules declare **resource classes**
(`ModuleLoad.VolumeScan`, `BulkOutput`, `VolatileFirst`), and the scheduler never overlaps two holders of the same
resource. RAM capture always runs first and alone. On a rotational disk the cap drops to 1, because parallel
seeks thrash a spinning drive. The facts land in the store in *completion* order, so the runner **restores
registry order** before output ("so output never depends on timing"). That is a determinism requirement a
forensic tool cannot skip: two runs of the same scan should produce comparable files.
[Chapter 10](10-concurrency-and-correctness.md) covers this.

---

## 2. In ForenSight: the practical story

### 2.1 From Planning.md to code: what held and what changed

`Planning.md` §2 drew three Mermaid diagrams before any code existed. Most of what they showed held. Some
did not:

| Planning said | What was built | Why |
|---|---|---|
| Modular monolith, one-directional flow | Held exactly | It was the right call and never needed revisiting |
| Report via "Scriban/RazorLight templating" (§2.1) | A Vite-built `template.html` with **one placeholder token** (`__FORENSIGHT_DATA_JSON__`) replaced by a JSON blob | A server-side template engine was unnecessary once the report became a client-rendered single file. §12.1 already described this pipeline |
| Licensing "RSA-4096 or Ed25519" (§15.1) | Ed25519 | Smaller keys and signatures, fast verification, no parameter choices to get wrong |
| Normal vs admin scan, mirroring OUTRIDER | **Elevated-only** (Gateway #1 amendment, 2026-08-16) | The licence gate already needed elevation, so no unprivileged path was reachable |
| "C#/.NET NativeAOT" (§14) | Self-contained **single-file** publish, *not* NativeAOT | `docs/WHATS-LEFT.md` pkg-4: the VM lacked the MSVC toolchain AOT needs, and cross-publishing timed out; AOT is still open |
| External IP "attempt if online" | Opt-in `--external-ip`, off by default | Egress from a seized machine is a disclosure risk |
| Noise could be "hidden behind a toggle" (Gateway #19 v1) | Noise is **removed** from output, with a scored floor | Operator decision 2026-09-11; `CLAUDE.md` §2a |
| Five analyzers (`CLAUDE.md`) | Six (`CarvedNameAnalyzer` added 2026-09-21) | It needs records that are dropped as noise *after* analysis, so it had to be an analyzer |

The pattern to learn: the **structural** decisions (monolith, one direction, collector/analyzer, registry,
ephemeral store) never moved. The **mechanism** decisions (template engine, AOT, noise policy) moved as
measurement arrived. Good architecture makes the second kind cheap to change.

### 2.2 The collector/analyzer split, and a rule it forced

The split is `Planning.md` §6: "Collectors: extract structured facts only. Analyzers: apply correlation/scoring
rules." `docs/manual/03-concepts.md` §3.3 calls it "the most important rule in the codebase, and it is not
stylistic", and it gives two evidentiary consequences:

1. The scoring rules are an auditable artifact separate from the evidence. You can re-run analyzers over
   `facts.json` without re-touching the disk.
2. A defence expert can challenge the scoring without challenging the collection.

It also produced a subtle bug that shows how strict the separation is. The noise stage keeps any stamped row
that an analyzer "scored". But analyzers never write a severity *onto* the row they describe. They emit a *new*
fact. So the "scored floor" had **never fired**. The measurement recorded in `ScanRunner.cs`: "of 900 facts where
Scored() held, 893 came from analyzers.keywordhash, 6 from analyzers.liveioc, 1 from analyzers.posture, and
ZERO from any collector." The fix (2026-09-18) correlates findings back to rows by **path**, and later by
**hash** too. That was needed because "2,586 of 3,563 deleted $MFT records carry no resolved path." The architecture
was right. What was missing was an explicit correlation key between a finding and its source.

### 2.3 Superseded modules: measured, not assumed

Separate Live and Lab module ids create a new problem: what if both are selected? The obvious rule, "Lab
supersedes Live", was wrong. The comment on `ICollectorModule.SupersededBy` records the measurement.
`windows.eventlogs.lab` *is* a strict superset of `windows.eventlogs` (Logon Events 533/533, Process Execution
124/124, RDP Sessions 37/37, Service Installs 19/19), and running both wrote **721 duplicate facts** into every full
sweep. But `windows.artifacts` and `windows.artifacts.lab` are **disjoint** (Prefetch/Amcache/Shimcache vs the
`$MFT` walks), and a blanket rule "would have silently dropped twelve artifacts." So supersession is declared
**per module, from measurement**, and a skipped module is always disclosed in the footprint.

### 2.4 The store under load

`EphemeralFactStore` started as the simplest thing that worked: one `INSERT` per fact, one connection, one
lock. Real sweeps changed it, and `docs/HANDOFF-SCAN-PIPELINE-PERF.md` lists the waste. Each fact's fields were
"JSON-encoded on insert, decoded on read, encoded for `facts.json`" and encoded again into the report, with
**no wrapping transaction**, so SQLite committed each of 683,569 rows separately. The fixes, all visible in the
code:

- **Batched inserts** in transactions of `InsertBatchSize = 2_000`, with the lock released between chunks
  so the GUI's live poll can interleave.
- **Counts on insert.** A `GROUP BY` for the live "currently collecting" readout was a full table scan, "67ms at
  100k facts and 1,408ms at 1.5M". The GUI polled it every 400 ms while holding the store's lock, so it
  now keeps a dictionary of counts updated on each write.
- **Streaming `facts.json`.** It is written fact by fact rather than serialised to one string. A 620 MB file as a
  .NET string is ~1.24 GB of UTF-16 plus a conversion buffer, "roughly 1.9 GB of transient peak". Since 11
  September it is **JSON Lines**, one fact per line.
- **Releasing the snapshot**, the opening story of this chapter.

The lock itself is marked with a deliberate shortcut comment in `EphemeralFactStore.cs`: "one store-wide lock
… revisit only if a poll measurably stalls a scan". That is an honest acknowledgment of a known ceiling.

### 2.5 The report: one file, one token

The report is built by Vite + `vite-plugin-singlefile` into one `template.html` with all CSS, JS, fonts and
Chart.js inlined, committed to `src/ForenSight.Core/Resources/`, and embedded in Core as a resource. At the end
of a scan, `ReportGenerator` loads it, checks that `__FORENSIGHT_DATA_JSON__` occurs **exactly once** (zero means
a stale template that would silently inject nothing, and two means duplicate islands), and injects the data.
Scaling pressure later split the payload into **one gzip+base64 island per module**, decoded lazily in the
browser. Measured on a real macOS Lab report, a 96,860,877-byte island became 15,898,572 bytes, a 6.09×
reduction. Base64 also makes `<` structurally impossible in the injected text, which strengthens the XSS
defence against hostile file names from the suspect's disk. [Chapter 7](07-report-frontend.md) covers it.

### 2.6 The GUI as a thin shell, and one caller-owned object

The GUI's live facts grid (Gateway #17) needed to read the store *while* a scan was writing it. Rather than add
a second code path, `ScanRunner.RunAsync` gained an optional `store` parameter. With no store (every CLI path)
the runner creates and disposes its own. With a store supplied, "that caller then owns disposal." The pipeline
is identical and only the store's lifetime differs. The same pattern supplies the GUI's "skip this module"
control (`ModuleSkipControl`) and its scan-start instant. The GUI extends the one path through optional
parameters and never forks it.

---

## 3. In the code

### 3.1 The contracts

`src/ForenSight.Core/ICollectorModule.cs:11-22, 60` (abridged):

```csharp
public interface ICollectorModule
{
    string Id { get; }
    string DisplayName { get; }
    IReadOnlySet<HostOs> SupportedOs { get; }
    bool LabOnly => false;
    string? SupersededBy => null;
    ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None;
    Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken);
}
```

- `Id` is a stable dotted id such as `windows.artifacts.lab`. The file's own comment says it "never changes once shipped",
  because templates, licences and scripts refer to it.
- `SupportedOs` is the module's self-declaration for the registry filter.
- `LabOnly`, `SupersededBy` and `LoadFor` are **default interface members** (C# 8+). A module overrides one only when it
  needs to, so adding them did not touch 19 implementations.
- `CollectAsync` takes a `CollectionContext` (target, output dir, progress, footprint, flags) and returns facts.
  Its documented contract: "MUST be read-only toward the target and MUST return an empty result set cleanly on
  an unsupported OS — never throw."

`src/ForenSight.Core/IAnalyzerModule.cs:10-14, 46-60` (abridged):

```csharp
public sealed class AnalysisContext
{
    /// <summary>Every fact collected so far for this run … An analyzer reads this and this alone
    /// — it never opens a target file itself.</summary>
    public required IReadOnlyList<Fact> Facts { get; init; }
    // … LabMode, Progress, Footprint, SidecarBaseDirectory, SidecarDigests
}

public interface IAnalyzerModule
{
    string Id { get; }
    string DisplayName { get; }
    Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken);
}
```

Note what is *missing*. `AnalysisContext` has no `TargetPath`, and its doc comment says so: "unlike
`CollectionContext`, there is deliberately no `TargetPath` here". An analyzer's only inputs are facts already in
the store and sidecar files on the tool's own drive. The rule "analyzers never touch the target" is enforced by
what the type exposes, not by code review.

### 3.2 The fact and its severity

`src/ForenSight.Core/Fact.cs:39-46, 61-66`:

```csharp
public enum Severity
{
    Low = 0,
    Medium,
    High,
    CriticalFde,
    CriticalIoc,
}

public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields,
    Severity? Severity = null);
```

- `record` means value equality and immutability by default. `fact with { Fields = … }` creates a *new* fact.
  That immutability caused a real bug: a rewritten fact is a new instance, the store had already saved the old
  one, and both survived (Linux "562 rows for 281 processes"). `SubArtifactRunner`'s `publishLive: false`
  exists to prevent it.
- `Severity?` is nullable and defaults to null. Four UI tiers (`UI.md` §1), with Critical split into two
  **finding classes** (`CriticalFde` for active full-disk encryption or a running encryptor, `CriticalIoc`
  for a live indicator) that render in the same colour but stay separable. The enum's doc comment says "never add
  a fifth tier ad hoc".

### 3.3 The registry: two filters, fail closed

`src/ForenSight.Core/ModuleRegistry.cs:50-71`:

```csharp
public IReadOnlyList<ICollectorModule> ForHost(HostOs? os = null)
{
    var target = os ?? HostOsDetector.Current;
    return _modules.Where(m => m.SupportedOs.Contains(target)).ToArray();
}

public IReadOnlyList<ICollectorModule> ForHost(HostOs? os, IModuleEntitlement entitlement)
{
    ArgumentNullException.ThrowIfNull(entitlement,
        "A licence entitlement is required. Pass a verified entitlement, or UnenforcedLicenseGate.Instance " +
        "for the in-process test harness — a null entitlement fails closed.");
    return ForHost(os).Where(m => entitlement.Allows(m.Id)).ToArray();
}
```

The two filters compose: host OS, then licence. That is why Lab capabilities are separate ids. The
licence says `Allows("windows.artifacts.lab")` in one place, instead of every Lab code path checking a tier.
`HostOsDetector.Current` (`HostOs.cs:27`) is resolved **once, at runtime**, from `RuntimeInformation`. There
are no `#if WINDOWS` compile-time branches.

Registration also rejects duplicate ids (`ModuleRegistry.cs:17-18`), so two modules cannot claim the same CLI
address.

A small drift to notice: the doc comment on `ModuleRegistry.CreateDefault()` (`:77-84`) still says the
composition root "is ForenSight.Cli's Program.cs". It moved to `ModuleRegistration.RegisterDefaults()`
precisely so the GUI could share it. The comment has outlived the code.

### 3.4 The composition root and the one scan path

`src/ForenSight.Modules/ModuleRegistration.cs:20-53`, abridged to its shape:

```csharp
public static ModuleRegistry RegisterDefaults(this ModuleRegistry registry)
{
    registry.Register(new OsMetricsModule());
    // … 18 more collectors …
    registry.RegisterAnalyzer(new KeywordHashAnalyzerModule());
    // … encryption, live IoC, OS-artifact risk, carved-name …
    // Registered LAST: it correlates the findings the other analyzers and every collector
    // produced, so it must see a fully populated store.
    registry.RegisterAnalyzer(new MachinePostureAnalyzer());
    return registry;
}
```

Registration order is meaningful: it is the order modules run in with one module at a time, and the order output is
restored to under parallel collection. The posture analyzer's comment reads as if it sees the other analyzers'
findings. Read it alongside `ScanRunner`'s own comment (§3.6), which says every analyzer sees "the same immutable
snapshot of collector facts (never each other's findings)". The two comments disagree. The code settles it:
`ScanRunner` is right, and the parallel-scan design review recorded the posture comment as stale
(`docs/PLAN-PARALLEL-SCAN.md` §1 #26). Checking this yourself is still a good exercise (see §9, exercise 3).

### 3.5 Core consumes Modules' behaviour without referencing it

`src/ForenSight.Core/ScanRunner.cs:14-16` declares the delegate from §1.8. `src/ForenSight.Cli/Program.cs:782`
supplies it:

```csharp
noiseClassifier: ForenSight.Modules.Analyzers.AnalysisPostPass.Apply,
```

and `src/ForenSight.Modules/analyzers/AnalysisPostPass.cs:20-25` shows it composes two stages:

```csharp
public static IReadOnlyList<Fact> Apply(
    IReadOnlyList<Fact> facts, HostOs hostOs, DateTimeOffset? staleBefore,
    string sidecarBaseDirectory, FootprintLog footprint) =>
    FrequencyStacker.Apply(
        NoiseClassifier.Classify(facts, hostOs, staleBefore, sidecarBaseDirectory, footprint),
        footprint);
```

The csproj files enforce the rule: `ForenSight.Modules.csproj:13` references Core, and `ForenSight.Core.csproj`
references nothing in the solution.

### 3.6 ScanRunner: the pipeline in order

```mermaid
sequenceDiagram
    participant Caller as CLI / GUI
    participant SR as ScanRunner.RunAsync
    participant C as Collectors
    participant St as EphemeralFactStore
    participant A as Analyzers
    participant Out as --output/<case>/
    Caller->>SR: modules, analyzers, gate, flags, noiseClassifier
    SR->>SR: licence gate (fail closed) · resolve case folder
    SR->>C: CollectAsync (parallel, resource classes, VolatileFirst alone)
    C-->>St: facts (Severity = null), published live
    SR->>A: AnalyzeAsync(snapshot) — each contained
    A-->>St: scored findings
    SR->>SR: thumbnails → noise classify → content triage → DropSystemNoise
    SR->>Out: facts.json (streamed) then SHA-256 from disk
    SR->>SR: ReportBudget (exhibit only)
    SR->>Out: footprint.json, report.html
```

The licence check at `ScanRunner.cs:186-197`:

```csharp
if (licenseGate is null)
    throw new InvalidOperationException(
        "ScanRunner requires an explicit licence gate. Pass a verified ILicenseGate, or " +
        "UnenforcedLicenseGate.Instance for the in-process test harness. A missing gate fails " +
        "CLOSED — no module runs (strict).");

if (licenseGate.Decision is { IsValid: false })
    throw new InvalidOperationException(
        $"Licence gate rejected the run ({licenseGate.Decision.Status}: {licenseGate.Decision.FailureReason}). " +
        "No module may execute under an invalid licence (strict).");
```

This is before the output directory exists, so an invalid licence leaves no trace at all.

Supersession, disclosed and never silent, at `ScanRunner.cs:356-366`:

```csharp
var selectedIds = modules.Select(m => m.Id).ToHashSet(StringComparer.Ordinal);
var superseded = modules
    .Where(m => m.SupersededBy is { Length: > 0 } by && selectedIds.Contains(by))
    .ToList();
foreach (var module in superseded)
    footprint.Record(FootprintKind.Other, module.Id,
        $"'{module.Id}' was selected for this run and SKIPPED: '{module.SupersededBy}' was also " +
        /* … */);
modules = modules.Except(superseded).ToList();
```

The analyzer phase is a plain sequence, not a dependency graph, at `ScanRunner.cs:374-377`:

```csharp
// Phase 2 — analyzers over the collected facts. Deliberately a plain "collectors then
// analyzers" sequence, not a DAG: every analyzer sees the same immutable snapshot of
// collector facts (never each other's findings), so ordering between analyzers can
// never matter.
```

Each analyzer runs inside its own `try/catch` (lines ~407-424), which is the module-level bulkhead from §1.9.

Then the four orderings that are load-bearing (`docs/manual/08-architecture.md` §8.7, verified against the
code):

| Ordering | Why | Where |
|---|---|---|
| Thumbnails **after** analyzers | Only analyzers know severity; thumbnails are only for High+ image findings | `ThumbnailStage.Attach`, line 494 |
| Content index **before** thumbnails | The index body indexes every field value and would swallow megabytes of base64 | lines 470-483 |
| `facts.json` **before** the report budget | Nothing the exhibit trims can be missing from disk | ~lines 539-548 |
| Hash **after** write | Attest to bytes on disk, not to an in-memory list | line 545 |

One ordering the manual gets **wrong** today: §8.7 step 8 says noise classification "adds two fields; drops
nothing", and §12.3 says `facts.json` is written "before any … noise classification … is applied". Since
2026-09-11, `DropSystemNoise` (defined at `ScanRunner.cs:1110`, called at line 525) removes stamped noise
*before* `facts.json` is written, keeping anything scored Medium or above, which is disclosed per sub-artifact in the
footprint. The code comment at lines 512-524 states the cost plainly: "facts.json stops being a complete
transcript of everything collected." When prose and code disagree, read the code, then fix the prose.

### 3.7 The store

`src/ForenSight.Core/EphemeralFactStore.cs:43-60`:

```csharp
public EphemeralFactStore()
{
    _connection = new SqliteConnection("Data Source=:memory:");
    _connection.Open();

    using var create = _connection.CreateCommand();
    create.CommandText =
        """
        PRAGMA temp_store = MEMORY;
        CREATE TABLE facts (
            seq          INTEGER PRIMARY KEY AUTOINCREMENT,
            module_id    TEXT NOT NULL,
            sub_artifact TEXT NOT NULL,
            classification TEXT NOT NULL,
            fields_json  TEXT NOT NULL,
            severity     TEXT NULL
        );
        """;
    create.ExecuteNonQuery();
}
```

- `:memory:` plus a connection held open for the store's lifetime means the database *is* the connection.
  Dispose it and the evidence copy is gone.
- `PRAGMA temp_store = MEMORY` keeps SQLite's temporary tables and indices in RAM too, so it never spills to a temp
  file on disk, which could be the target's.
- `fields_json` stores the property bag as one JSON column. That is simple and faithful to the `Fact` model, and it is
  the encode/decode cost measured in §2.4.
- `seq AUTOINCREMENT` preserves insertion order, which the runner then re-sorts into registry order.

### 3.8 Live vs Lab, in the module itself

`src/ForenSight.Modules/windows/WindowsArtifactsLabModule.cs:66-78`:

```csharp
// Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
if (!SupportedOs.Contains(context.HostOs))
    return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

// Lab-Mode gate (§6.6 …): a full $MFT/$UsnJrnl parse is heavy and never runs in the default fast Live Triage pass.
if (!context.LabMode)
{
    context.Footprint.Record(FootprintKind.Other, Id,
        "Windows Lab Artifacts: skipped — Lab Mode is off. …");
    return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
}
```

There are two gates in the module, with the licence gate upstream in the registry. `LabOnly => true` (line 62) is *descriptive*, used
so the UI can group modules. The interface comment says outright that "this is NOT the gate (each module still enforces its own)".
There is defence in depth here too: even if a caller passed a Lab module into a Live run, it would decline and say why.

---

## 4. The tech stack and the roads not taken

`Planning.md` §12 and §14 settle the stack. `docs/manual/08-architecture.md` §8.9 summarises the rejected
options:

| Layer | Chosen | Rejected, and why |
|---|---|---|
| Language | **C# / .NET 8** | **Python**, tried in a previous attempt and rejected: "dependency installer hell, painful desktop packaging, fragile distribution" (`Planning.md` §3). **Go**: thinner forensic-library ecosystem. **Rust**: "best perf ceiling, but no direct line to court-tested parsers — re-validation cost" (§14) |
| Desktop GUI | **Avalonia** (XAML + MVVM, own Skia renderer, MIT) | **Electron**: bundles Chromium; heavy, slow startup, and "ran a browser engine over evidence" is hard to defend. **WPF**: Windows-only. **Qt/C++**: slower development, licensing complexity |
| Report | **Static HTML**, Tailwind precompiled, Chart.js vendored, one file via Vite | A server or viewer app (a network surface and an install); PDF-only (not interactive); React/Vue ("a build pipeline for a fundamentally static one-shot document") |
| Storage | **SQLite, in-memory** | Anything persisted on the target |
| Distribution | **Per-OS self-contained binaries**, six RIDs | One universal runtime-detecting binary. OUTRIDER itself ships per-OS builds (`Planning.md` §16) |
| Deployment shape | **Modular monolith** | Microservices, localhost API |

Three honest notes:

1. **NativeAOT is the plan, not the shipped build.** Native AOT compiles .NET ahead of time into one native
   executable with no JIT. That gives faster start-up and less memory, but no runtime code generation
   (`Reflection.Emit`) and no dynamic assembly loading. `docs/WHATS-LEFT.md` pkg-4 records that the shipped
   artifact is "a self-extracting single-file bundle, **not** the NativeAOT build", blocked on a Windows build
   toolchain. The groundwork is in place: the CLI sets `IsAotCompatible` so AOT warnings are analysed, and JSON uses
   source generation (`ForenSightJsonContext`), which avoids reflection. The release workflow publishes with
   `-p:PublishSingleFile=true` per RID.
2. **The Zimmerman argument shaped the language, not the code.** C# was chosen partly for "direct compatibility
   with Eric Zimmerman's open-source .NET forensic libraries". In practice ForenSight wrote its own NTFS, registry,
   EVTX, plist and SQLite-adjacent readers under `Modules/common/`, because raw-volume reading and
   footprint disclosure had to be built in from the start. The ecosystem still mattered as reference
   implementations to reconcile against.
3. **Planning is a hypothesis.** Planning.md's diagram named Scriban/RazorLight. The built system never used
   them. That is fine. The diagram's *structure* was right, and its mechanism was a placeholder.

---

## 5. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Modular monolith | One deployable program split into modules with enforced boundaries | The whole solution |
| Microservices | Many small programs talking over a network | Rejected; no localhost API |
| Dependency rule | Source dependencies point one way, toward stable abstractions | Core references nothing; Modules → Core |
| Composition root | The one place the object graph is wired | `ModuleRegistration.RegisterDefaults()` |
| Registry / plugin pattern | Runtime list of interface implementations callers query | `ModuleRegistry` |
| Pipes and filters | Data flows through a sequence of stages | `ScanRunner.RunAsync` |
| Property bag | Record with a generic key/value dictionary instead of typed fields | `Fact.Fields` |
| Delegate | C# typed function reference | `NoiseClassifierDelegate` |
| Inversion of control | Stable code declares a need; callers supply the behaviour | Core takes the classifier as a delegate |
| Bulkhead / fault isolation | Contain a failure to the smallest unit | `SubArtifactRunner`, `ArtifactTierRunner`, per-module try/catch |
| Fail closed | Error or missing input means denial | Licence gate; `ForHost` null entitlement throws |
| Ephemeral store | Storage that lives for one operation only | `EphemeralFactStore` (`:memory:`) |
| Default interface member | Interface method with a body; implementers may override | `LabOnly`, `SupersededBy`, `LoadFor` |
| Record (C#) | Immutable type with value equality; `with` makes a copy | `Fact` |
| MVVM | Model–View–ViewModel UI pattern | Avalonia GUI |
| Headless / CLI-first | Everything runnable without a GUI first | `Planning.md` §19 |
| NativeAOT | Ahead-of-time native compilation of .NET | Planned; single-file self-contained shipped |
| RID | Runtime Identifier (e.g. `linux-arm64`) | Release matrix |
| Resource class | What shared resource a module holds, for the scheduler | `ModuleLoad` flags |
| Data island | JSON embedded in an HTML `<script>` tag | `__FORENSIGHT_DATA_JSON__`, per-module islands |

---

## 6. What we could have done differently

**Typed facts at the edges.** The property bag was right for the report and the analyzers, but field-name drift cost
several fix commits. A middle path, used by many observability systems, is a **typed schema registry**: each
sub-artifact declares its field names and types once (a small C# record or attribute), collectors build facts
through it, and the bag stays the wire format. Velociraptor's VQL artifacts declare their columns. KAPE's module
outputs are CSVs with fixed headers. Either discipline would have caught `visit_time_utc` drift at build time.

**Streaming collectors.** `ICollectorModule.CollectAsync` returns `IReadOnlyList<Fact>`, so a collector builds
its entire output in memory before returning. The handoff measured the `$MFT` collector "holds 310,672 facts at
once". `context.PublishFacts` was added later to stream into the store, but the return type still forces a full
list. `IAsyncEnumerable<Fact>` from the start would have made streaming the default.

**Is the database pulling its weight?** Much of the store's history is working around it: batching, counts on
insert, a lock that blocks the writer during polls, and JSON round-trips. A concurrent in-memory append-only list with
an index for live counts might have been simpler and faster. SQLite earned its place for the persisted
full-text index (Gateway #10, FTS5), which is a different store. Next time, measure before choosing a
database as an in-process buffer.

**A declarative dependency test.** "Core must not reference Modules" is enforced by the csproj, and that is
enough. A cheap architecture test (for example with NetArchTest, or reflection over `GetReferencedAssemblies`)
would also guard finer rules, such as "no collector references `Severity` setters" or "no analyzer references
`System.IO.File`", which currently rely on review.

**Keep the prose next to the code.** The manual's §8.7 and §12.3 and the `CreateDefault` comment all drifted.
Generating the pipeline table from code comments, or asserting it in a test, would keep them honest.

**NativeAOT earlier.** Deferring AOT until the end means reflection, trimming and native-library issues are all
discovered at once. Publishing an AOT build in CI from week one, even unshipped, surfaces problems one at a time.

---

## 7. Common mistakes & how we caught them

| Mistake | Architectural cause | How caught / fixed |
|---|---|---|
| Two full fact snapshots held at once, ~half of a 4.8 GB peak | A local captured across an `await` stays rooted in the async state machine | Memory profiling on the Windows VM; `analysisContext = null;` after analysis |
| Rewritten facts stored twice (Linux 562 rows for 281 processes) | Immutable records: `with` creates a new instance the store had not seen | Real-host counts; `publishLive: false` for post-processed sub-artifacts; `fix: a rewritten fact no longer reaches the store twice` (13 September) |
| The Medium+ "scored floor" never fired | Analyzers emit new facts and never mutate source rows, so nothing links a finding to its row | `docs: the 2a Medium+ survival floor has never fired` (18 September); path and hash correlation |
| A Low finding exempted noise rows | One predicate (`Scored`) served two different bars | macOS M0 sweep: "14 rescues, of which 11 were driven by a Low keywordhash hit"; separate `RescueBar` |
| Running both event-log tiers duplicated 721 facts | Live and Lab ids overlapping | Measured per module; `SupersededBy` |
| CLI ran modules in the order typed, not registry order | Output order depended on input | `fix(cli): run modules in registry order, not the order they were typed` (13 September) |
| Full Forensic Sweep template missed four modules | Template module lists maintained by hand | `fix(templates): Full Forensic Sweep was missing four registered modules` (1 September) |
| Architecture manual says noise stage "drops nothing" | Prose not updated when the policy changed | Found while writing this course; code comment at `ScanRunner.cs:512-524` is authoritative |

---

## 8. Self-check

1. Give two reasons microservices would be actively harmful for ForenSight, not just unnecessary.
   <details><summary>Answer</summary>A listening socket on a seized machine adds attack surface to the evidence and is hard to explain in court. It also adds network I/O, serialisation and partial failures to a single-operator, single-machine, offline run.</details>

2. What does "Core must not reference Modules" buy, and what does it cost?
   <details><summary>Answer</summary>It buys contracts and the pipeline that cannot depend on any specific parser, and reuse of Core by any front door. The cost is that Core cannot call Module behaviour directly, so it takes delegates (e.g. `NoiseClassifierDelegate`).</details>

3. Why is the composition root in Modules and not in Core or the CLI?
   <details><summary>Answer</summary>Core cannot reference Modules. Putting it in the CLI would force a copy in the GUI. Modules is the one project both front doors already reference.</details>

4. How does the type system stop an analyzer from reading the target?
   <details><summary>Answer</summary>`AnalysisContext` has no target path, only facts, mode, progress, footprint and the sidecar base directory. There is nothing to open.</details>

5. Why is `Severity` nullable, and who sets it?
   <details><summary>Answer</summary>Null means "not scored". Every collector fact is null. Only analyzers set a severity, on new facts they emit.</details>

6. Name the two filters `ForHost(os, entitlement)` composes, and what happens with a null entitlement.
   <details><summary>Answer</summary>Host OS (`SupportedOs`) and licence entitlement (`Allows(id)`). A null entitlement throws, failing closed.</details>

7. Why are Lab capabilities separate module ids rather than a flag?
   <details><summary>Answer</summary>So the licence tier filter lives in one place, the registry, rather than scattered tier checks inside modules.</details>

8. Why was "Lab supersedes Live" rejected as a blanket rule?
   <details><summary>Answer</summary>It is true for event logs (identical counts, 721 duplicates) but false for Windows artifacts, where the tiers are disjoint and the rule would have dropped twelve artifacts. Supersession is declared per module from measurement.</details>

9. List the four load-bearing orderings in ScanRunner's post-pass.
   <details><summary>Answer</summary>Thumbnails after analyzers; content index before thumbnails; facts.json before the report budget; hash after the write.</details>

10. Give one advantage and one real cost of the property-bag `Fact.Fields`.
    <details><summary>Answer</summary>Advantage: generic consumers (PII scan, search, report) work on any artifact, e.g. content extraction needed zero analyzer changes. Cost: field names are strings and drift, e.g. browsers had to be unified on `visit_time_utc`.</details>

11. Why is `:memory:` plus a held-open connection "ephemeral by construction"?
    <details><summary>Answer</summary>An in-memory SQLite database exists only while a connection is open. Disposing the store's single connection destroys the database; nothing is written to disk.</details>

12. Why does the runner restore registry order after parallel collection?
    <details><summary>Answer</summary>Facts arrive in completion order, which depends on timing. Restoring registry order makes output deterministic and comparable across runs.</details>

13. What is the gap between Planning.md's stack and what ships, and what prepares for closing it?
    <details><summary>Answer</summary>Planning says NativeAOT; the shipped build is self-contained single-file (JIT). `IsAotCompatible` analysis and source-generated JSON prepare for AOT; the blocker was the Windows AOT toolchain.</details>

14. The MachinePosture analyzer comment says it "correlates the findings the other analyzers … produced". ScanRunner says analyzers never see each other's findings. How would you find out which is true?
    <details><summary>Answer</summary>Read how `AnalysisContext.Facts` is built: it is set once from `factStore.All()` before the analyzer loop and not refreshed, so each analyzer sees the collector snapshot. Then write a test asserting what posture actually receives. Trust the code path, then fix whichever comment is wrong.</details>

---

## 9. Hands-on exercises

1. **Prove the dependency rule.** Add `using ForenSight.Modules;` to any file in `src/ForenSight.Core` and build.
   Read the error, revert, and explain in two sentences how the delegate pattern avoids needing this.
2. **Add a toy collector (locally, do not commit).** Implement `ICollectorModule` returning one `Fact` with
   `SupportedOs = { your OS }`. Register it at the end of `RegisterDefaults`, run `list-modules`, then run it
   with `-m your.id` on a test folder. Watch it appear in the report's navigation with no front-end change.
   Then remove it.
3. **Settle the comment conflict.** Resolve self-check question 14 by reading `ScanRunner.cs` lines 374-423.
   Write down which comment is accurate and what `MachinePostureAnalyzer` actually correlates.
4. **Measure the store.** Write a small benchmark that inserts 500,000 synthetic facts into
   `EphemeralFactStore` via `Add` versus `AddRange`, and times `GroupCounts`. Compare with the handoff's numbers.
5. **Trace a licence refusal.** Run the CLI with no `--license` (on a test VM). Find the exit code and the message in
   `Program.cs`, then find the second gate in `ScanRunner`. Explain why no output folder was created.
6. **Draw it from memory.** Without looking, draw the project dependency graph and the ScanRunner sequence.
   Compare with §1.3 and §3.6.

---

## 10. Further reading

- [Martin Fowler — MonolithFirst](https://martinfowler.com/bliki/MonolithFirst.html). The canonical short argument for starting with a well-modularised monolith.
- [Shopify Engineering — Deconstructing the Monolith](https://shopify.engineering/deconstructing-monolith-designing-software-maximizes-developer-productivity). How a very large codebase enforces module boundaries without microservices.
- [Mark Seemann — Composition Root](https://blog.ploeh.dk/2011/07/28/CompositionRoot/). The pattern behind `RegisterDefaults()`, from the author of *Dependency Injection in .NET*.
- [Microsoft Learn — Native AOT deployment overview](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/). What AOT buys and forbids; read it before attempting pkg-4.
- [Microsoft Learn — Single-file deployment](https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview). What ForenSight actually ships today, and its native-library caveats.
- [SQLite — In-Memory Databases](https://www.sqlite.org/inmemorydb.html). Why `:memory:` dies with its connection, and the shared-cache alternative.
- [Avalonia documentation](https://docs.avaloniaui.net/). The GUI framework and its MVVM guidance.
- [Microsoft Learn — Default interface methods (C#)](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/proposals/csharp-8.0/default-interface-methods). The language feature that let `LabOnly`/`SupersededBy`/`LoadFor` be added without touching every module.
- *Fundamentals of Software Architecture* (Richards & Ford, O'Reilly, 2020). Chapters on architecture styles (layered, pipeline, microkernel/plugin, microservices) and their trade-offs.
- [vite-plugin-singlefile](https://github.com/richardtallent/vite-plugin-singlefile). The plugin that turns the report into one offline file.
