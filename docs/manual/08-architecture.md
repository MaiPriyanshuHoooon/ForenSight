# 8 — Architecture

---

## 8.1 Shape

A **single-process modular monolith**. No microservices, no localhost API surface, no IPC.

```
Target System → Collectors → Ephemeral store → Analyzers → Report Generator → Static HTML
```

One-directional. Data moves left to right and never back.

The absence of a local API surface is a security property, not a simplification: a forensic tool
that opens a listening socket on a seized machine has added an attack surface to the evidence.

---

## 8.2 Projects

| Project | Contains |
|---|---|
| `ForenSight.Core` | Fact model, module registry, ephemeral store, scan runner, report generator, licensing interfaces, case-number rules |
| `ForenSight.Modules` | Every collector and analyzer, plus shared parsers |
| `ForenSight.Cli` | Command-line surface |
| `ForenSight.Gui` | Avalonia desktop shell |
| `ForenSight.Tests` | xUnit — functional and forensic-integrity suites |
| `src/report-template` | Vite + Tailwind + Chart.js → one inlined `template.html` |

`Core` **must not reference `Modules`** — that is what keeps analyzers OS-agnostic and the fact model
independent of any particular artefact. Where Core genuinely needs module behaviour, it takes a
**delegate**: the Gateway #19 noise classifier lives in `Modules` because it loads a rule file, so
`ScanRunner` accepts it as a `NoiseClassifierDelegate`. Null means classification is off.

### The composition root

`ModuleRegistration.RegisterDefaults()` is the one place the shipped module set is registered.
`ModuleRegistry.CreateDefault()` cannot pre-seed it — Core cannot reference Modules without a
circular reference — so **both the CLI and the GUI call this identical extension method**. There is
exactly one list of modules to fall out of sync, and it is not copy-pasted per caller.

---

## 8.3 Directory layout

```
src/ForenSight.Modules/
├── crossplatform/   modules that run on every OS
├── windows/         Windows-only collectors
├── macos/           macOS-only collectors
├── linux/           Linux-only collectors
├── analyzers/       OS-agnostic scoring
├── common/          shared parsers and readers
├── licensing/       device fingerprint, signature verification
├── search/          content index export and query
└── Resources/       embedded catalogs (file categories, noise rules, templates)
```

---

## 8.4 The fact model

```csharp
public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields,
    Severity? Severity = null);
```

`Fields` is an ordered string dictionary rather than a typed schema per artefact. That is a
deliberate trade: it costs compile-time typing and buys a report that renders any artefact without
code changes, and an analyzer that can scan every field of every fact without knowing what produced
it. **Content extraction needed zero analyzer changes** to make document contents searchable — the
analyzer was already iterating every string field.

---

## 8.5 The module registry

Handles **OS detection and filtering**, so no caller does.

```csharp
registry.ForHost(HostOsDetector.Current, entitlement)
```

Two filters compose: the host OS, and the licence entitlement. The GUI renders what survives; the
CLI runs what survives. **The UI never hardcodes an OS check.**

Runtime OS gating, never build-time: a platform-specific feature checks the runtime OS and returns
an **empty result set cleanly** on the wrong platform. It never throws and never blindly executes a
wrong-OS path.

---

## 8.6 The ephemeral store

SQLite, in-memory or temp-scoped, **wiped on exit**. Only the explicitly exported report folder
persists.

`ScanRunner` normally constructs, uses and disposes the store within one method call. A caller may
hand in its own store so it outlives the call and can be polled mid-scan — the GUI's live facts
grid. That caller then owns disposal. **The store is ephemeral either way; only its lifetime
differs.**

---

## 8.7 The scan pipeline

```
1  Licence gate            fails CLOSED — a missing gate refuses, it does not run everything
2  Resolve case folder     <output>/<case-number>/, nested under run-<stamp> on re-run
3  Create output dir       the only location this may write to
4  Collect                 each module, fault-isolated
5  Analyze                 each analyzer, over every collected fact
6  Content index export    Lab + --export-index, BEFORE thumbnails
7  Thumbnails              after every analyzer — severity is final by then
8  Noise classification    adds two fields; drops nothing
9  Write facts.json        the complete record, first
10 Hash facts.json         from the bytes on disk, after the write
11 Apply report budget     after facts.json is already persisted
12 Write footprint.json
13 Render report.html
```

Several orderings in that list are load-bearing:

- **Facts before budget.** `facts.json` is written before any trimming, so nothing the exhibit
  trims can ever be missing from disk.
- **Hash after write.** Hashing the in-memory list would attest to bytes that were never on disk.
- **Index before thumbnails.** The index body-builder indexes every non-empty field value; run the
  other way it would swallow megabytes of base64 image data as searchable text.
- **Thumbnails after analyzers.** Severity must be final — a collector never knows it.

### Fault isolation

Three nested levels, so a single malformed artefact costs as little as possible:

| Level | Scope of a failure |
|---|---|
| `SubArtifactRunner` | One sub-artifact skipped; siblings unaffected |
| `ArtifactTierRunner` | One tier aborted; other tiers keep their facts |
| Module | One module skipped; the scan continues |

Every failure is a **footprint entry naming the sub-artifact and the exception type** — never a
silent empty result.

### Termination

An unhandled exception would abort the process and let the OS crash reporter write an `.ips` file
onto the target — a forbidden write. So every failure is contained to stderr and a non-zero exit,
and a **partial `footprint.json`** is persisted first, with a final entry marking the run
incomplete.

If that partial footprint *cannot* be written, the tool raises an `AggregateException` stating
plainly that the run has **no on-disk disclosure record** and that any side effects already caused
are recorded nowhere. A silent failure there would be the worst outcome available.

---

## 8.8 Report generation

```
src/report-template/  →  Vite + vite-plugin-singlefile  →  template.html (embedded resource)
                                                              ↓
                          C# injects a JSON data blob at generation time
                                                              ↓
                                          <output>/<case>/report.html
```

Tailwind precompiled, Chart.js vendored, fonts embedded. **No CDN, no external request anywhere.**

---

## 8.9 Design decisions and their alternatives

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Language | C# / .NET 8, NativeAOT single-file | **Python** — tried and rejected for packaging and distribution pain |
| GUI | Avalonia (XAML + MVVM) | Electron (size, footprint), WPF (Windows-only), Qt (licensing, C++) |
| Report | Static HTML, one file | A server, a viewer app, PDF-only |
| Storage | SQLite, ephemeral | Any on-target persistence |
| Distribution | Per-OS self-contained binaries | One universal runtime-detecting binary |
| Architecture | Modular monolith | Microservices, localhost API |

---

## 8.10 Adding a module

The workflow is strict and it overrides normal "just implement it" behaviour.

**1 — Gateway Review, before any code.** For every module:

1. Analyse how tier-one tools handle this feature (Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase)
2. Analyse the open-source baseline (UAC, AutoMacTC, AVML, WinPmem, Eric Zimmerman's tools)
3. Cross-reference **Magnet OUTRIDER** specifically — the closest analog, carrying the most weight
4. Propose 2–3 architectural options with tradeoffs and one explicit recommendation
5. Stop and wait for approval

Approval is **per module**. It does not carry over.

**2 — Implement** as `ICollectorModule` or `IAnalyzerModule`, honouring the four guarantees.

**3 — Register** in `ModuleRegistration.RegisterDefaults()`.

**4 — Test** against **synthetic** artefacts — never real case data — plus the forensic-integrity
suite: never writes to the test volume, never changes a test file's `atime`/`mtime`/`ctime`, emits
no log files.

**5 — Verify on the real host.** See [13 — Validation and testing](13-validation-and-testing.md).
This step is not optional and a green test suite does not substitute for it.

---

## 8.11 The constraints, restated as code rules

| Rule | What it means in practice |
|---|---|
| Read-only | No create, modify or delete on the target. No caching to the target disk |
| No timestamp mutation | Prefer raw volume/sector reads over standard file APIs |
| No hardcoded absolute paths | `Environment.GetFolderPath(SpecialFolder.*)`, always |
| Runtime OS gating | Check the runtime OS; return empty cleanly on the wrong platform |
| No shell string concatenation | Every process spawn uses an argument array |
| Ephemeral state only | In-memory/temp-scoped SQLite, wiped on exit |
| Offline-first | No CDN, no web fonts, no external request |
| Honest disclosure | Where zero-footprint is impossible, document it in the report |
