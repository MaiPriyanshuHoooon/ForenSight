# 8 — Architecture

---

## 8.1 Shape

A **single-process modular monolith**. No microservices, no localhost API surface, no IPC.

```
Target System → Modules (collectors) → Ephemeral store → Analysers → Report Generator → Static HTML
```

Data moves in one direction, left to right.

The absence of a local API surface is a security property: a forensic tool
that opens a listening socket on a seized machine adds an attack surface to the evidence.

---

## 8.2 Projects

| Project | Contains |
|---|---|
| `ForenSight.Core` | Artefact (fact) model, module registry, ephemeral store, scan runner, report generator, licensing interfaces, case-number rules |
| `ForenSight.Modules` | Every module and analyser, plus shared parsers |
| `ForenSight.Cli` | Command-line surface |
| `ForenSight.Gui` | Avalonia desktop shell |
| `ForenSight.Tests` | xUnit — functional and forensic-integrity suites |
| `src/report-template` | Vite + Tailwind + Chart.js → one inlined `template.html` |

`Core` must not reference `Modules`. This keeps analysers OS-agnostic and the artefact model
independent of any particular artefact type. Where Core needs module behaviour, it takes a
**delegate**: the system-activity classifier (Gateway #19) lives in `Modules` because it loads a rule file, so
`ScanRunner` accepts it as a `NoiseClassifierDelegate`. Null means classification is off.

### The composition root

`ModuleRegistration.RegisterDefaults()` is the one place the shipped module set is registered.
`ModuleRegistry.CreateDefault()` cannot pre-seed it, because Core cannot reference Modules without a
circular reference. **Both the CLI and the GUI call this one extension method**, so a single
list of modules exists and no caller keeps its own copy.

---

## 8.3 Directory layout

```
src/ForenSight.Modules/
├── crossplatform/   modules that run on every OS
├── windows/         Windows-only modules
├── macos/           macOS-only modules
├── linux/           Linux-only modules
├── analyzers/       OS-agnostic scoring
├── common/          shared parsers and readers
├── licensing/       device fingerprint, signature verification
├── search/          content index export and query
└── Resources/       embedded catalogs (file categories, noise rules, templates)
```

---

## 8.4 The artefact model

```csharp
public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields,
    Severity? Severity = null);
```

`Fields` is an ordered string dictionary rather than a typed schema per artefact type. The design gives up
compile-time typing. In return the report renders any artefact type without
code changes, and an analyser can scan every field of every artefact without knowing what produced
it. Content extraction needed no analyser changes to make document contents searchable, because the
analyser already iterated every string field.

---

## 8.5 The module registry

Handles **OS detection and filtering**, so no caller does.

```csharp
registry.ForHost(HostOsDetector.Current, entitlement)
```

Two filters compose: the host OS and the licence entitlement. The GUI renders what survives, and the
CLI runs what survives. The interface never hardcodes an OS check.

OS gating happens at runtime, not at build time. A platform-specific feature checks the runtime OS and returns
an empty result set on the wrong platform. It does not throw and does not run a
wrong-OS path.

---

## 8.6 The ephemeral store

SQLite, in-memory or temp-scoped, **wiped on exit**. Only the explicitly exported report folder
persists.

`ScanRunner` normally constructs, uses and disposes the store within one method call. A caller may
hand in its own store so that it outlives the call and can be polled during the scan, as the GUI's live artefacts
grid does. That caller then owns disposal. The store is ephemeral either way; only its lifetime
differs.

---

## 8.7 The scan pipeline

```
1  Licence gate            fails closed: a missing gate refuses and runs nothing
2  Resolve case folder     <output>/<case-number>/, nested under run-<stamp> on re-run
3  Create output dir       the only location this may write to
4  Collect                 each module, fault-isolated
5  Analyse                 each analyser, over every collected artefact
6  Content index export    Lab + --export-index, BEFORE thumbnails
7  Thumbnails              after every analyser — severity is final by then
8  System-activity pass    classifies rows, then removes those excluded as system activity
                           (analyser-scored Medium and above are kept)
9  Write facts.json        the complete record of what remains, first
10 Hash facts.json         while writing; byte count checked against the closed file
11 Apply report budget     after facts.json is already persisted
12 Write footprint.json    the Scan Activity Log
13 Render report.html
```

Several orderings in that list are load-bearing:

- **facts.json before the budget.** `facts.json` is written before any trimming, so nothing the report
  trims is missing from disk. Rows excluded as system activity are removed before it is written.
- **Hash while writing.** Hashing the in-memory list would attest to bytes that were never on disk.
- **Index before thumbnails.** The index builder indexes every non-empty field value. In the other
  order it would index megabytes of base64 image data as searchable text.
- **Thumbnails after analysers.** Severity must be final, and a module never knows it.

### Fault isolation

Three nested levels limit the cost of a single malformed artefact:

| Level | Scope of a failure |
|---|---|
| `SubArtifactRunner` | One artefact type skipped; siblings unaffected |
| `ArtifactTierRunner` | One tier aborted; other tiers keep their artefacts |
| Module | One module skipped; the scan continues |

Every failure is a Scan Activity Log entry naming the artefact type and the exception type. No failure
ends as a silent empty result.

### Termination

An unhandled exception would abort the process and let the OS crash reporter write an `.ips` file
onto the target, which is a forbidden write. Every failure is therefore contained to stderr and a non-zero exit,
and a **partial `footprint.json`** is saved first, with a final entry marking the run
incomplete.

If that partial Scan Activity Log cannot be written, ForenSight raises an `AggregateException` stating
that the run has no on-disk record of its side effects and that any side effects already caused
are recorded nowhere.

---

## 8.8 Report generation

```
src/report-template/  →  Vite + vite-plugin-singlefile  →  template.html (embedded resource)
                                                              ↓
                          C# injects a JSON data blob at generation time
                                                              ↓
                                          <output>/<case>/report.html
```

Tailwind precompiled, Chart.js vendored, fonts embedded. **No CDN and no external request.**

---

## 8.9 Design decisions and their alternatives

| Decision | Chosen | Rejected, and why |
|---|---|---|
| Language | C# / .NET 8, NativeAOT single-file | Python: tried and rejected because of packaging and distribution problems |
| GUI | Avalonia (XAML + MVVM) | Electron (size, footprint on the target), WPF (Windows-only), Qt (licensing, C++) |
| Report | Static HTML, one file | A server, a viewer app, PDF-only |
| Storage | SQLite, ephemeral | Any on-target persistence |
| Distribution | Per-OS self-contained binaries | One universal runtime-detecting binary |
| Architecture | Modular monolith | Microservices, localhost API |

---

## 8.10 Adding a module

The workflow is strict and takes precedence over direct implementation.

**1. Gateway Review, before any code.** For every module:

1. Analyse how tier-one tools handle this feature (Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase)
2. Analyse the open-source baseline (UAC, AutoMacTC, AVML, WinPmem, Eric Zimmerman's tools)
3. Cross-reference Magnet OUTRIDER specifically, as the closest comparable product
4. Propose 2–3 architectural options with tradeoffs and one explicit recommendation
5. Stop and wait for approval

Approval is **per module**. It does not carry over.

**2. Implement** as `ICollectorModule` or `IAnalyzerModule`, within the constraints in section 8.11.

**3. Register** in `ModuleRegistration.RegisterDefaults()`.

**4. Test** against **synthetic** artefacts — never real case data — plus the forensic-integrity
suite: never writes to the test volume, never changes a test file's `atime`/`mtime`/`ctime`, emits
no log files.

**5. Verify on the real host.** See [13 — Validation and testing](13-validation-and-testing.md).
This step is required. A passing test suite does not replace it.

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
| Full disclosure | Where zero footprint is impossible, state it in the report |
