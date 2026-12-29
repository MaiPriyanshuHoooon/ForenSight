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

`docs/internal/` is not for customers. `docs/course/` cites working notes that remain only in git history.

### Reference docs

`docs/README.md` is the single index to every document, grouped by reader.

- `docs/manual/23-writing-and-design-standard.md`: the writing standard for every user-facing string (23.1 to 23.8) and how report screens are structured (23.9).
- `docs/manual/11-findings-and-severity.md`: the severity tiers and the two-axis hit rating (code: `HitRater.cs`).
- `docs/manual/12-data-formats.md`: the JSON shape the report front-end consumes (12.1) and one field vocabulary for laptop and phone artifacts (12.2).
- `docs/manual/09-feature-list.md`: the customer-facing feature list (backed claim-by-claim by `docs/internal/FEATURE-LIST-EVIDENCE.md`).
- `docs/manual/10-module-reference.md`: what each module reads, its Live and Lab tiers and its disclosed ceilings.
- `docs/manual/13-architecture.md`: architecture, scan pipeline and cross-cutting mechanisms (parallel scheduling, content identity, hit aggregation, collected-file hashing).

### Commands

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
| Noise reduction | Apply the Forensic Relevance Standard, per sub-artifact. | `src/ForenSight.Modules/CLAUDE.md` |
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

Lives in `src/ForenSight.Modules/CLAUDE.md` (sections 1 to 4), with the macOS System/Data volume split. Read that
file before touching any collector or analyzer, any noise rule (including `ScanRunner.DropSystemNoise` in Core),
or reviewing or designing either.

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
- Report: static HTML, Tailwind (precompiled) + vendored Chart.js, Vite + `vite-plugin-singlefile` into one embedded `template.html`, JSON injected at generation time. Never load assets from a CDN.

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

- **The gate fails closed** at two independent sites: the CLI at launch and `ScanRunner` again before it creates `--output`. No free tier, no silent default. Tests opt out only through the greppable `UnenforcedLicenseGate.Instance` sentinel, which lives in the test project and never ships; don't add a second way out.
- **Entitlement filtering belongs in the registry** (`ForHost(os, entitlement)`), never as per-fact tier checks in module code. Lab tiers are separate module ids (`windows.artifacts.lab`).
- **`dev-provisioning.json` holds the Ed25519 private seed and content key.** It is gitignored and stays off-repo. A new module id also needs `assets/release-anchors/entitlements.bin` resealed and its pin updated, or a release refuses it. The public artifacts under `Modules/Resources` are safe to commit.
- **State the limits; never soften them:** clock rollback is detected, not prevented; a licensed attacker can memory-dump their own valid install; a spoofed known-legitimate serial remains possible. Never call it tamper-proof.

## Commit conventions

Commit messages are one imperative line. The author is Priyanshu Malik only: no `Co-Authored-By` trailer and no
Claude/Anthropic attribution. Commit named paths, not `-a`.
