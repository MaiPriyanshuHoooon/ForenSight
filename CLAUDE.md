# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository state

This repo is **planning-only** — no source code exists yet. It contains two markdown specs:

- `Planning.md` — master architecture/design prompt for the whole tool (governance rules, system diagrams, module catalog, tech stack decisions).
- `UI.md` — design system v2 ("Dark Glass", cyan/blue glassmorphism), the single locked design system for both the Avalonia desktop GUI and the static HTML report.

An earlier green-glass theme variant was explored and then discarded — UI.md's cyan/blue palette is the one to build against.

Read `Planning.md` in full before proposing or writing any code — it encodes hard constraints (forensic integrity, zero-footprint) that are easy to violate by accident.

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

## Non-negotiable technical constraints (Planning.md §3–4)

These apply to every module, always — treat violations as bugs regardless of what a feature request seems to ask for:

- **Read-only, always.** Never create, modify, or delete anything on the target system. No caching to the target disk, no app logs/crash dumps/telemetry in release builds.
- **No timestamp mutation** — accessing an artifact must not change `atime`/`mtime`/`ctime`. Prefer raw volume/sector-level reads over standard OS file APIs where feasible.
- **No hardcoded absolute paths** (`C:\Users\...`) — resolve via `Environment.GetFolderPath(Environment.SpecialFolder.*)` so paths map correctly across Windows/macOS/Linux.
- **Runtime OS gating, not build-time assumptions** — a platform-specific feature (BitLocker extraction, EVTX parsing) must check the runtime OS and cleanly return an empty result set on the wrong platform, never throw or blindly execute.
- **No shell string concatenation for process invocation** — all process spawns use argument arrays to eliminate injection vectors.
- **Ephemeral state only** — everything lives in an in-memory/temp-scoped SQLite store wiped on exit; only the explicitly exported report folder persists.
- **Offline-first** — licensing, report generation, and module logic must work with zero network connectivity. No CDN links, Google Fonts, or any external request anywhere in the shipped product (desktop app or HTML report) — see UI.md §0 and §10.
- **Honest footprint disclosure** — where zero-footprint isn't fully achievable (e.g., Windows prefetch/USBSTOR traces from merely running the exe), document it transparently in the report rather than pretending it doesn't happen.

## Architecture shape

Single-process modular monolith (no microservices, no localhost API surface). One-directional data flow:

```
Target System → Collectors → Ephemeral in-memory store → Analyzers → Report Generator → Static HTML
```

- **Collectors** (`/modules/windows`, `/modules/macos`, `/modules/linux`, `/modules/crossplatform`) extract structured *facts* only — no scoring or judgment calls.
- **Analyzers** (`/modules/analyzers`) are OS-agnostic and apply correlation/scoring/regex-PII/CSAM-hash-matching on top of collected facts. Keep this separation — don't let a collector make a severity judgment, and don't let an analyzer touch the target system directly.
- **Module Registry** does OS detection + filtering; the UI never hardcodes OS checks, it only renders what the registry exposes for the detected host OS + license tier + live-vs-offline target.
- **CLI-first**: every module must be invocable/verifiable headlessly (`triage scan --module windows.mft --target C: --output ./report`) before GUI wiring. The GUI is a thin shell over the same CLI-callable registry — no divergent code paths.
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

- Severity has four fixed tiers (Low/Medium/High/Critical-CSAM) with fixed colors, used identically everywhere (badges, chart segments, table flags) — never recolor per component.
- `backdrop-filter`/blur is for **static chrome only** (sidebar, header, modals, non-live dashboard cards). Any surface that live-updates during a scan (log stream, running counters, progress panel) uses a solid-ish fill with no backdrop-filter, for performance.
- Progress UI must stay genuinely indeterminate — no artificial delays, no hardcoded percentages, no implying a known total when item count is unknown up front.
- Fonts (Inter, JetBrains Mono) must be self-hosted `.woff2`/embedded resources with verified rendering — declaring a font without confirming it loads was a real bug in a prior build.
- The HTML report needs a `@media print` fallback that flattens glass/blur/glow for clean evidence-document exports.

## Licensing model (Planning.md §15 — gated, do not implement without approval)

USB-bound offline licensing: device fingerprint (storage-media controller serial, salted SHA-256) + asymmetric signature verification (RSA-4096/Ed25519) against an offline license file with an embedded public key. Plus native binary self-integrity verification (self-hash check at launch). This is explicitly called out as needing its own Gateway Review (§15.3) before any code — don't treat it as a normal feature request.
