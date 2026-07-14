# MASTER PROMPT: On-Scene DFIR Triage Tool — Architecture & System Design Planning (v3)

> **Phase note (read first):** We are in the **planning, architecture, and system design phase only.** Do not write or execute implementation code in response to this prompt. The deliverable at this stage is: a module map, interface/contract definitions, folder structure, diagrams, and a development sequencing plan. Implementation begins only after each module passes the Mandatory Gateway Review (§0) and is explicitly approved.

---

## 0. GOVERNANCE RULES (Apply to Every Module, Every Response)

### 0.1 The Mandatory Gateway Architectural Gate (Workflow Rule)
You are strictly **FORBIDDEN** from generating implementation code blocks, scripts, or final execution workflows out-of-the-box. For **every** module or requested feature, strictly follow this loop:

1. **Analyze Industry Standard** — state how enterprise tier-one tools (Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase) execute this specific feature on-scene.
2. **Analyze Open-Source Baseline** — detail how prominent open-source tools (UAC, AutoMacTC, AVML, WinPmem, Eric Zimmerman's tools) handle the collection mechanics.
3. **Cross-Reference Magnet OUTRIDER specifically** — explicitly detail how OUTRIDER tackles this feature. **Outrider is the closest analog to this tool's goal and purpose, so it carries the most weight in every comparison.**
4. **Propose Researched Solutions** — offer 2–3 precise architectural options (highlighting footprint, speed, and kernel-space vs. user-space impact), with one explicit **"Recommended Option."**
5. **Gateway Stop** — halt and append this exact phrase:
   > *"Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch."*

Only after the user approves does planning proceed to implementation for that module.

### 0.2 Cybersecurity Hardening & Forensic-Footprint Rules
- **Exploitation mitigation:** the tool processes *untrusted* system objects. Malicious files on a target must never cause buffer overflows, path traversals, or shell injection during scanning. All IO uses strict asynchronous boundaries (`Parallel.ForEachAsync`), isolated tokenization, and strict Regex boundary markers (`\b`). All process invocations use argument arrays (never string-concatenated shell commands) to eliminate injection vectors.
- **Footprint logging (internal, not on target):** the tool maintains an internal, immutable structural record of exactly what forensic footprints it unavoidably creates on the target host (memory-utilization ranges, PID lifespan, any temporary execution directories, system API hooks). This record is embedded into the final report for court transparency — it is *not* written to the target disk.

---

## 1. Project Summary

Build a cross-platform (Windows, macOS, Linux) **on-scene digital forensics triage application** for law enforcement agencies (LEAs) / DFIR use, modeled conceptually on **Magnet Outrider**. Today, officers/investigators spend days to weeks manually collecting relevant data from a seized device. This tool reduces that to minutes by automating collection and surfacing **intelligence, not raw data dumps**.

**Operational model:** investigator plugs a USB drive containing the tool into the target machine → launches the app directly from the USB (no install) → selects a scan template or configures one ad hoc → runs the scan with real-time progress feedback → reviews flagged findings inside the app → exports/opens a self-contained HTML dashboard report in a browser.

---

## 2. Architecture & System Design Overview

### 2.1 High-Level Architecture Flowchart

```mermaid
flowchart TD
    A["Investigator plugs USB into target machine"] --> B["Launch Desktop GUI from USB (no install)"]
    B --> C["OS Detection"]
    C --> D["Module Registry filters modules by host OS"]
    D --> E["Select or create Scan Template"]
    E --> F["Choose drives/volumes to include"]
    F --> G["Start Scan"]
    G --> H["Collector Layer: Windows / macOS / Linux / Cross-Platform modules"]
    H --> I["Raw read-only access to target system"]
    H --> J["In-memory store (temp SQLite)"]
    J --> K["Analyzer Layer: correlation, scoring, regex/PII, CSAM hash-match"]
    K --> L["Report Generator (Scriban/RazorLight templating)"]
    L --> M["Self-contained static HTML report + linked binary artifacts"]
    M --> N["Investigator opens report in browser"]
```

### 2.2 Full System Design Diagram

```mermaid
flowchart TB
    subgraph TARGET["Target System — Read-Only Trust Boundary"]
        T1["Disk / Volumes"]
        T2["Live RAM"]
        T3["Running Processes / Network State"]
    end

    subgraph APP["Portable USB Application (Single Process, No Install)"]
        subgraph PRESENT["Presentation Layer"]
            GUI["Avalonia Desktop GUI"]
            CLI["CLI Interface"]
        end

        subgraph CORE["Application Core"]
            REG["Module Registry (OS Detection + Filtering)"]
            TPL["Scan Template Engine"]
            LIC["License Manager (Offline Signed License + Device Fingerprint)"]
            PROG["Real-Time Progress Broadcaster"]
        end

        subgraph COLLECT["Collection Layer"]
            WINM["Windows Modules: MFT, Registry, Prefetch, EVTX"]
            MACM["macOS Modules: plist, FSEvents, Unified Logs"]
            LINM["Linux Modules: journald, cron, dotfiles"]
            XPM["Cross-Platform Modules: Browser, OS Artifacts, Live Capture"]
        end

        subgraph STORE["Ephemeral Storage"]
            MEM["In-Memory SQLite (wiped on exit)"]
        end

        subgraph ANALYZE["Analysis Layer"]
            CORR["Correlation / Scoring Rules"]
            REGEXA["Regex / PII Engine"]
            CSAMA["CSAM Hash-Match (LE-gated, external hash DB)"]
        end

        subgraph REPORT["Reporting Layer"]
            RGEN["Template Engine (Scriban / RazorLight)"]
            HTMLOUT["Self-Contained HTML Dashboard"]
        end
    end

    subgraph OUTPUT["Output — External Media Only"]
        REPORTFOLDER["Report Folder: report.html, RAMCapture.bin, Desktop.png, manifest + hashes"]
    end

    GUI --> REG
    CLI --> REG
    GUI --> TPL --> REG
    LIC --> GUI
    REG --> WINM & MACM & LINM & XPM
    WINM & MACM & LINM --> T1
    XPM --> T2 & T3
    WINM & MACM & LINM & XPM --> MEM
    MEM --> CORR & REGEXA & CSAMA
    CORR & REGEXA & CSAMA --> RGEN
    WINM & MACM & LINM & XPM --> PROG --> GUI
    RGEN --> HTMLOUT --> REPORTFOLDER
```

### 2.3 Scan Execution Sequence Diagram

```mermaid
sequenceDiagram
    participant Inv as Investigator
    participant GUI as Desktop GUI App
    participant Reg as Module Registry
    participant Col as Collectors
    participant Tgt as Target System
    participant Ana as Analyzers
    participant Rep as Report Generator

    Inv->>GUI: Plug in USB, launch app
    GUI->>Reg: Detect OS, filter applicable modules
    Inv->>GUI: Select/create scan template, choose drives
    Inv->>GUI: Start scan
    GUI->>Col: Invoke selected modules
    Col->>Tgt: Raw read-only access (no writes, no timestamp change)
    Tgt-->>Col: Artifact data
    Col->>GUI: Stream progress + live hit counts
    Col->>Ana: Pass structured facts
    Ana->>Ana: Correlate, score, regex/PII match, CSAM hash-match
    Ana->>Rep: Flagged findings
    Rep->>Rep: Render static HTML dashboard (Tailwind + Chart.js, vendored)
    Rep-->>GUI: Report ready
    GUI->>Inv: "Open Report" in default browser
```

### 2.4 System Design Principles
- **Single-process modular monolith** — no microservices, no client-server, no embedded web server, no localhost API surface to secure or explain in court.
- **Plugin/registry pattern** decouples OS-specific collection from the UI; the UI only renders what the registry exposes for the detected host OS.
- **Strict one-directional data flow:** Target → Collectors → Ephemeral Store → Analyzers → Report. Nothing flows back toward the target.
- **Explicit trust boundary** around the Target System — every crossing arrow is a read, never a write.
- **Offline-first by design** — licensing, report generation, and all module logic function with zero network connectivity.
- **Ephemeral by default** — nothing persists past process exit except the explicitly exported report folder.
- **Per-OS native compiled binaries**, not a portable interpreted runtime.
- **Live Triage Mode vs. Lab Mode** — a CLI flag (`--lab`/`-l`) switches behavior. Default = fast Live Triage (hash calc, metadata scraping, high-value directories only). Lab Mode unlocks heavy analysis (OCR/Tesseract, document parsers, deep indexing) on collected transport packages back at HQ.

---

## 3. Non-Negotiable Rules & Requirements

1. **No footprint on the target system** — nothing the app voluntarily writes touches the target's disk during a scan (see §4 caveats).
2. **No logs recorded** — no app logs, crash dumps, telemetry, or framework logging sinks active in release builds.
3. **Read-only, never write** — never create, modify, or delete anything on the target system.
4. **No timestamp modification** — accessing an artifact must not change `atime`/`mtime`/`ctime`.
5. **Chain of custody preserved** — every action must be defensible and explainable in court.
6. **Speed** — target: scan 500 GB in minutes, not days/weeks (Outrider-class throughput).
7. **Intelligence over raw data** — output is flagged findings and correlations.
8. **USB-pluggable, zero-dependency execution** — no installer, no runtime install on target or host.
9. **Cross-platform from one shared codebase** — OS-specific modules visible/active only on their OS.
10. **Live-reload development experience** — for both UI and report layers.
11. **CLI-controllable** — every major module operable/testable headlessly via CLI.
12. **Report output is static HTML** — viewable by opening in any browser, no server/install/internet.

### Problems from prior attempt (context, do not repeat)
- Previous build used **Python** → dependency installer hell, painful desktop packaging, fragile distribution. Python is ruled out.

### Why C# over Python (settled decision)
Self-contained single-file native publish (zero runtime dependency on target), direct compatibility with Eric Zimmerman's open-source .NET forensic libraries, strong parallelism (`Parallel.ForEachAsync`) for high file throughput, and clean cross-platform native binaries via `dotnet publish`. Python's packaging/runtime-dependency model directly conflicts with zero-install USB execution.

---

## 4. Forensic Integrity Requirements (Chain of Custody)

- Prefer **raw volume/sector-level reads** over standard OS file APIs — avoids touching access timestamps and can recover artifacts standard browsing misses.
- **No caching to the target disk.** All intermediate state in memory only.
- **No persistent local storage of findings beyond the final report.**
- **Disable all framework logging** in release builds.
- **Hash and timestamp the final report** (SHA-256).
- **Elevation ≠ installation.** Raw disk/registry access needs admin/root at runtime; document this in the report.
- **Path mapping:** never hardcode absolute paths (`C:\Users\`). Resolve via `Environment.GetFolderPath(Environment.SpecialFolder.*)` so paths map correctly across all three OS.
- **Dynamic native fallbacks:** a platform-specific feature (BitLocker extraction, EVTX parsing) must never blindly execute or throw on the wrong OS. Runtime OS checks bypass the module, return an empty result set, and yield cleanly back to the scanner.
- **macOS sandbox-aware operations:** expect Gatekeeper + TCC restrictions. On permission failure scanning protected dirs (Safari history, system logs), intercept the exception and show a clear non-technical prompt to grant Full Disk Access in System Settings — never crash.
- **Honest zero-footprint caveat (per Outrider's own documented behavior):** true zero-footprint is not fully achievable on Windows — the OS itself writes prefetch entries when any `.exe` runs and `USBSTOR` registry traces when any USB is connected, regardless of the app. The app's responsibility: (a) never *voluntarily* write/cache/log beyond that OS baseline, and (b) transparently document this OS-level side effect in the report so it survives cross-examination.

---

## 5. Module Architecture: OS-Specific + Cross-Platform Folders

```
/modules
  /windows        → Windows-only collectors
  /macos          → macOS-only collectors
  /linux          → Linux-only collectors
  /crossplatform  → Collectors that run identically on all three OS
  /analyzers      → OS-agnostic intelligence/correlation layer
```

The UI never hardcodes OS checks — it renders whatever the module registry exposes after filtering by detected host OS, license tier, and live-vs-offline target.

---

## 6. Intelligence Layer: Collectors vs. Analyzers

| Layer | Responsibility | Example |
|---|---|---|
| **Collectors** | Extract structured *facts* only | "LNK file X points to file Y, last accessed at time Z" |
| **Analyzers** | Apply correlation/scoring rules → flagged findings | "USB connected 10 min before a file-deletion spike" |

Regex/PII detection and OCR-based image hits (Lab Mode only) live in the **Analyzer** layer, separate from collection.

### 6.1 Backend Data Separation Rule (applies to Live System / IoC modules)
Every parsed result is classified into exactly two raw categories:
1. **Threat Anomalies** — data failing a heuristic threshold or triggering a risk flag (evasion path, mismatched file-header hex, suspicious outbound domain).
2. **System Context Metrics** — immutable baseline context (System UUID, hardware IDs, local/external IP maps, normal execution history paths).

---

## 7. Module Catalog (Parent Module → Child Sub-Artifacts)

Each parent module is a single registry entry producing multiple named sub-artifacts in the report. Naming aligns with Outrider's real module structure.

### 📁 OS Artifacts / Operating System Metrics (parent)
USB connection history · recently logged-on users · installed applications · active network connections + mapped drives · scheduled tasks/services (Win) · saved Wi-Fi networks + passwords · user accounts + OS install info (owner, install date, time zone) · System UUID / hardware footprint / external IP / memory-map allocations.

### 📁 Browser Artifacts (parent)
History (Chrome/Firefox/Edge — flag that deleted/incognito history is generally unrecoverable, don't silently omit) · keyword/regex hits in titles + URLs · cookies · downloads · saved logins.

### 📁 File Category Scanner (parent) — filename/signature based, fast
Cryptocurrency wallet files · cloud sync folders (OneDrive/Dropbox/GDrive/iCloud) · encryption/anti-forensics traces · dark web / P2P / VPN / messaging / gaming app traces.

### 📁 Keyword Hits (parent)
Text parsing, customized keywords, and user-defined search terms across documents and config files.

### 📁 Hash Matching (parent)
Signature logic (MD5/SHA256) matching files against illicit/contraband hash databases. (Outrider uses a proprietary MAG24-class algorithm — ours uses standard MD5/SHA256 + fuzzy block-hashing; see §7.1.)

### 📁 CSAM / Illicit Content Detection (parent) — **LE-only, access-gated**
- Filename/keyword matching (incl. imported NCMEC CyberTip keywords)
- **Exact hash-matching against official LE hash DBs** (NCMEC, Project VIC/VICS, CAID) via in-memory `MD5`/`SHA256` compared to a pre-loaded local SQLite hash DB
- **Fuzzy matching** via block-hashing (PhotoDNA-class or a custom Locality-Sensitive Hashing variant) to catch altered/fragmented files
- Thumbnail generation for hits via **SixLabors.ImageSharp** (memory buffers only, generated lazily *only* when flagged — no host UI hooks), with show/hide toggle in report
- **Hard constraint:** only activates for verified LE license tier; integrates only with externally-supplied, pre-vetted hash lists obtained through official channels — never build, scrape, or independently source a CSAM hash DB.

### 📁 Live System Artifacts & IoC Radar (parent) — live system only
- RAM capture → binary file (see §8 per-OS memory strategy — each OS gated separately)
- Desktop screenshot → image file (minimize app window first so desktop is visible)
- Running processes snapshot · connected network device scan (IP/MAC/hostname/manufacturer) · external IP
- **Path Evasion Detection:** flag binaries launching from `/tmp/`, `C:\Users\Public\`, `...\AppData\Local\Temp\`
- **Binary Integrity Mapping:** Magic-Number header verification; flag content/extension mismatches + double extensions (`.jpg.exe`)
- **Network & Socket Mapping:** interrogate active tables; suppress normal browser/OS traffic; isolate non-standard ports / suspicious routing signaling C2
- **Known-Good Suppression:** baseline exclusion filter (common OS hashes / system dirs) to suppress safe noise

### 📁 Encryption & Crypto Detection (parent) — see §9 for full spec
Drive-level FDE detection · file-level encrypted/compressed detection via entropy + header signatures · crypto wallet detection.

### 🧠 Regex / PII Intelligence (analyzer)
Phone numbers · UPI IDs · credit-card-shaped numbers (Luhn) · crypto wallet address patterns — see §10 for engine constraints.

### 7.1 Cross-Platform Feature Parity Notes (from Outrider comparison matrix)
- **Ultra-fast speed:** never crawl full disk sequentially; target high-value locations via `Directory.EnumerateFiles` + aggressive `Parallel.ForEachAsync`.
- **Memory-card / external-media intake:** detect mounted external/removable volumes via `DriveInfo.GetDrives()`, filter for removable/external across all OS.
- **Filter search utility:** reactive Avalonia collection views + LINQ to sort/match/filter live log streams by extension, flag, path text, or timestamp without freezing the UI.
- **BitLocker recovery-key extraction (Windows-only):** WMI `Win32_EncryptableVolume` / `manage-bde -protectors -get C:` via silent background process, gracefully skipped on macOS/Linux via runtime check.

---

## 8. Per-OS Volatile Memory Acquisition (Each Gated Through §0.1 Separately)

> Each OS memory module is its own Gateway Review. RAM capture is the highest-risk area for the footprint/integrity pillars, so none of these proceed to code without explicit per-module approval.

### 8.1 Linux — AVML integration (OPEN DECISION, needs approval)
Proposed approach: embed Microsoft's statically-linked `avml` binary as an `EmbeddedResource`, stream it out at runtime, `chmod +x`, run elevated, capture exit code (validate `0`), purge in a `try/finally`. AVML reads `/proc/kcore`, `/dev/crash`, `/dev/mem` under the hood.

**⚠️ Conflict to resolve first:** extracting `avml` to `/tmp/avml` and `chmod +x`-ing it **writes an executable to the target disk** — directly contradicting the "never write to target" pillar and leaving inode/journal traces. Options to present at the gateway:
- **(A) Extract to the USB/external media instead of target `/tmp`**, run from there → preserves zero-footprint on target. *Recommended candidate.*
- **(B) Extract to target `/tmp`, accept + document the footprint** in the report's footprint log (matches the doc's original proposal, violates the pillar).
- **(C) Memory-map/execute from a RAM-backed mount** (e.g., existing `tmpfs`) where available → no persistent disk write, but availability varies by distro.
All process spawns use argument arrays (no shell string concat) to prevent injection.

### 8.2 macOS — logical volatile-state collection (needs Phase-1 research + approval)
No physical RAM bit-stream on Apple Silicon under SIP/Secure Boot without a `.kext`. Baseline logical collection: `vm_stat`, `memory_pressure`, `vmmap` (targeted PIDs), `sysctl vm.swapusage`, `system_profiler SPHardwareDataType`. Gateway must deliver: a feasibility statement (what works without kext/SIP-lowering), an industry-standard comparison matrix (RECON ITR, Cellebrite Digital Collector, tclahr/uac, AutoMacTC), and 2–3 low-footprint enhancements (Mach task APIs like `proc_pidinfo`/`task_for_pid` vs. BSD CLI parsing; Unified Log streams; `fsevents` cache; `netstat`/`lsof` socket tables; selective process minidumps done SIP-safely).

### 8.3 Windows — volatile memory & triage (needs Phase-1 research + approval)
Gateway must address: user-space vs. kernel-space boundary (why user-space can't do a full physical dump; how tools drop `.sys` drivers); memory-mapping mechanics (`\Device\PhysicalMemory`, `MmMapIoSpace`, `NtQuerySystemInformation`); and how **VBS / HVCI / Credential Guard** block traditional raw dumping. Compare "Full Kernel-Driver RAM Dump" vs. "User-Space Volatile Triage + Selective Process Minidump" (`MiniDumpWriteDump` from `dbghelp.dll` targeting e.g. `lsass.exe`/browsers) + native WMI/CIM volatile querying (netstat, process trees, loaded DLLs, open handles) without dropping a driver. Compare against Magnet RAM Capture, DumpIt, FTK Imager, WinPmem.

---

## 9. Encryption Detection Spec (Gated Through §0.1)

### 9.1 Active Pre-Scan Environment Check
At launch, detect FDE + running security software → live scene-warning banner *before* deep traversal. Targets: BitLocker (AES-CBC/XTS), FileVault 2 (AES-XTS), VeraCrypt/TrueCrypt runtime processes, Windows EFS (CryptoAPI). Steps: query volumes via native APIs (WMI `Win32_EncryptableVolume` on Win; `diskutil cs list`/`apfs list` on macOS; `/proc/mounts` + `lsblk -f` + `/etc/crypttab` on Linux) → map running processes against an encryption-app signature dictionary (`VeraCrypt.exe`, `TrueCrypt.exe`, `cipher.exe`) → trigger critical alert if FDE/encryptor found.

### 9.2 High-Speed File-System Triage
Restrict crawling to high-probability paths (User Profiles, Downloads, Desktop, AppData). On discovery: if `FileAttributes.Encrypted` bit is raised → log EFS hit. For archives (ZIP/RAR/7z) read only initial header bytes, parse the general-purpose encryption bit (e.g. ZIP bit 0) — no unzipping. For unclassified/renamed large files, block-sample the first 1–4 KB and compute **Shannon entropy**; if > 7.7/8 with no standard compressed-file magic header → flag Potential Encrypted Container.

---

## 10. Advanced RegEx & Image Triage Constraints

### 10.1 Pattern Detection Engine
`RegexOptions.Compiled` for speed across text/logs/config · strict `\b` boundary markers to kill false positives · **two-step validation for high-fidelity artifacts** (Step 1: fast Regex targeting; Step 2: native checksum/Luhn validation before confirming a hit — e.g. crypto wallets, credit cards).

### 10.2 High-Value Image Isolation (Outrider Method)
- **Disable live OCR on the target host** to preserve zero-footprint + speed (OCR runs only in Lab Mode).
- Restrict image discovery to specific user-space paths: Desktop, Downloads, Documents, AppData roaming attachment caches.
- Filter via **File Signature Verification** (Magic-Number headers) + chronological metadata filtering (configurable window, e.g. last 30 days).
- Copy matching image buffers into the encrypted triage output container for deferred lab analysis.

---

## 11. Forensic Artifact Map — Concrete Paths Per OS

### Windows
`$MFT`, `$LogFile`/`$UsnJrnl`, registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`, `UsrClass.dat`), `winevt\Logs\*.evtx`, `Prefetch`, `$Recycle.Bin`, `%APPDATA%\Microsoft\Windows\Recent`, `SYSTEM\...\USBSTOR`, `%TEMP%`, `Windows\Temp`.

### macOS
`/var/db/diagnostics`, `/.fseventsd`, `~/Library/Preferences` + `/Library/Preferences`, `/.Spotlight-V100`, `~/Library/Keychains` (metadata only), `~/Library/Application Support/com.apple.sharedfilelist`, `system_profiler SPUSBDataType`, `/private/var/folders`, `/tmp`. *(Live RAM capture SIP-constrained — see §8.2.)*

### Linux
`/var/log/` + `journalctl`, `~/.bash_history`/`~/.zsh_history`, `/etc/cron*` + `/var/spool/cron`, `/proc/mounts`, `dmesg`/udev USB history, `/tmp`, `/var/tmp`. *(RAM acquisition via AVML — see §8.1.)*

---

## 12. Tech Stack — Two Separate "Frontends"

```
A) DESKTOP GUI APP (investigator-facing, on the USB)
   Frontend (UI markup/state):  XAML + MVVM
   Backend (parsing/logic):     C# / .NET 8+ (in-process, no client-server split)
   Desktop GUI framework:       Avalonia UI (Skia-rendered, cross-platform)
   Image handling:              SixLabors.ImageSharp (cross-platform thumbnails)

B) REPORT (static output, opened later in any browser)
   Markup/styling:    Plain HTML + Tailwind CSS (precompiled, see §12.1)
   Interactivity:      Vanilla JS + vendored Chart.js
   Data:               JSON blob injected into template at generation time

Database / local storage (shared):  SQLite, in-memory / temp-scoped only —
                                     wiped on exit. Exported report is the only
                                     thing meant to persist.
```

### 12.1 Report Build Pipeline (Decoupled Dev → Single-File Bundle)
- **Dev paradigm:** design the report as a modular, deeply nested component structure (per-tab/sub-component folders each with their own `.html`, `.css`/Tailwind, `.js`).
- **Hot reload:** full web hot-reload via **Vite** during development (on macOS), so frontend changes render instantly without rebuilding or running the C# backend.
- **Bundling:** a single-file build via **Vite + `vite-plugin-singlefile`** statically compiles and inlines *all* CSS/JS/assets into `<style>`/`<script>` tags of one file, `template.html`.
- **C# integration:** `template.html` is embedded into the `.csproj` as an `<EmbeddedResource>`. A C# utility loads it from memory at runtime, injects collected forensic data into a designated JSON token placeholder, and writes a standalone report file to the triage media.
- **Rule:** never load Tailwind or Chart.js from a CDN in the shipped report — everything inlined so the report opens fully offline. (Tailwind's standalone CLI compiles the static CSS at build time; no Node needed at runtime on the target.)

### 12.2 Report Layout
Left vertical nav listing each parent module with child sub-artifacts nested underneath; main panel leads with summary charts/graphs (hit counts per category, activity timeline, encryption/CSAM flags front-and-center); scrollable per-module detail sections below.

---

## 13. Desktop GUI — Templates, Real-Time Scan, Progress Telemetry

### 13.1 Case/Scan Templates
Saved as lightweight **JSON profile files** (`triage_profile.json`) on the USB. Avalonia reads the JSON at startup to dynamically show/hide tabs, toggle targeted scan directories, and set keyword rules. Investigators individually toggle which drives/volumes to include, plus a one-click "scan everything." Purpose: let a senior investigator build a template that guides non-technical field users.

### 13.2 Real-Time Scan UI — Magnet Outrider Progress Pattern
**Never** use artificial delays, hardcoded percentages, or forced 0–100% steps that cause "jerk-and-stall" behavior. Instead:
1. **Non-deterministic tracking:** main progress bar in **Indeterminate/Marquee** mode — continuous fluid animation proving the thread is alive (total item count is unknown up front).
2. **Live metric counters:** worker threads stream real-time telemetry via state-transfer objects → UI shows live "Items Processed / Files Checked" (incremented as parsed) and "Hits / Alert Flags" (incremented the instant an IoC is spotted).
3. **Discrete phase checkpoints:** engine divided into logical phases (Initialization, Command Execution, Artifact Carving, Report Generation); current phase shown as a status string, ticking off as each completes.

### 13.3 Handoff
On completion, an "Open Report" action launches the generated HTML dashboard in the system default browser.

---

## 14. Why This, Why Not That

**Desktop GUI:** ✅ Avalonia (own Skia renderer, MIT, mature NativeAOT, no bundled browser) — ❌ Electron (bundles Chromium: heavy, slow startup, "ran a browser engine over evidence" is hard to defend in court) — ❌ WPF (Windows-only) — ❌ Qt/C++ (slower dev velocity, licensing complexity).

**Backend:** ✅ C#/.NET NativeAOT (self-contained single-file, direct line to Zimmerman libraries, strong parallelism) — ❌ Python (dependency/packaging pain) — ❌ Go (thinner forensic-lib ecosystem) — ❌ Rust (best perf ceiling, but no direct line to court-tested parsers — re-validation cost).

**Report frontend:** ✅ Plain HTML + precompiled Tailwind + vendored Chart.js (zero runtime dep, opens offline anywhere) — ❌ React/Vue build pipeline for a fundamentally static one-shot document.

---

## 15. Licensing (Gated Through §0.1)

### 15.1 USB-Bound Licensing (BYOD Triage Model)
- **Algorithm:** asymmetric digital signatures (RSA-4096 or Ed25519) + salted hardware hashing (SHA-256).
- **Step 1 — Path detection:** locate root path/drive letter of the portable device the binary ran from.
- **Step 2 — Device fingerprinting:** extract the physical hardware serial from the storage-media controller (bypass spoofable user-mode OS strings).
- **Step 3 — Local hash generation:** salt + SHA-256 the physical identifier (no raw hardware strings stored/compared in plaintext).
- **Step 4 — Asymmetric validation:** read the offline license file (entitlement metadata + signature); verify signature with an embedded public key; confirm the signed hardware hash matches the live-computed hash.

### 15.2 Native Binary Self-Integrity Verification
Post-compile self-hashing (SHA-256): at launch the binary reads its own file, computes a live checksum, compares to a pre-calculated marker; any single-byte tamper (e.g. cracking the license loop) fails the check and terminates immediately.

### 15.3 Architectural Review Gate (before any licensing code)
Evaluate whether portable-media fingerprinting + offline asymmetric verification + native self-integrity checks fulfills professional secure-deployment goals; identify edge cases (**system-clock manipulation**, environment spoofing) and how air-gapped enterprise apps mitigate them; propose refinements if a more secure approach exists; then STOP for approval.

### 15.4 Recommendation Context
Skip a separate physical dongle (works against the "one USB, plug and go" goal); the USB-bound fingerprint *is* the dongle. Validation must work fully offline in the field; embed the public key, verify signature locally, require network only for periodic re-activation/renewal at the lab. Model renewal on the industry-standard annual term. A dedicated **Licensing tab** in the GUI shows: status (active/expired), unlocked feature tier (e.g. whether CSAM hash-matching is enabled for verified LE), expiry date, bound device fingerprint, and an activation-key entry/renewal field.

---

## 16. Bundling Strategy Per OS

No single universal binary auto-detects the host OS at runtime — Outrider ships **dedicated per-OS builds** (its macOS support shipped as its own distinct version). Build three self-contained single-file binaries via `dotnet publish -c Release -r <rid> --self-contained true /p:PublishSingleFile=true`: `win-x64`, `osx-arm64`/`osx-x64` (optionally `lipo`-merged into one universal-for-Mac binary), `linux-x64`. Lay the USB out as three folders/executables with an optional tiny per-platform launcher script that auto-detects and execs the right one so it *feels* like one app.

---

## 17. Third-Party License Compliance
Avalonia (MIT), SixLabors.ImageSharp (verify current license terms — has commercial-use conditions), Eric Zimmerman libraries (generally MIT), AVML (MIT), Tesseract (Apache-2.0). **Verify each library's specific license and attribution individually before bundling** — this is scrutinized in court given the tool's evidentiary role.

---

## 18. Outrider Feature-Parity Checklist

Track our coverage against Outrider feature-by-feature (fill status as modules are approved/built):

| Outrider Feature | Our Module | Status |
|---|---|---|
| Illicit content / CSAM detection (hash, keyword, known apps) | CSAM / Illicit Content Detection (§7) | ☐ |
| Fuzzy/altered-image matching | CSAM fuzzy block-hashing (§7) | ☐ |
| Ultra-fast scan (500 GB in minutes) | Targeted enumeration + parallelism (§7.1) | ☐ |
| Critical Hits UI + thumbnail previews | Report dashboard + ImageSharp thumbnails | ☐ |
| Encrypted volume detection (BitLocker/FileVault/VeraCrypt/PGP) | Encryption Detection (§9) | ☐ |
| BitLocker recovery-key extraction (Win-only) | Encryption Detection (§7.1) | ☐ |
| Predefined user templates | Scan Templates (§13.1) | ☐ |
| Memory-card / external-media intake | DriveInfo external-media detection (§7.1) | ☐ |
| Filter search utility | Avalonia + LINQ reactive filtering (§7.1) | ☐ |
| Keyword hits | Keyword Hits module (§7) | ☐ |
| Hash matching | Hash Matching module (§7) | ☐ |
| Live system artifacts | Live System Artifacts & IoC Radar (§7) | ☐ |
| OS metrics / hardware footprint | OS Artifacts / OS Metrics (§7) | ☐ |
| RAM capture | Per-OS memory modules (§8) | ☐ |
| Desktop screenshot / live capture | Live System Artifacts (§7) | ☐ |
| Crypto wallet / encrypted file detection | File Category Scanner + Encryption (§7, §9) | ☐ |

---

## 19. AI-Assisted Development Plan

- **Every module passes the §0.1 Gateway Review first** — research, comparison, recommended option, explicit approval — *before* any code.
- **Module-by-module**, not all at once — each built, unit-tested against synthetic/sample artifacts (never real case data), and security-reviewed (no stray writes, no logging leaks, no timestamp mutation, no injection vectors) before the next starts.
- **CLI-first** — every module invocable/verifiable headlessly before GUI wiring (`triage scan --module windows.mft --target C: --output ./report`). The GUI is a thin shell over the same CLI-callable registry — no divergent code paths.
- **Per-OS sandboxed VM test environments** validate artifact paths + read-only guarantees per module.
- **Integrity checks in CI:** automated tests asserting a module never writes to its test volume and never changes a test file's `atime`/`mtime`.

---

### Next step
Pick the first module to take through the §0.1 Gateway Review (recommend starting with a low-risk cross-platform collector — e.g. Browser Artifacts or OS Metrics — before the high-risk memory modules in §8). The gateway output for that module (industry standard → open-source baseline → Outrider cross-reference → 2–3 options + recommendation → stop) becomes the next artifact.
