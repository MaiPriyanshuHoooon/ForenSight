# Gateway Review #1 — OS Artifacts / Operating System Metrics

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `OS Artifacts / Operating System Metrics` (parent, cross-platform — Planning.md §7)
> **Status:** ✅ APPROVED 2026-07-15 — Option C (Hybrid, artifact-typed routing). Ready for the C# architecture plan. Locked decisions recorded in §5.
> **Scope (§7):** USB connection history · recently logged-on users · installed applications · active network connections + mapped drives · scheduled tasks/services (Windows) · saved Wi-Fi networks + passwords · user accounts + OS install info (owner, install date, time zone) · System UUID / hardware footprint / external IP / memory-map allocations.
> **Nature:** cross-platform parent (`/modules/crossplatform`) fanning out to per-OS sub-collectors under `/modules/windows`, `/modules/macos`, `/modules/linux`, unified behind one registry entry (§5).

This is the first module through the gate, so it also sets the template for every later review. It is deliberately verbose where later reviews can be terse.

---

## 0. Framing — why this module first, and what makes it different from the memory modules

Every sub-artifact in scope is **host state or persistent configuration**, not a raw evidence dump. That is the whole point of an on-scene triage tool modeled on Outrider: surface *intelligence* (who logged on, what was plugged in, what network is this, what is installed) in minutes, not a forensic image (§1). Compared to the RAM modules in §8, this module is **low-risk on the footprint/integrity pillars** — none of it requires dropping a kernel driver or memory-mapping physical RAM. The residual risks are narrower and specific:

- A handful of sub-artifacts (saved Wi-Fi passwords, all-users enumeration, hardware serials via SMBIOS) require **elevation** and must be logged in the report footprint (§4, Planning.md "Elevation ≠ installation").
- Some *live-API* paths have a known **write side-effect** (the notorious `Win32_Product` MSI reconfiguration) that must be avoided, not just documented.
- Every collection path spawns something — a WMI provider host, a CLI child process — leaving PID lifespan and (on Windows) prefetch traces that are OS-baseline, not voluntary writes (§4 honest-caveat rule).

Per §6.1, the output of this module is almost entirely **System Context Metrics** (the immutable baseline: System UUID, IP maps, install date, normal user list). Only a few results cross into **Threat Anomalies** — e.g. a scheduled task launching from `%TEMP%`, a Wi-Fi profile named to impersonate a corporate SSID, a mapped drive to an unexpected host. Collectors emit facts; the analyzer layer (§6) applies the anomaly threshold. This module is a **collector** and must not itself score.

---

## 1. Industry Standard — how the tier-one tools collect OS/host metrics on-scene

**Magnet OUTRIDER** (the primary analog, treated in full in §3). On a live host it collects — as a named artifact set — USB Device History, Recently Accessed Files, Mapped Network Drives, Prefetch, Extended Drive Info, Firewall Info, Installed Apps, IP Info, Logged-on Users, Network Connections, Operating System Info, Running Processes, Scheduled Tasks, User Accounts, Wi-Fi Info, Wi-Fi Saved Passwords, and Windows Services. It runs from portable media, produces intel "in under six minutes," and offers a normal scan vs. an **admin-level scan** that unlocks all-users data and (on macOS) requires Full Disk Access. This is a near-exact enumeration of our §7 scope — OUTRIDER *is* the spec target here.

**KAPE (Kroll Artifact Parser and Extractor).** Two-stage, and instructive for our collector/analyzer split (§6). **Targets** (`.tkape`, YAML) define *what to copy* — registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`), event logs, etc. — using raw file access (it can use its own raw NTFS handle to copy locked hives without tripping the OS file API). **Modules** (`.mkape`) then run a parser (RECmd, MFTECmd) *against the copied artifacts*. Key architectural takeaway: KAPE **collects raw, parses offline** — it does not query live Win32 APIs for USB history; it copies `SYSTEM`/`SOFTWARE`/`NTUSER.DAT` and parses `USBSTOR`, `MountedDevices`, `MountPoints2`, `Uninstall`, `NetworkList` out of the bytes. This is our Option B.

**Velociraptor.** The opposite philosophy: **live host-state via VQL** without imaging. Built-in artifacts enumerate users (`UserProfileList`), installed programs, running processes, and `netstat`/network connections; on Windows it queries **WMI** directly and can also run KAPE target definitions for raw file collection. It demonstrates that a live-query model can cover the same OS-metrics surface with a much smaller collection footprint than imaging — our Option A. It reads live and is designed for triage of a running box.

**FTK Imager / EnCase.** Full-suite acquisition tools. Their relevant behavior here is **raw volume/sector reads** for hive and config extraction (mounting `\\.\PhysicalDrive` read-only), plus VSS-based access to locked hives. EnCase's live "System Info Parser" / FTK's registry viewer parse the same hive keys we target. They anchor the "raw read, never through the live file API" discipline that Planning.md §4 prefers, but they are heavyweight imaging tools, not fast triage — we borrow the raw-read discipline, not the workflow.

**Net industry pattern:** two camps — **raw-collect-then-parse** (KAPE, FTK, EnCase) and **live-query** (Velociraptor). OUTRIDER pragmatically **blends both**: live APIs for volatile state (network connections, running processes, external IP) and hive/registry reads for persistent history (USB, installed apps, Wi-Fi). That blend is the shape of our recommended option.

---

## 2. Open-Source Baseline — collection mechanics per OS

**Eric Zimmerman's tools (RECmd / Registry Explorer, `Registry.dll`).** The court-tested .NET registry layer and a direct fit for C# (Planning.md §3 "direct line to Zimmerman libraries"). `RECmd` runs batch files (`RECmd_Batch_MC.reb`) that extract the forensically significant keys from any hive: USB device history, `MountedDevices`, network profiles (`NetworkList`), installed software (`Uninstall`), services, and Run/RunOnce. Crucially it operates on a **hive file, offline** — it never calls a live Windows API, so it introduces **zero live-API footprint** and reads the hive's own recorded last-write timestamps rather than mutating anything. The underlying `Registry` NuGet library (MIT) is the parser we would embed for our Option B / hybrid persistent-artifact path.

**UAC (Unix-like Artifacts Collector, `tclahr/uac`).** The macOS/Linux analog to KAPE for our purposes. Shell script, no install, runs from portable media, **respects order of volatility**, and drives everything through **YAML artifact definitions** resolved to one of five collectors: `command`, `file`, `find`, `hash`, `stat`. For OS metrics it shells to the platform's own built-in tools — `netstat`, process listings, `/etc/passwd`, `/etc/NetworkManager`, `system_profiler` on macOS — and captures their stdout. It is the reference for "shell to native CLIs, capture output, respect volatility order" — our Option A on the Unix side. It explicitly documents that its own execution perturbs the system and orders collection to minimize that.

**AutoMacTC (macOS).** Python triage framework for a running Mac. Its modules read `~/Library` plists, `SystemVersion.plist` (OS install/version), user records, and network config, largely by **parsing files and plists directly** rather than by shelling out, which sidesteps the process-spawn/Unified-Log footprint that `system_profiler`/`scutil` incur. It is the reference for "prefer native plist/config reads over CLI shell-out on macOS" — the low-footprint macOS path.

**Baseline synthesis:** the open-source world gives us both idioms in mature, license-compatible form — `Registry.dll` (MIT) for offline hive parsing on Windows, and the UAC/AutoMacTC pattern (built-in tools + direct config reads, volatility-ordered) for Unix. We do not need to invent parsing; we need to choose *when to read raw vs. query live* per sub-artifact.

---

## 3. Magnet OUTRIDER cross-reference (highest weight — closest analog)

OUTRIDER is the explicit model for this whole tool (Planning.md §1, §7 "Naming aligns with Outrider's real module structure"), and this module maps almost one-to-one onto its OS-artifact set. Detail that drives our design:

**Coverage parity.** Our §7 scope is effectively OUTRIDER's OS-artifact list re-stated. The mapping:

| Our §7 sub-artifact | OUTRIDER artifact | Notes |
|---|---|---|
| USB connection history | USB Device History | Registry `USBSTOR`/`MountedDevices`/`MountPoints2` on Win; `SPUSBDataType`/IORegistry on mac; udev/`/sys` on Linux |
| Recently logged-on users | Logged on Users | live session + profile-list history |
| Installed applications | Installed Apps | Uninstall registry keys (Win), `/Applications` + receipts (mac), `dpkg`/`rpm` (Linux) |
| Active network connections + mapped drives | Network Connections, Mapped Network Drives | live socket table + mapped-drive enumeration |
| Scheduled tasks / services (Win) | Scheduled Tasks, Windows Services | Task Scheduler store + Services registry |
| Saved Wi-Fi + passwords | Wi-Fi Info, Wi-Fi Saved Passwords | **elevation-gated** (see below) |
| User accounts + OS install info | User Accounts, Operating System Info | owner/install-date/time-zone |
| System UUID / hardware / external IP | Extended Drive Info, IP Info | SMBIOS/hardware serials, external-IP lookup |

**Normal vs. admin-level scan = our elevation tiering.** OUTRIDER runs a normal scan (current-user-scope, no elevation) and an **admin-level scan** that retrieves *all* user accounts and the elevation-gated artifacts. On macOS the admin scan requires the operator to grant **Full Disk Access** and launch `admin.outrider`. This directly justifies our design: sub-artifacts split into a non-elevated tier and an elevation-required tier, and the elevation state is surfaced to the operator and **recorded in the footprint log** — exactly the §4 "Elevation ≠ installation, document it" rule. We should mirror OUTRIDER's UX: run what we can unprivileged, clearly flag which sub-artifacts were skipped for lack of elevation rather than failing the scan (Planning.md §4 dynamic-fallback rule).

**Wi-Fi saved passwords is the sharpest elevation case.** OUTRIDER surfaces cleartext saved Wi-Fi keys; on Windows that is `netsh wlan show profile <name> key=clear`, which returns the key only under elevation (basic profile *listing* works unprivileged; the *cleartext key* needs admin). On macOS the equivalent is a Keychain read (`security find-generic-password -wa <ssid>`) which triggers a **TCC/Keychain authorization prompt** and needs admin; on Linux the PSK sits in `/etc/NetworkManager/system-connections/*.nmconnection`, **root-readable only**. Every one of these is elevation-gated and must appear in the footprint log with the privilege actually used.

**Speed model.** OUTRIDER's "under six minutes" is possible precisely because OS metrics are cheap point queries and small hive reads — not disk crawls. This module should be one of the fastest in the tool; nothing here justifies full-disk enumeration.

**Footprint honesty.** OUTRIDER itself documents (and Planning.md §4 echoes) that true zero-footprint is unachievable on Windows — running any `.exe` writes a prefetch entry, connecting any USB writes `USBSTOR`. Our module inherits that baseline. Our obligation is unchanged: never *voluntarily* write, and transparently log the OS-level side effects our collection triggers (WMI provider host spawn, each CLI child process's prefetch/PID trace).

---

## 4. Architectural Options — how WE collect these across all three OS

All three options are evaluated against the non-negotiables (Planning.md §3–4): **read-only target access, no timestamp mutation, no logs, ephemeral in-memory state, offline-first, argument-array process spawns only (§0.2), and honest footprint logging.** External-IP lookup is the sole sub-artifact that needs network egress and is gated/skipped offline in every option.

A shared reality across all options: this module is **user-space only**. None of the OS-metrics sub-artifacts require a kernel driver or ring-0 access — unlike the §8 RAM modules, there is **no kernel-space footprint** to weigh here. The kernel/user distinction collapses to "which user-space mechanism, and what does *it* perturb."

### Option A — Live OS-native APIs / CLI-first (query the running OS)

Query the live OS for everything: **Windows** via WMI/CIM (`System.Management`, `ManagementObjectSearcher`) — `Win32_ComputerSystemProduct` (UUID), `Win32_OperatingSystem` (install date, owner, TZ), `Win32_UserAccount`, `Win32_Service`, `Win32_ScheduledJob` + Task Scheduler COM, `Win32_NetworkAdapterConfiguration`, `Win32_MappedLogicalDisk`, `Win32_PnPEntity`/`Win32_USBHub` (USB), plus `netsh wlan` for Wi-Fi. **macOS** via `system_profiler` (`SPHardwareDataType`, `SPUSBDataType`, `SPApplicationsDataType`), `scutil`, `networksetup`, `dscl`, `security` (Keychain). **Linux** via `lsusb`/`udevadm`, `dpkg`/`rpm`, `ss`/`netstat`, `nmcli`, `/etc/passwd`, `hostnamectl`.

- **Footprint:** highest of the three. Every WMI query spawns/uses `WmiPrvSE.exe`; every CLI shell-out is a child process with its own PID lifespan and (Windows) prefetch entry — all OS-baseline side effects, must be logged. **Read-only:** mostly yes, but with one landmine — **`Win32_Product` triggers an MSI self-repair/reconfiguration on every install (a write + Application-event-log entries)** and is **forbidden**; installed-apps must come from the `Uninstall` registry key or `dpkg`/`rpm`, never `Win32_Product`. **Timestamps:** live APIs/CLIs don't touch file `atime`/`mtime` (they read kernel structures, not the artifact files), so this option is actually *safer on timestamps* than raw file reads that go through the standard file API.
- **Speed:** fast for point queries; WMI has ~100–300 ms per-namespace warm-up but is negligible against a full scan.
- **Argument arrays (§0.2):** mandatory — every `netsh`/`system_profiler`/`nmcli` invocation must be `ProcessStartInfo` with an argument list, never a concatenated command string.
- **Elevation:** all-users enumeration, `netsh wlan ... key=clear`, Keychain Wi-Fi reads, and SMBIOS serials need admin/root; documented per-artifact in the footprint log; unprivileged scan degrades gracefully (§4).
- **Verdict:** best coverage of **volatile** state (live network connections, mapped drives, running-session users) that has no on-disk artifact to parse. Weakest on footprint and drags in the `Win32_Product` trap.

### Option B — Raw hive / config-file parsing (KAPE / EZ-tools discipline)

Never query a live API. On **Windows**, obtain the hive bytes (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `UsrClass.dat`) via **raw read** and parse with Zimmerman's `Registry.dll`: `USBSTOR`/`MountedDevices`/`MountPoints2` (USB + mapped drives), `Uninstall` (installed apps), `NetworkList` (Wi-Fi/known networks), `Win32_*`-equivalent keys for services/scheduled tasks, `SAM` for user accounts, `SOFTWARE` for OS install info. On **macOS/Linux**, parse the config/plist/db files directly (AutoMacTC style): `SystemVersion.plist`, `com.apple.preferences.plist`, NetworkManager `.nmconnection` files, `/etc/passwd`, `dpkg/status`, journald DBs.

- **Footprint:** lowest **live** footprint — no WMI host, no CLI children, no prefetch churn beyond our own binary. **But** the way we get a *locked* live hive is the catch: reading `SYSTEM`/`SAM` on a running Windows box means either (a) a **raw NTFS handle / `\\.\` volume read** (read-only, no timestamp change — the preferred §4 path) or (b) a **Volume Shadow Copy**, which *creates a shadow copy = a real write footprint*. VSS is to be avoided; raw-volume read is the intended mechanism and must be genuinely read-only.
- **Read-only / timestamps:** excellent when done via raw sector reads (bypasses the file API entirely, cannot bump `atime`) — this is exactly Planning.md §4's stated preference.
- **Speed:** very fast to parse (small hives), but raw-volume NTFS traversal to *locate* the locked hive adds engineering complexity.
- **Coverage gap:** **cannot see live volatile state.** Active TCP connections, current external IP, live mapped-drive sessions, currently-logged-on session — these have no persistent on-disk artifact and are simply **invisible** to a pure-parse approach. For an on-scene *live* triage tool (§1) that is a real coverage hole.
- **Elevation:** raw-volume reads and `SAM`/shadow access need admin/root regardless; documented in footprint log.
- **Verdict:** best on footprint and timestamp integrity for **persistent history**; blind to the live network/session state that is half the point of on-scene triage.

### Option C — Hybrid, artifact-typed routing (Recommended)

Route each sub-artifact to the mechanism that fits its *nature*, not a one-size dogma — mirroring what OUTRIDER and Velociraptor actually do in practice:

- **Persistent history → raw/offline parse (Option B path):** USB connection history, installed applications, saved Wi-Fi *profiles*, OS install info (owner/date/TZ), scheduled tasks/services definitions, user-account list. Read hive bytes via **raw-volume read** (never VSS, never the standard file API) and parse with `Registry.dll` on Windows; parse plists/config files directly on macOS/Linux. This keeps the timestamp-integrity-critical, court-scrutinized artifacts on the cleanest read path.
- **Volatile live state → live API/CLI (Option A path):** active network connections, current mapped-drive sessions, currently-logged-on session, external IP, live hardware/UUID via SMBIOS. There is no on-disk artifact for these; they *must* be queried live. Windows via CIM (`System.Management`), macOS/Linux via argument-array CLI shell-outs, ordered by volatility (UAC discipline).
- **Elevation-gated cleartext secrets → explicit privileged path, always logged:** saved Wi-Fi *passwords* (`netsh wlan ... key=clear` / Keychain / `.nmconnection`). Attempted only when elevation is present; each attempt (and each skip) written to the footprint log with the privilege used.

- **Footprint:** minimized by construction — live APIs used *only* where no artifact exists, so we don't pay the WMI/CLI spawn cost for data we could read cold. **`Win32_Product` never used** (installed apps come from the `Uninstall` hive key). Every unavoidable side effect (raw-volume handle open, each CLI child PID/prefetch, WMI host for the few live queries, elevation used) is enumerated in the report footprint log per §0.2 / §4.
- **Read-only / timestamps:** persistent artifacts on the raw-read path (no `atime` mutation); live queries touch kernel structures, not files. Strongest overall integrity posture.
- **Speed:** fast — small hive parses + a handful of point queries; no disk crawl.
- **Argument arrays / injection safety:** every CLI spawn is an argument array, strict `\b` regex on any parsed output, async IO boundaries (§0.2).
- **§6.1 classification:** collector emits raw facts tagged **System Context Metrics** by default (UUID, IP map, install date, user list, normal USB history); the analyzer layer later promotes specific results to **Threat Anomalies** (task from `%TEMP%`, impersonating SSID, unexpected mapped host). Collector never scores.
- **Cross-OS structure (§5):** one registry-visible parent `crossplatform` entry; per-OS sub-collectors under `/modules/{windows,macos,linux}` that **return an empty result set and yield cleanly on the wrong OS** (§4 dynamic native fallback) — no blind execution, no throw.

**Recommended Option: C (Hybrid, artifact-typed routing).** It is what the closest analog (OUTRIDER) and the live-triage reference (Velociraptor) do in practice, it keeps timestamp-sensitive persistent artifacts on the raw-read path Planning.md §4 explicitly prefers, it avoids the `Win32_Product` write-trap, and it still captures the live network/session state that a pure-parse approach (Option B) is structurally blind to — all while confining elevation and live-API footprint to the minimum set of sub-artifacts that genuinely require them, each logged for court transparency.

---

## 5. Locked decisions (approved 2026-07-15)

1. **Windows locked-hive access → raw-volume NTFS read.** Read hive bytes directly off the volume, bypassing the file API; never VSS (a shadow copy is a write). The zero-footprint / no-`atime`-mutation path per Planning.md §4.
2. ~~**External-IP lookup → attempt if online, else skip-and-log.**~~ **AMENDED 2026-08-16 — user-approved (`net-1`): the external-IP lookup is OPT-IN and OFF by default (`--external-ip`).**

   Attempt-if-online was the wrong default. This is the tool's *only* outbound request, and it fires **from the seized machine** — it is egress the operator never authorised, cannot recall, and could not switch off. It lands in the suspect's own network logs and in any monitoring on that segment, which on a covert job is a disclosure risk in itself. Offline-first (§3) means the default pass emits nothing onto the network.

   **What still stands:** when enabled, the mechanism is unchanged — one HTTPS GET, offline degrades to skip-and-log, never blocks a scan. **What is added:** the OFF path is not silent. The footprint log records that the external IP was *deliberately not sought*, and the report's scan-settings table carries an explicit row saying a blank external IP is a choice, not a finding that the target had no connectivity. Gated once in `ExternalIpProbe`, so all three OS collectors inherit it. Still the sole network-touching sub-artifact — and now the sole one that never runs unasked.
3. ~~**Elevation UX → mirror OUTRIDER's normal-vs-admin split.**~~ **AMENDED 2026-08-16 — user-approved: ForenSight runs ELEVATED ONLY.** There is no unprivileged tier to build or verify. Running the tool with administrator/root rights is the operating premise of the product, not a mode.

   This is already true in practice and was discovered, not designed: the licence gate hard-fails before any collector starts (`SerialUnreadable` — reading the storage-media controller serial requires elevation), so **no unprivileged code path in any module is reachable at all**. On Windows it is also the only workable posture: the OS holds `SOFTWARE`/`SYSTEM` exclusively open, so unelevated OS Artifacts would return near-nothing regardless.

   **What still stands:** the privilege actually used is written to the footprint log on every run, and an elevation-gated sub-artifact that cannot be read still degrades with an honest disclosure rather than a silent zero (§4). What is dropped is the *dual-tier UX* — do not build, test, or verify a normal-vs-admin split, and do not treat an unelevated pass as a gate on any module.
4. **macOS collection → CLI shell-out for v1.** `system_profiler`/`scutil`/`dscl` via argument arrays (UAC-proven, faster to ship); each child process's PID/Unified-Log trace is logged in the footprint report. Native IOKit/SystemConfiguration reads deferred as a later low-footprint optimization.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

## Amendment, 2026-12-30: Bluetooth, format dates

`Bluetooth Devices` and the system volume creation date were added on the operator's request. On Windows, pairing keys are used only to mark a device as paired and are never recorded.
