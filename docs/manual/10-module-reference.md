# 10 — Module reference

What every module reads, how it decides, what it does on each operating system and what it deliberately leaves out. Modules are grouped by operating system, then by module. Each module shows its **Live Triage** tier (the default, run on-scene) and its **Lab Mode** tier (`--lab`, run later at headquarters) together, so one section answers what a module does in either mode.

The reference is checked against the module registry in `src/ForenSight.Modules/ModuleRegistration.cs`. The one-line capability list is [9 — Feature list](09-feature-list.md); where the two differ, the code decides.

## 10.1 How to read this chapter

Every module is described in the same six parts:

| Heading | What it answers |
|---|---|
| **In plain language** | What this finds, explained to someone who is not an engineer |
| **Technically** | What it actually reads, in the artifact's own vocabulary |
| **Logic and algorithm** | The decision procedure: how raw bytes become an artifact |
| **Data flow** | Where the bytes come from and where they go |
| **Per-OS behaviour** | Cross-platform first, then Windows / macOS / Linux specifics |
| **Works with** | Which other modules consume or feed this one |

A **module** is one registry entry: one checkbox in the GUI, one `-m` id on the CLI. A **sub-module** (called a *sub-artifact* in the code and an *artifact type* in the report) is one named evidence type inside it, for example `USB Device History` inside `crossplatform.osmetrics`. The report's navigation is built from these names automatically, so what is listed here is what appears in the report.

A heading that begins **Lab Mode tier** describes what `--lab` adds to the module above it. Where Lab Mode has its own registry entry (for example `windows.artifacts.lab`), the Live and Lab ids share one section.

## 10.2 The shape of a scan

```
   ┌──────────────┐
   │ TARGET SYSTEM│   read-only, always
   └──────┬───────┘
          │  raw bytes, OS APIs, argument-array child processes
          ▼
   ┌──────────────┐
   │  COLLECTORS  │   emit FACTS only — never a severity, never a judgement
   └──────┬───────┘
          │  Fact { ModuleId, SubArtifact, Classification, Fields{}, Severity = null }
          ▼
   ┌──────────────────────────┐
   │ EPHEMERAL SQLITE STORE   │   in-memory / temp-scoped, wiped when the process exits
   └──────┬───────────────────┘
          │  every fact, every field
          ▼
   ┌──────────────┐
   │  ANALYZERS   │   OS-agnostic; read facts + local sidecar lists; assign SEVERITY
   └──────┬───────┘
          │  new Fact rows, this time WITH a Severity
          ▼
   ┌──────────────────────────┐
   │ NOISE CLASSIFIER → BUDGET│   tags stale/noisy rows, caps per-sub-artifact volume
   └──────┬───────────────────┘
          ▼
   ┌──────────────────────────────────────────────┐
   │ <--output>/<case-number>/                    │
   │   facts.json      the complete record        │
   │   footprint.json  every side effect caused   │
   │   report.html     the self-contained exhibit │
   └──────────────────────────────────────────────┘
```

**The one-way rule.** Data moves left to right and never back. A collector cannot ask an analyser
anything, and an analyser cannot touch the target. This is not stylistic — it is what lets the tool
state, and a court accept, that the scoring logic never influenced what was collected.

**The case folder.** Everything a run writes lands in `<--output>/<case-number>/`. Re-running the
same case number nests the new run under a `run-<UTC-timestamp>` sub-folder instead of overwriting,
so a completed exhibit is never destroyed by a repeat scan.

## 10.3 Live Triage and Lab Mode

**Live Triage is the default mode.** It is what an investigator runs standing at a seized machine, on-scene, with minutes rather than hours. **Lab Mode** is the heavy tier. It is meant to run later, at headquarters, against an image or a seized machine that is no longer on-scene. It is enabled with `--lab` / `-l`, or the Lab template in the GUI.

Lab Mode is not "the same scan, slower". It changes what the tool is *willing to touch*.

| | Live Triage | Lab Mode |
|---|---|---|
| **Where** | On-scene, machine in front of you | At HQ, image or seized machine |
| **Budget** | Minutes | Hours |
| **File bodies** | Metadata, headers, bounded samples | Full parsing, OCR, decompression |
| **Deleted data** | Surviving metadata (Trash, `$MFT` entries) | Carving raw bytes with no metadata at all |
| **Databases** | Live records | Freelists, WAL frames, rollback journals |
| **Persistence** | Report + facts only | Optional encrypted full-text index at rest |
| **Question** | "What kind of machine is this, and what is happening now?" | "What is actually in it?" |

Two design consequences follow, and both are deliberate:

- **Lab Mode still runs everything Live Triage runs.** It is additive. A Lab report is a superset.
- **Lab modules are separate registry entries, not Lab-gated tiers bolted onto Live modules** (`windows.artifacts` *and* `windows.artifacts.lab` are two ids). This keeps the licence boundary between the LIVE and LAB tiers at the module-id level instead of behind per-artifact tier checks scattered through the code.

### What Live Triage refuses to do

Live Triage is defined by what it **refuses to do**, not by a time limit:

- **No file-body reads outside a bounded sample.** Content extraction, OCR and deep document parsing are Lab-only. Live Triage reads metadata, headers and first blocks.
- **No deep recovery.** Carving unallocated space, deleted-SQLite-record recovery and full `$MFT` super-timelines are Lab-only.
- **Row caps on every database query.** A browser history with 400,000 rows returns the cap, not all of it, and the cap is disclosed. Live Triage is a lead-generation pass, not a reconstruction.
- **Targeted enumeration, never a crawl.** Every collector goes straight to known artifact locations. Nothing walks a whole disk.

The consequence worth understanding: **`--target` is not a folder to scan.** Most modules ignore it entirely and read fixed OS locations instead, because that is where the evidence lives. `--target` identifies the volume or scope; it is not a search root. Only `crossplatform.contentextraction` walks it, and `crossplatform.carving` reads it as a raw surface.

Each item left out of Live Triage is **disclosed in the Scan Activity Log when it is skipped**, naming the flag that would enable it. A Live Triage report tells you what it did not look at.

| Not done in Live Triage | Where it lives | Why |
|---|---|---|
| Read document/image bodies for text | Lab + `--content-extraction` | Minutes-budget; parsing is slow |
| OCR images and scanned PDFs | Lab + `--content-extraction` | Same |
| Carve free space (or the whole disk) | Lab + `--carve-unallocated` (or `--carve-whole-disk`) | Slow and false-positive-heavy |
| Recover deleted SQLite records | Lab | Deep-recovery pass over freelists and WAL frames |
| Full `$MFT` timeline and `$UsnJrnl` | `windows.artifacts.lab` | Millions of records |
| Every Windows event log | `windows.eventlogs.lab` | Hundreds of channels, full-record parse |
| journald / syslog / auditd | `linux.artifacts.lab` | Binary journal decode |
| FSEvents, Spotlight, further unified logs | `macos.artifacts.lab` | Per-volume gzip log decode, index parse |
| Container layer walk and volume contents | `linux.containers.lab` | Walks every layer of every container |
| Wallet internals + extension LevelDB | Lab | Full structural parsing |
| YARA content scanning | Lab | Full content scan per candidate |
| Persistent full-text search index | Lab + `--export-index` | Writes evidence content at rest |

### Double-gating: why `--lab` alone is not enough

The heaviest and most invasive capabilities require **two** switches:

| Capability | Gate 1 | Gate 2 |
|---|---|---|
| Document + OCR extraction | `--lab` | `--content-extraction` |
| Carving (free space) | `--lab` | `--carve-unallocated` |
| Carving (whole disk) | `--lab` | `--carve-whole-disk` (turns carving on by itself) |
| Persistent search index | `--lab` | `--export-index` + a key mode |
| Memory and swap file export (Windows) | `--lab` | `--recover-memory-swap-files` |
| FileVault snapshot mount | none | `--recover-filevault-snapshots` |
| RAM capture | none | `--capture-ram` |
| BitLocker recovery key | none | `--bitlocker-recovery-key` |

`--lab` is a *mode*, and an operator sets it once for a whole class of work. It must not silently imply "and also OCR every image on this disk", "and also write a database of evidence content to disk", or "and also mount a snapshot". Each of those is a separate decision with separate consequences, so each takes a separate, explicit flag.

## 10.4 Module index

| Module id | Display name | Runs on | Tier | Section |
|---|---|---|---|---|
| `crossplatform.osmetrics` | OS Artifacts | Windows, macOS, Linux | Live | 10.5 |
| `crossplatform.browser` | Browser Data | Windows, macOS, Linux | Live (deleted-record recovery is Lab) | 10.5 |
| `crossplatform.filecategory` | File Types | Windows, macOS, Linux | Live (wallet parsing is Lab) | 10.5 |
| `crossplatform.encryption` | Encryption | Windows, macOS, Linux | Live | 10.5 |
| `crossplatform.liveioc` | Live System | Windows, macOS, Linux | Live | 10.5 |
| `crossplatform.ramacquisition` | RAM Capture (Windows, Linux), Live Memory (macOS) | Windows, macOS, Linux | Live, opt-in `--capture-ram` | 10.5 |
| `crossplatform.deletedfiles` | Deleted Files | Windows, macOS, Linux | Live | 10.5 |
| `crossplatform.contentextraction` | Document Text | Windows, macOS, Linux | Lab only | 10.5 |
| `crossplatform.carving` | Carved Files | Windows, macOS, Linux | Lab only | 10.5 |
| `windows.artifacts` | Windows Artifacts | Windows | Live | 10.6 |
| `windows.artifacts.lab` | Windows Artifacts (Lab) | Windows | Lab only | 10.6 |
| `windows.eventlogs` | Event Logs | Windows | Live | 10.6 |
| `windows.eventlogs.lab` | Event Logs (Lab) | Windows | Lab only | 10.6 |
| `macos.artifacts` | macOS Artifacts | macOS | Live | 10.7 |
| `macos.artifacts.lab` | macOS Artifacts (Lab) | macOS | Lab only | 10.7 |
| `linux.artifacts` | Linux Artifacts | Linux | Live | 10.8 |
| `linux.artifacts.lab` | Linux Artifacts (Lab) | Linux | Lab only | 10.8 |
| `linux.containers` | Containers | Linux | Live | 10.8 |
| `linux.containers.lab` | Containers (Lab) | Linux | Lab only | 10.8 |
| `mobile.android` | Android Phone | Any host, `--device android:<serial>` | Live | 10.9 |
| `mobile.android.syslogs` | Syslogs | Any host, Android scan | Live | 10.9 |
| `mobile.ios` | iPhone | Any host, `--device ios:<udid>` | Live | 10.9 |
| `mobile.ios.sysdiagnose` | Sysdiagnose | Any host, iPhone scan | Live | 10.9 |
| `analyzers.keywordhash` | Keyword Matches | n/a | Analyser (YARA is Lab) | 10.10 |
| `analyzers.encryption` | Encryption Risk | n/a | Analyser | 10.10 |
| `analyzers.liveioc` | Threat Signals | n/a | Analyser | 10.10 |
| `analyzers.osartifacts` | Artifact Risk | n/a | Analyser | 10.10 |
| `analyzers.carvedname` | Carved Names | n/a | Analyser | 10.10 |

The phone modules are offered only for a `--device` target and never in a computer run. The correlation engine, which produces Correlated Findings, the Triage Assessment and the concealment-signals finding, runs after every module and is described in 10.10.

## 10.5 Cross-platform modules

These modules run on Windows, macOS and Linux. The module id, the artifact type names and the artifact shape are identical on every OS; only the locations read and the OS tools used differ.

### OS Artifacts — `crossplatform.osmetrics`

> Gateway Review #1 · `docs/decisions/os-artifacts-metrics.md` · every OS

#### Sub-modules

| Sub-artifact | What it establishes |
|---|---|
| `OS Install Info` | Which OS, which build, installed when — the baseline every timestamp is judged against |
| `User Accounts` | Who has an account on this machine |
| `Recently Logged-On Users` | Who actually used it, and when |
| `Installed Applications` | What software a person actually installed |
| `Hardware Footprint` | Machine identity — serial, model, UUID, CPU, RAM |
| `USB Device History` | Which external media was attached |
| `Saved Wi-Fi Networks` | Which networks this machine has joined |
| `Mapped Network Drives` | Which shares it reaches |
| `Bluetooth Devices` | Which Bluetooth devices were paired or remembered. Windows also gives the last connection; Linux gives only the date the record was written; macOS dates are in `Unified Logs` |

`OS Install Info` also gives the date the system volume was created (`system_volume_formatted_utc`): the first `$MFT` record on Windows, the Data volume on macOS, the root file system on Linux. Only the latest format is known. On Windows, a format date later than the install date carries a note that the clock was probably changed during setup. `USB Device History` gives the volume creation date and, on Windows, `reformatted_between` when one device later appears with a new volume serial number.

#### In plain language

This is the machine's identity card. Before any finding means anything, you need to know whose
computer this is, who used it, what was installed, and what was plugged into it. A photo on a disk
is evidence only once you can say which machine it was on and who was logged in.

`USB Device History` is the one investigators reach for most: it survives the device itself being
gone. **What survives is not the same on every OS, and the difference matters in a report:**

- **Windows** keeps a true registry of past mass-storage devices. A USB stick attached two years ago
  and never seen again still leaves its vendor, product and **serial number** here.
- **macOS keeps no equivalent.** There is no serial number for a device that has been unplugged. What
  survives is the Finder's record of which **volumes** were mounted — a name and a mount point, no
  device identity, no attach timestamp. The unified log's USB records were measured at ~100 seconds
  to scan 30 days and retained nothing useful past rotation, so they are not used.
- **Linux** keeps no USBSTOR registry. The history is carved from the kernel's own USB lines and the
  udisks mount lines (journald natively; rotated text logs only for the time range before the journal
  begins), joined with the live `sysfs` snapshot, and folded into one row per physical device: vendor,
  product, serial, connect times, last removal and mounts. It reaches back as far as the logs do.

This section reports **external media only**. On macOS that means installers are excluded: mounting a
downloaded `.dmg` creates a `/Volumes/…` entry that is indistinguishable from a USB drive by name.
The bookmark that Finder stores says which is which — a volume served by a disk image carries an
extra resource level naming the image file, and a volume on physical media does not. Volumes sitting
on the machine's own internal disk are excluded the same way, by cross-checking the live storage map.
On a real dev Mac this took the section from 113 rows to 8. Every suppressed entry is counted in the
Scan Activity Log; nothing is skipped unread.

`Installed Applications` applies the same discipline. macOS reports only bundles under
`/Applications`, a user's `~/Applications` or a download folder — `/System`, `/Library`, `/usr` and
`/private` hold CoreServices helpers, framework-embedded agents and uninstaller stubs, which are
plumbing, not installed software (427 bundles → 73 on the dev host). Windows suppresses Uninstall
keys flagged `SystemComponent`, typed as an update/hotfix, or owned by a parent product. Both are
**reporting** filters with a counted Scan Activity Log entry, never a collection limit.

#### Technically

One registry-visible parent module fanning out to three per-OS sub-collectors. The registry, CLI and
GUI only ever see the single id `crossplatform.osmetrics`; the OS routing is internal.

#### Logic and algorithm

1. Detect host OS at runtime (never at build time).
2. Dispatch to the matching sub-collector.
3. Each sub-artifact runs **independently**, wrapped so one failure cannot take down the others.
4. A failure is recorded as a Scan Activity Log entry naming the sub-artifact and the reason — never a
   silent empty result, and never a thrown exception.

That third point is the whole fault model: a Full Disk Access denial on one artifact costs you that
artifact and nothing else.

#### Data flow

```
runtime OS detect → per-OS sub-collector → OS API / config file / argument-array child process
                  → parse → Fact(SubArtifact = "USB Device History", Fields{...}) → store
```

#### Per-OS behaviour

**Cross-platform (identical everywhere).** The module id, the sub-artifact names, the fact shape,
and the fault-isolation model. A report from a Windows scan and a report from a Linux scan have the
same navigation tree.

**Column names are normalised across all three OSes** — one key per concept, and a collector with
nothing for a column leaves it null rather than inventing a differently-named one. `vendor`,
`serial_number`, `device_kind`, `attached_now`, `last_seen_utc`, `install_location`,
`model_identifier`, `cpu_type`, `physical_memory`. `physical_memory` uses the same probe and
formatter everywhere, so it no longer reads `8 GB` on macOS, `8039312 kB` on Linux and blank on
Windows.

**Saved Wi-Fi passwords (always on when elevated).** Every elevated scan, Live Triage included, adds the
stored key of each network to `Saved Wi-Fi Networks` on Windows (`netsh`, DPAPI unsealed as SYSTEM), macOS
(System keychain decrypted in-process) and Linux (NetworkManager connection files). The Scan Activity Log
states the read; an unprivileged scan records that it was not read. `--wifi-passwords` is accepted and does nothing.

**Windows.** Registry-driven. `SYSTEM\ControlSet00x\Enum\USBSTOR` yields USB vendor/product/serial
with the key's last-write time as an attach-recency proxy — USBSTOR records mass storage only, so a
keyboard or dongle never appears; `SYSTEM\MountedDevices` maps devices to drive letters; the
Uninstall keys yield installed applications; `cpu_type` comes from the live `HARDWARE` hive, never
from WMI (`Win32_Processor` spawns a provider host, and `Win32_Product` triggers an MSI
reconfiguration — a WRITE on a seized machine).

**macOS.** Argument-array CLI shell-out to `system_profiler`, `scutil`, `dscl`, `networksetup` and
`security` — each child process recorded in the Scan Activity Log. Native IOKit reads are a deferred
optimisation, not v1 scope. Some artifacts need Full Disk Access; a denial degrades that one
sub-artifact with the grant-FDA guidance attached. External-media history is the exception to the
shell-out rule: it is parsed in-process from the Finder's `FavoriteVolumes` shared-file-list,
including the stale `.sfl2`/`.sfl3` generations, which hold volumes already dropped from the current
list. `cpu_type` reads Apple Silicon's `chip_type` as well as Intel's `cpu_type` — the column was
blank on every M-series Mac until it did.

**Linux.** Direct config and `sysfs` file reads — **no** `dpkg`, `nmcli` or `lsusb` shell-out at
all. USB devices are classed by their USB-IF class code so hubs, keyboards and webcams stay out of an
external-media section; the test is **fail-open** — only a positive non-storage match suppresses, so a
device whose class cannot be read is still reported rather than silently dropped. This is deliberately below the Scan Activity Log budget the open-source baseline (UAC) accepts: no
child PID, no process-accounting entry, nothing for the target's own audit log to record beyond an
`open()`. User accounts and logon history are deliberately *not* collected here because
`linux.artifacts` already reads `passwd`/`group`/`wtmp` — a second copy would double-count.

#### Works with

Feeds `analyzers.keywordhash`, which scans every string field. Note the deliberate carve-out: the
built-in PII engine skips `publisher`, `vendor`, `maintainer` and `signer` fields. On a real Ubuntu
host all 1,515 dpkg packages carry the same distro mailing-list address, which would otherwise emit
1,515 identical "PII Hit" findings. Operator-supplied keyword lists still scan those fields.

### Browser Data — `crossplatform.browser`

> Gateway Review #2 · `docs/decisions/browser-artifacts.md` · every OS

#### Sub-modules

| Sub-artifact | Live Triage | Notes |
|---|---|---|
| `Browsing History` | ✅ | **One row per page title**, with every URL and visit time carried |
| `Downloads` | ✅ | Source URL, target path, bytes received — the provenance chain |
| `Bookmarks` | ✅ | Deliberate saves, not incidental visits |
| `Search Terms` | ✅ | What was typed — **one row per term**, not per result URL |
| `Cookies (Metadata)` | ✅ | Host, name, expiry — **never values** |
| `Autofill (Metadata)` | ✅ | Field names — **never values** |
| `Saved Logins (Metadata)` | ✅ | Origin and username — **never passwords** |
| `Open Tabs / Sessions` | ✅ | What was on screen at seizure |
| `Sites Missing From History` | ✅ | Sites the browser records elsewhere (cookies, saved logins and similar) that no longer appear in its history (Chromium) |
| `Top Sites` | ✅ | The browser's own frequency ranking |
| `Cache (Metadata)` | ✅ | Entry metadata only |
| `Extensions` | ✅ | Installed add-ons, including wallet extensions |
| `Recoverability Disclosure` | ✅ | States what was *not* recoverable and why |
| `Deleted History (Recovered)` | ❌ Lab only | See the Lab Mode tier below |

#### In plain language

Where the person went, what they searched for, what they downloaded and what was open when the
machine was seized. In most investigations this is the single richest module.

The metadata-only boundary is deliberate and worth stating to a court: ForenSight records *that* a
saved login exists for a site and *which username*, never the password. Same for cookies and
autofill. The existence of the credential is the evidence; the credential itself is not needed and
carries real risk if extracted.

`Search Terms` is **one row per term, not per result URL.** Chrome writes a
`keyword_search_terms` row for every result page a search produced, so re-running a search — or just
paging it — filed the same term several times over, each with a different tracking-parameter URL.
"gmail" was seven near-identical rows on the dev host. The rows are now collapsed: the term, the
URL it was **first** searched from, a `url_count`, and the remaining URLs in `other_urls`, which the
report's click-to-expand row shows in full. Nothing is discarded — the collapse is in the fact
shape, so `facts.json` carries every URL too.

`Browsing History` collapses the same way, **one row per page title per host**. The duplication here
is worse and comes from two directions: Safari stores one row per *visit*, so one chess game
revisited 161 times was 161 rows; Chromium stores one row per *URL*, so a page reached through 398
different tracking-parameter links was 398 rows. On the dev host this took 16,394 rows to 7,602. The
surviving row carries `url` and `visit_time_utc` from the **most recent** record — the two always
come from the same record, so a row can never pair one page's timestamp with another page's link —
plus a summed `visit_count`, a `url_count`, and every remaining URL and visit time in `other_urls`
and `other_visits_utc`.

Two grouping rules exist because the naive version is wrong on real data, and both are pinned by
tests:

- **An untitled row is never grouped.** 1,481 rows on the dev host had no title. Keying on the empty
  string fuses 1,481 unrelated URLs into one row that claims to be a page.
- **The host is part of the key.** 125 titles spanned more than one domain — "Google" covered
  `accounts.google.co.in`, `accounts.youtube.com` and `www.google.com`. Grouping on title alone
  hides that a distinct host was visited.

**This is a re-shaping, not a filter.** Unlike the OS-artifact suppressions above, no record is
dropped: every URL and every visit timestamp survives on the collapsed fact, so `facts.json` holds
what it always did and the analysers — which scan every string field — still see every URL. Only the
row count changes.

#### Technically

A parent module fanning out to three sub-collectors: the **Chromium family** (Chrome, Edge, Brave,
Opera, Opera GX, Vivaldi — one on-disk format, six profile roots), **Firefox**, and **Safari**
(macOS-only, internally OS-gated).

#### Logic and algorithm

The hard problem here is not parsing — it is **opening a live database without touching it**.

1. **Profile discovery.** Chromium: enumerate `Local State` and the profile directories under the
   per-browser root. Firefox: parse `profiles.ini`. Safari: the fixed `~/Library/Safari` location.
2. **Safe acquisition.** For each SQLite store:
   - If the database is **closed and checkpointed** → open `immutable=1`, read-only. No write, no
     lock, no journal.
   - If the database is **live and in WAL mode** → copy the main file plus its `-wal` and `-shm`
     siblings into an ephemeral scratch directory and open the copy. **Never** a read-write open of
     the on-target path, and never a stray `-wal`/`-shm` left behind next to the source.
3. **Parse.** `Microsoft.Data.Sqlite` + `System.Text.Json` for Chromium; the same for Firefox plus
   Mozilla LZ4 (`sessionstore.jsonlz4`) decoded in-process. Safari's binary plists and
   `Cookies.binarycookies` are decoded in-process — no `plutil` shell-out.
4. **Cap.** Every SQL query carries a row cap, and the cap is disclosed in the Scan Activity Log.
5. **Normalise.** Chromium's WebKit epoch, Firefox's microsecond epoch and Safari's Mac-absolute
   epoch all become one UTC field, so a timeline across three browsers is directly comparable.
6. **Group.** Browsing history is collapsed per (browser, profile, title, host) by one shared
   helper, so Chromium, Firefox and Safari cannot drift into three row shapes for one idea. Chromium
   search terms are grouped per term within each profile. Firefox has no `keyword_search_terms`
   equivalent (its searches are ordinary history URLs), so it contributes no `Search Terms` rows on
   any OS.

#### Data flow

```
profile roots → safe-open (immutable | scratch-copy) → SQL / plist / LZ4 parse
              → epoch normalisation → Fact(SubArtifact = "Browsing History", ...) → store
              → analyzers.keywordhash scans url/title/search_term for PII + keywords
```

#### Per-OS behaviour

**Cross-platform.** Acquisition and parsing code is byte-identical on every OS — only profile-root
resolution differs, which is why this is one file rather than three near-duplicate per-OS stubs.

**Windows.** Profile roots under `%LOCALAPPDATA%` / `%APPDATA%`. Chromium's `Login Data` values are
DPAPI-encrypted; metadata-only means that never matters.

**macOS.** Roots under `~/Library/Application Support`. **Safari is macOS-only** and needs Full Disk
Access — a TCC denial surfaces per sub-artifact with grant guidance rather than failing the module.
*Verified on this host: with FDA granted, Safari contributed 10,063 facts; without it, zero.*

**Linux.** Roots under `~/.config` and `~/.mozilla`. No Safari. Snap and Flatpak installs place
profiles under `~/snap/...` and `~/.var/app/...`; these are additional candidate roots, not a
different code path.

#### Works with

The largest single feeder into `analyzers.keywordhash` — `url`, `title` and `search_term` are where
PII and keyword hits mostly come from. **Important interaction:** because browser URLs are dense
with long digit runs, `url`, `uri`, `origin_url`, `source_url` and any field ending `_url` are on
the PII engine's phone/card denylist. Without that gate a single history table produces tens of
thousands of phantom "phone numbers".

#### Lab Mode tier — Deleted History (Recovered)

Sub-artifact: `Deleted History (Recovered)`. Not run in Live Triage.

**In plain language**

Clearing browser history deletes the *rows*; SQLite does not immediately erase the *bytes*. Deleted
records survive in pages the database has marked reusable but not yet reused, and in the
write-ahead log. This tier reads those.

**Logic and algorithm**

Three independent recovery surfaces per database:

1. **Rollback-journal pre-images** — `-journal` files hold the *original* page contents from before
   a transaction. A deletion's pre-image is the row as it was.
2. **WAL frame images** — `-wal` files hold page images from committed transactions not yet
   checkpointed into the main database.
3. **Main-database scanning** — freelist pages, freeblocks within pages, and unused gaps between the
   cell-pointer array and the cell content area. Record bodies are parsed directly out of these
   regions.

Recovered rows are emitted as a **distinct sub-artifact**, never merged into `Browsing History`.
A recovered record and a live record are different evidentiary claims and must stay separable.

**Why Lab-only**

All three surfaces require reading and parsing the full page structure of every database, rather
than issuing a bounded SQL query. That is a deep-recovery pass, not a Live Triage lookup.

**When Lab Mode is off**, the module records a Scan Activity Log entry stating that deleted-record recovery
was skipped for every browser and profile, and why.

### File Types — `crossplatform.filecategory`

> Gateway Review #3 · `docs/decisions/file-category.md` (+ Amendment A, 2026-08-27) · every OS

#### Sub-modules

Sub-artifacts are the **catalog categories** themselves, so the report's navigation picks up a new
category automatically when the catalog gains one. Each category holds both the walk's own
presence matches and the post-walk intelligence for that category, separated by a `record_type`
field — there is deliberately **one** sub-artifact per category, never a parallel one beside it:

`Crypto Wallet Files` · `Crypto Wallet Apps` · `Cloud-Sync` · `Dark-Web Apps` · `P2P Apps` ·
`VPN Apps` · `Messaging Apps` · `Encryption & Anti-Forensics` · `Gaming Apps` ·
`Virtual Machine Apps` · `Virtual Machine Disk Files` · plus `File Hash`, `Archive Contents` and
the encryption file-triage sub-artifacts described in §4.

Two more list what each user keeps, from folder listings only (no file is opened): `User File Counts` (files per type, folder and user) and `User File List` (name, type, size and dates of each file, up to 100,000, most recently modified first). Library, AppData, hidden items, app packages and developer dependency folders are not covered.

#### In plain language

Answers two questions in one pass: **what kind of machine is this**, and **what was actually done
with it**.

The first is presence — Tor Browser installed, a VeraCrypt container, a Bitcoin wallet, a torrent
client, a VPN. The second is the part that changes a case. Presence alone is a weak signal for most
of this catalog: "VeraCrypt is installed" says nothing, while "VeraCrypt recorded mounting a volume
that is not attached to this host" is a seizure instruction.

#### The intelligence stage (Amendment A)

After the walk finishes, a second stage reads each matched application's **own configuration and
state files** — never its content, never the `--target` tree.

| Category | Presence gives you | The intelligence stage adds |
|---|---|---|
| **Cloud-Sync** | a Dropbox/iCloud/OneDrive folder exists | the **signed-in account identity** (Apple ID + DSID, Dropbox host id, OneDrive cid, Drive account) — what legal process is addressed to — and a **cloud-only placeholder census**: how much of the synced tree is *not on this disk* and so will not be captured by imaging it |
| **P2P Apps** | a torrent client is installed | every torrent's name, info-hash, save path, completion time, and **share ratio** — bytes out versus in, which separates distribution from possession |
| **Dark-Web Apps** | Tor is installed | Tor's **self-written last-run timestamp** (dates execution, not a file copy) and `torrc` **bridge configuration** — a configured obfs4/snowflake bridge is deliberate censorship evasion, never a default |
| **VPN Apps** | a VPN client is installed | the configured **endpoint and provider** to serve process on, plus peer key and DNS. Private keys, pre-shared keys and inline `<key>`/`<tls-crypt>` blocks are recognised so they can be **counted and skipped** |
| **Messaging Apps** | Signal/Telegram/WhatsApp installed | whether a local **store exists, its size, last-modified time, and encryption-at-rest state** — what tells a lab whether the exhibit is worth prioritising. Key and token files are counted, never opened |
| **Encryption & Anti-Forensics** | VeraCrypt/BleachBit installed | the **container volumes the tool recorded opening**, each flagged as present or absent on this host, and the wiper's **enabled cleaner list** including free-space overwrite |
| **Gaming Apps** | Steam installed | **SteamID64**, account name, persona and last login — frequently the only identifier tying a victim-supplied handle to this machine |
| **Virtual Machine Apps** | VMware/VirtualBox installed | the **registered VM inventory** with whether each config path resolves — a non-resolving path is a whole filesystem on storage nobody has seized |
| **Virtual Machine Disk Files** | a `.vmdk`/`.vdi`/`.qcow2` exists | format and **declared virtual capacity** from the header, plus an explicit *"contents NOT examined"* so an unscanned guest filesystem cannot read as silence |
| **Archive Contents** | entry names (already matched against keyword/PII lists) | **double-extension** (`invoice.pdf.exe`) and **nested-archive** flags — name *shapes* a word list cannot express |
| **File Hash** | — | MD5 + SHA-256 of candidates, now including **Downloads, Desktop and removable media** (see the scoping rule below) |

#### Technically

A single-pass, targeted, parallel walk driven by an **embedded JSON catalog**, then the intelligence
stage over what it found. Three rule types:

| Rule type | Matches on | Example |
|---|---|---|
| `path` | A directory existing at a location | `/Applications/Tor Browser.app` |
| `filename` | A file mask inside a location | `wallet.dat`, `UTC--*` |
| `signature` | Magic bytes, as a **Stage-2 confirm** | Berkeley DB `0x00053162` at offset 12 |

#### Logic and algorithm

1. **Resolve roots.** Each rule's `root` is `home`, `system` or `removable`, resolved through
   `Environment.GetFolderPath(SpecialFolder.*)` — never a hardcoded path.
2. **Filter by OS.** Rules carry an `os` field; non-matching rules are dropped before the walk.
3. **Group by walk shape.** Rules sharing a directory, recursion flag and entry kind are merged
   into one `WalkTarget`, so a directory is enumerated **once** no matter how many rules want it.
4. **Bounded depth.** Recursion is depth-capped. Nothing crawls a whole disk.
5. **Stage-2 signature confirm.** Only candidates that already matched by name get a capped
   32-byte header read — never every file.
6. **Removable intake.** Mounted removable volumes are walked for `removable`-rooted rules.
7. **Intelligence stage.** For each matched category, read that application's own config/state
   files at fixed known locations. Each collector is individually contained, so a malformed
   suspect-controlled store costs its own sub-artifact and never the walk.
8. **Scope disclosure.** The Scan Activity Log records how many catalog roots resolved, how many existed
   and were searched, that `--target` is **not** walked by this module, and — per collector —
   the difference between "found nothing" and "did not look".

#### Hashing scope (Amendment A.3)

Hashing is demand-driven: **no known-bad hashset on the sidecar means no file is hashed at all.**
When one is loaded, what gets hashed depends on whether that set carries per-entry sizes:

| Loaded set | Candidates | Why |
|---|---|---|
| **has sizes** | catalog matches **+ Downloads, Desktop, removable roots** | the size prefilter rejects a non-candidate from directory metadata alone — widening costs no file reads |
| **size-less** (a plain hash-per-line list) | catalog matches only, unless `--hash-all` | nothing can be prefiltered, so every candidate handed to it is **opened** — measured at 3,688 files and 6.12 GB on a real host |

`--hash-all` (Lab Mode only) does both halves: hands the wide sweep to size-less sets **and** lifts
the 500 MB per-file cap. When the sweep is withheld the Scan Activity Log names how many candidates were
held back and that a non-match for them is **not** a clearance.

#### Data flow

```
embedded catalog JSON → OS filter → root resolution → grouped bounded walk
                      → name/path match → optional Stage-2 magic confirm
                      → Fact(SubArtifact = category)
                      → CategoryIntelligence: per-category config/state read
                      → [known-bad hashset present?] → File Hash promotion
                      → store → analyzers.keywordhash / correlation engine (COR-POSTURE-01)
```

#### Per-OS behaviour

**Cross-platform.** The walk engine and the intelligence stage are both OS-independent; only root
resolution and each application's config location differ.

**Windows.** `%APPDATA%`/`%LOCALAPPDATA%` app data, `Program Files` installs, Steam outside the
profile. **macOS.** `/Applications/*.app`, `~/Library/Application Support`. **Linux.**
`~/.config`, `~/.local/share`, `/opt`, `/usr/share/applications/*.desktop`.

Cloud-only placeholder detection is a **kernel-flag read** and exists on macOS (`SF_DATALESS`) and
Windows (recall attributes) only; on Linux the fact and the Scan Activity Log both state that detection was
unavailable rather than reporting zero.

#### Works with

- **`crossplatform.encryption`** — the §9.2 file-triage stage *rides this walk*. See §4. An entropy
  candidate whose path also appears in the recovered container history is promoted Medium→High.
- **`analyzers.keywordhash`** — category-matched and swept files are hashed and matched; wallet
  addresses in any fact field are checked against `<sidecar>/crypto-addresses/`.
- **The correlation engine** — `COR-POSTURE-01` counts this module's concealment signals into one finding, and its off-host items become `Off-host Evidence` facts. See §15.

#### Wallet deep parse

Sub-artifacts: `Wallet Contents`, `Browser Wallet Extensions`. Runs in both Live Triage and Lab Mode.

**In plain language**

ForenSight opens the wallet and reads out the recovery seed phrase and private keys. A wallet with no
password is read directly. A wallet protected by a password is unlocked only with a password the
operator supplies (`--wallet-password-file`); when none fits, ForenSight writes a lab-crackable hash
for Hashcat instead of leaving the wallet a dead end.

**Logic and algorithm**

- **Electrum** wallets are JSON. With no password the seed phrase and master private key are read
  straight out. With a password those fields are stored encrypted field-by-field; they are reported
  as present but not read on scene.
- **Ethereum V3 keystores** are JSON named `UTC--<iso8601>--<address>`. With a matching operator
  password the private key is recovered (scrypt or PBKDF2 to the key, Keccak-256 MAC check, AES-128-CTR);
  otherwise an `ethereum2john` hash is written for `hashcat -m 15700` (scrypt) or `-m 15600` (PBKDF2).
- **MetaMask and browser-extension vaults** live in a **LevelDB** under the Chromium profile's
  `Local Extension Settings/<extension-id>/` (MetaMask is `nkbihfbeogaeaoehlefnkodbefgpgknn`), decoded
  in-process. The vault `{data,iv,salt}` is unlocked with a matching operator password (PBKDF2 to the
  key — iteration count read from `keyMetadata` — then AES-GCM) to recover the seed phrase and private
  keys; otherwise a `$metamask$` hash is written for `hashcat -m 26600`.
- **Bitcoin Core** `wallet.dat` is identified (SQLite or the older Berkeley DB, magic `0x00053162`
  at offset 12) and its key records are counted, but the private-key records are **not** decoded on
  scene — the ceiling is stated in the Scan Activity Log and on the artifact.

Recovered seeds and keys are shown in full in **Keys & Secrets**. Extracted addresses also become
ordinary fact fields, so `analyzers.keywordhash` picks them up as Bitcoin/Ethereum PII hits with full
Stage-2 checksum validation — Base58Check, bech32 and EIP-55. Every crack hash written is named in the
Scan Activity Log with its Hashcat mode.

#### Lab Mode tier — Catalogue override

Environment variable: `FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE`.

Points at a JSON file in the same schema as the embedded catalog. Its rules are **unioned onto** the
embedded set — an addition, never a replacement, so the built-in categories always still apply.

- **Lab Mode only.** In Live Triage the variable is ignored entirely.
- **8 MB cap.** A larger file is refused with a Scan Activity Log entry rather than read.
- **Degrades, never fails.** A malformed or unreadable override logs the exception and falls back to
  the embedded catalog. A bad rules file must not cost you the module.

This is the supported way to point File Category at a location the embedded catalog does not know
about — a mounted image, a custom application path, or a validation corpus.

### Encryption — `crossplatform.encryption`

> Gateway Review #5 · `docs/decisions/encryption-fde.md` · **high-risk, individually gated** · every OS

#### Sub-modules

| Sub-artifact | Source |
|---|---|
| `FDE Volume State` | The OS's own full-disk-encryption status query |
| `Volume Header Signature` | A raw first-sector read of each volume |
| `Running Encryptor Process` | The live process table against a signature dictionary |
| `EFS Encrypted File` | Windows `FileAttributes.Encrypted`, metadata only |
| `Archive Encryption` | ZIP general-purpose flag bit 0, header bytes only |
| `Potential Encrypted Container` | Shannon entropy over a first-block sample |
| `BitLocker Recovery Key` | Opt-in, Windows, elevated — reads a real secret |

#### In plain language

Answers the question that decides whether the machine can be seized powered-off: **is this disk
encrypted, and is it unlocked right now?** A running machine with FileVault or BitLocker active is
readable while it is on and a brick once it is shut down. That is a decision the investigator must
make on-scene, in the first minute, which is why this fires *before* deep traversal.

It also flags files that look like encrypted containers — a 6 GB file with no recognisable format
and near-perfect randomness is a VeraCrypt volume until proven otherwise.

#### Logic and algorithm

Three **independent** detection surfaces run at launch, because each one alone has a blind spot:

1. **OS state query** — `manage-bde -status` (Windows), `fdesetup status` + `diskutil apfs list`
   (macOS), `lsblk -f` + `/etc/crypttab` (Linux). *Catches mounted-and-unlocked FDE, which the
   on-disk signature misses entirely* — an unlocked volume's sectors look like plain NTFS/APFS.
2. **Raw first-sector signature read** — LUKS is `"LUKS"` + `0xBA 0xBE` at offset 0; BitLocker's
   NTFS-shaped boot sector carries OEM-ID `-FVE-FS-` at offset 3 where plain NTFS shows `NTFS␣␣␣␣`.
   *Catches dismounted on-disk FDE, which the OS query misses.*
3. **Process enumeration** against an encryptor-signature dictionary (`veracrypt`, `truecrypt`,
   `cryptsetup`, `bestcrypt`, `cipher`, `gpg-agent`, …).

The **file triage** stage (opt-in, `--encryption-file-triage`) then layers onto the File Category
walk — it never does its own:

- **EFS bit** — read from directory metadata already in hand. No body read, no `atime` touch, no
  size gate.
- **Archive encryption** — ZIP general-purpose flag bit 0 from the local file header. The password
  is never attempted and the archive is never decrypted.
- **Entropy heuristic** — for unclassified residue only: `size ≥ 5 MiB` **and** `size % 512 == 0`
  **and** no recognised container magic **and** Shannon entropy of the first 4 KB `> 7.7`.

That conjunction is the whole precision story. Entropy alone flags every compressed file on the
disk; the alignment and size gates cut it to things shaped like a volume.

#### Data flow

```
launch → OS state query ─┐
       → raw sector read ─┼→ neutral Facts → store → analyzers.encryption assigns severity
       → process table   ─┘
File Category walk → unclassified residue → 4 KB sample → entropy → Fact
```

#### Per-OS behaviour

**Windows.** BitLocker via `manage-bde`; EFS bit is Windows-only in effect; `--bitlocker-recovery-key`
reads the protector the OS already holds — opt-in, elevated, and disclosed in both the Scan Activity Log and
the report because it extracts a genuine secret.
**macOS.** FileVault via `fdesetup status` and `diskutil apfs list`.
**Linux.** LUKS via `lsblk -f` and `/etc/crypttab`.

#### Works with

`analyzers.encryption` is the severity half — the collector emits neutral state, the analyser maps
it. `Active Full-Disk Encryption` maps to **Critical-FDE**, a distinct finding class on the same
fourth UI tier as Critical-IoC, never a fifth tier.

### Live System — `crossplatform.liveioc`

> Gateway Review #6 · `docs/decisions/live-ioc.md` · every OS

#### Sub-modules

`Process Snapshot` · `Network Connections` · `Persistence (Live Snapshot)` · `Connected Devices (ARP)` ·
`Firewall` · `Binary Integrity` · `Wi-Fi Networks (Visible)` · `External IP` (opt-in) ·
`Desktop Screenshot` (opt-in, macOS only) · `C2 Endpoint Match` (from `analyzers.liveioc`)

Saved Wi-Fi networks, their opt-in passwords and mapped network drives belong to `crossplatform.osmetrics`, not to this module.

#### In plain language

A photograph of the machine as it is running. What is executing, what it is talking to, what starts
automatically, what else is on the network. All of it disappears the moment the machine is powered
off, which is why it is captured first.

`Binary Integrity` is the quiet one: it checks whether a running program's file header matches what
its extension and location claim. A "PDF" executing from a temp directory is not a PDF.

#### Logic and algorithm

1. **Process table** — PID, PPID, image path, command line, user, start time. Windows records the image path, parent and start time only; command line and owning user are not collected there.
2. **Socket table** — local and remote endpoints, state, owning PID.
3. **Socket→PID join** — the part that makes the data useful. On Linux this is a pure metadata
   read: `/proc/net/{tcp,tcp6,udp,udp6}`'s inode column matched against every `/proc/<pid>/fd/*`
   symlink target. No P/Invoke, no shell-out.
4. **Persistence enumeration** — autostart entries as they exist on disk.
5. **ARP cache** read passively. With `--active-network-sweep`, one UDP datagram is sent per
   candidate host on eligible /24-or-narrower interfaces to make the host's own stack ARP-resolve
   them, then the cache is re-read. **This emits packets other machines can see**, so the subnets
   and datagram count are disclosed in the Scan Activity Log. Skipped in Lab Mode.
6. **Binary header vs. extension** comparison per running image.

#### Data flow

```
/proc | libproc/CLI | Win32 → parse → socket↔PID join → neutral Facts → store
   → analyzers.liveioc matches image hashes against known-bad + endpoints against the ioc/ sidecar
```

#### Per-OS behaviour

**Cross-platform.** Sub-artifact names and fact shape are identical on all three.

**Windows.** Native API and interop for the process and socket tables. The socket table covers **IPv4 only**; IPv6 TCP and UDP connections are not read, and the Scan Activity Log says so.
**macOS.** Argument-array `lsof -i -n -P`, `netstat -anv`, `ps` and `arp`. One `libproc` call is used, `proc_pidpath`, which asks the kernel for a process's real executable path (it writes a plain character buffer, so there is no struct layout to get wrong); where it fails, the path falls back to the process's own `argv[0]` and the fact records that it is unverified. The struct-returning `libproc` calls (`proc_pidinfo`, `proc_pidfdinfo`) are deliberately **not** used: their layouts are version-sensitive, and a wrong field offset on a forensic tool corrupts evidence silently rather than degrading cleanly.
**Linux.** Pure `/proc` reads for every core surface.

The screenshot option is accepted on every OS but captures only on macOS; on Windows and Linux it is recorded as having no effect. Verification on real hosts (macOS, Windows 11 ARM64 virtual machine and a physical Windows laptop, Ubuntu ARM64 virtual machine) is stated in [9 — Feature list](09-feature-list.md), section 14.

#### Works with

`analyzers.liveioc` scores it, reusing the *same* `hashsets/known-bad` and `known-good` sidecar
folders as the file engine — a malicious hash is a malicious hash whether it is found on disk or as
a running process image. A known-bad image hash **currently running**, or an **ESTABLISHED** socket
to a known-bad endpoint, maps to Critical-IoC. A dormant on-disk-only match stays High.

### RAM Capture and Live Memory — `crossplatform.ramacquisition`

> Gateway Review #7 · `docs/decisions/ram-acquisition.md` · **high-risk, individually gated** · opt-in only

#### Sub-modules

`Hardware Memory` · `Memory Statistics` · `Memory Pressure` · `Swap Usage` ·
`Process Memory Footprint` · `Process Memory Map` · `RAM Capture Manifest` ·
`Recovered Encryption Keys` · `Memory Pattern Hits` · `Memory Key Scan Summary` (the last three only with `--scan-memory-keys`)

#### In plain language

Captures what is in RAM — encryption keys, decrypted documents, chat windows, anything that exists
only while the machine is on.

**This is the one module that cannot be zero-footprint.** On Windows, capturing physical memory requires loading a driver into the target; on Linux the acquirer runs in userspace and a kernel module is only the disclosed fallback. ForenSight does not pretend otherwise: every step is written into the Scan Activity Log, and honest disclosure is this module's governing rule rather than an afterthought.

Acquirer programs are checked against a signed manifest before they run, and a swapped program is refused. The module is registered as `RAM Capture` on Windows and Linux and as `Live Memory` on macOS.

#### Logic and algorithm

Capture-only. It emits the image plus **neutral manifest facts** — no verdict, no dump parsing.
Analysing the image is deliberately out of scope.

| OS | Mechanism | Scan Activity Log |
|---|---|---|
| **Windows** | ForenRam, ForenSight's own kernel driver, loaded for the capture and unloaded afterwards | Loads a kernel driver — disclosed; capture depends on the operating system permitting the driver to load |
| **Linux** | Vendored AVML, a userspace acquirer producing a LiME-format image | No kernel module by default (AVML reads `/proc/kcore`, `/dev/crash` or `/dev/mem`); a LiME module load is a disclosed opt-in fallback |
| **macOS** | **Logical volatile state only** | No driver, no module |

The macOS case deserves the detail because it is a genuine ceiling, not a shortcut: **a full
physical RAM bitstream is not achievable on Apple Silicon** under SIP and Secure Boot. This is an
industry-wide limit — Volexity Surge and Cellebrite Digital Collector fall back the same way.
ForenSight collects memory-relevant live state instead (`vm_stat`, `memory_pressure`,
`sysctl vm.swapusage`, `system_profiler SPHardwareDataType`, a memory-sorted process table) **and
separately emits an explicit "physical unsupported" fact** so the report never implies an image was
taken when it was not.

#### Memory key and pattern scan (Gateway Review #29, `docs/decisions/ram-analysis-key-recovery.md`)

Opt-in with `--scan-memory-keys` (needs `--capture-ram`; `--lab` with `--capture-ram` turns it on) or the **Scan Memory for Encryption Keys** checkbox under RAM Capture. Windows and Linux only; on macOS the Scan Activity Log states why keys cannot be searched (no physical image, and the FileVault keys never leave the Secure Enclave on Apple Silicon and T2 Macs).

The scan starts after the image is written and hashed and runs beside the other modules (the image is already taken). It reads the image once (raw, LiME, or snappy-compressed AVML LiME) in 64 MiB overlapping slices across the worker threads and skips all-zero pages.

| Recogniser | What it finds | How it is checked |
|---|---|---|
| AES key schedules | AES-128, 192 and 256 at 4-byte aligned offsets, exact match of the full schedule | Keys with fewer than 8 distinct bytes or low entropy are refused |
| XTS pairs | Two schedules of the same size within 1 KiB | Proven by trial decryption (below) |
| LUKS1 and LUKS2 | Master key as a single schedule or an XTS pair | The header's own master-key digest (PBKDF2): a mathematical proof |
| BitLocker | AES-XTS volume key | The relocated boot sector decrypts to a filesystem boot sector; without a proof, a Windows pool tag (FVEc, Cngb) beside the pair gives Plausible only |
| VeraCrypt and TrueCrypt | AES-XTS master key (AES only) | The data area, 131072 bytes in, decrypts to a filesystem boot sector; container files in the user's Desktop, Documents and Downloads folders are tried |
| RSA private keys | PKCS#1 DER and CNG `RSA2` and `RSA3` blobs | `p * q` equals the modulus exactly |

Trial decryption reads one to three sectors from the selected volume only (`MountBoundary`), decrypts in memory and discards the result. Nothing is mounted and nothing is written. Windows reads the physical drive at the volume's extent, because the volume device returns plaintext. Keys on volumes that were not selected stay unproven and say so.

Confidence: **Weak** (schedule only), **Plausible** (attributed by structure), **Validated** (RSA self-check), **Confirmed** (proven against the volume). Severity is set later by the Encryption Risk analyzer (Confirmed High, attributed Medium, unattributed Low, RSA Medium); never Critical.

Pattern scan: seed phrases (12 or more consecutive BIP-39 words), wallet private keys (WIF and xprv with checksum, 64 hex digits beside the word private or secret), private key blocks and operator keywords from the `keywords` folder, in ASCII and UTF-16. URLs and email addresses are added in Lab Mode. The values go to the existing keyword and PII analyzer, which rates them; seed phrases that pass the checksum appear under **Seed Phrases** with source RAM capture. YARA over memory is not run in this build.

Key files are written only to `<output>/keys/` (BitLocker `.fvek`, LUKS and dm-crypt raw keys, VeraCrypt key pair with a note, RSA `.pem`, `unattributed-aes-keys.txt`), each hashed in the Scan Activity Log. **That folder holds keys that decrypt evidence; handle it as evidence.** Recovered values are shown in full, in facts.json, case.sqlite and the report — ForenSight surfaces every secret it collects.

Self-echo is suppressed: ForenSight's own licence and index AES keys are dropped by fingerprint (the licensing code exposes SHA-256 fingerprints of keys used this run, never the keys), as are runs of the loaded BIP-39 wordlist and copies of the loaded keyword lists. Every drop is counted in the Scan Activity Log and in `Memory Key Scan Summary`.

Disclosed ceilings: AES only (Serpent, Twofish, Camellia and cascades are not searched); VeraCrypt RAM encryption hides keys; AES schedules stored with byte-swapped words (some software AES libraries) are not found; Windows 7 AES-CBC with the Elephant diffuser is found but not proven; a USB 2 destination makes the read slow (the first 256 MiB is timed and the estimate is logged).

#### Data flow

```
--capture-ram → capacity check → destination check (must be --output / external media)
   → acquirer spawn (arg array) → image written OFF-target → SHA-256 → manifest Fact
```

**The image is written only to `--output` or external media, never to the target disk.** This is
locked, not configurable.

#### Works with

Nothing consumes the image in v1. `Process Memory Footprint` facts are ordinary facts and are
scanned by `analyzers.keywordhash` like any other — which is precisely why fields ending `_bytes`
are on the PII denylist. Without that rule, `physical_ram_bytes = 8589934592` is reported as a
telephone number.

### Deleted Files — `crossplatform.deletedfiles`

> Gateway Review #11 · `docs/decisions/deleted-file-recovery.md` · every OS

#### Sub-modules

| Sub-artifact | Tier |
|---|---|
| `Trash` / `Recycle Bin` | Live — pure managed parsing, no elevation |
| `Recoverability Disclosure` | Live — states what was *not* recoverable and why |
| `NTFS $MFT (Deleted)` | Elevated raw read |
| `APFS Snapshot (Deleted)` | Elevated raw read |
| `ext4 Journal (Deleted)` | Elevated raw read |
| `XFS Log (Deleted)` | Elevated raw read (Linux): names of deleted files from the file system's internal log |
| `Btrfs Backup Roots / Orphaned Leaves (Deleted)` | Elevated raw read (Linux): traces of deleted files from older internal copies Btrfs keeps |
| `APFS Recovery Volume` | Elevated (macOS): a summary of the main storage volume and how much of it could be examined |
| `QuickLook Thumbnail Cache` | Elevated, snapshot-mount only — see below |

**Scope of the deleted-record walks.** The `$MFT` deleted-record walk reports **user-deleted files only** by default: records under `\Windows`, `\Program Files`, `\Program Files (x86)`, `\ProgramData` and `\System Volume Information` are left out, and a record whose name is not in those folders is kept. `--include-system-deletions` reports every deleted record. `--deleted-scope <folder>` (repeatable) reports only deleted files whose original location was under the named folders; it filters the output and does not speed up recovery. `--hide-unknown-deleted` leaves out records whose original folder no recovery tier could resolve. Each one that is left out is counted in the Scan Activity Log.

#### QuickLook Thumbnail Cache

macOS caches a rendered preview every time a file is previewed in Finder, and **the thumbnail
outlives the file**. That makes it the strongest "this file existed and someone looked at it"
artifact on a Mac.

**It can only be reached through a snapshot mount, and that is not a limitation we chose.** The
cache directory is a kernel-enforced **DataVault**: it denies reads to *root*, with Full Disk Access
granted — verified on a real host. The seal does not follow into a read-only APFS snapshot, so the
collector mounts an existing local snapshot read-only, reads inside it, and unmounts. Requires
`--recover-filevault-snapshots`.

**No snapshot on the target means no thumbnails.** Creating one was proposed and **declined**,
because it writes to the evidence disk (`docs/decisions/deleted-file-recovery-quicklook-thumbnails.md`
§16). On a Mac with no local snapshots this artifact is unreachable, and that is reported as a
disclosed ceiling — never as "no thumbnails found", which would read as evidence of absence.

**Live Triage reads metadata only** and never opens `thumbnails.data`. Lab Mode (`--lab`)
additionally extracts and decodes the bitmap, and only for rows whose source file is gone.

**Ceiling found by running it.** The real `index.sqlite` carries **no path and no filename** — only
`fsid`, an inode — so source identity is an inode, not a path. The paths live in
`cloudthumbnails.db`, which this collector does not yet parse. Thumbnails are also low-resolution
derivatives, never a substitute for the original bytes, and a missing thumbnail means only that
QuickLook was never invoked on that file.

#### In plain language

What was deleted, when, and from where. Deletion is rarely destruction: the Recycle Bin keeps the
original path and deletion time, and even after that is emptied the filesystem's own bookkeeping
remembers the entry for a while.

#### Logic and algorithm

**Trash tier** (no elevation, safe on-scene):

- **Windows** — `<vol>\$Recycle.Bin\{SID}\$I*` metadata files paired with their `$R*` content
  siblings. Yields original path, deletion time, size.
- **Linux** — XDG `~/.local/share/Trash/{files,info}`, `.trashinfo` metadata.
- **macOS** — `~/.Trash` and the Trash of every drive attached during the scan (`/Volumes/*/.Trashes/<uid>`), with the
  drive named on each row. A file deleted from an external drive stays on that drive, so it is listed only while the
  drive is attached. The drive that holds the report is included and marked, because it can belong to the examiner.
- **macOS** — `~/.Trash`, filename/size/mtime only. **macOS keeps no original-path metadata
  alongside a trashed file.** That limitation is disclosed rather than faked — you get the filename,
  not where it came from.

**Raw tier** (elevated, per-filesystem):

- **NTFS** — read `\\.\C:`, parse FILE records whose in-use flag is **clear**. Emits filename, MACB
  times from `$STANDARD_INFORMATION`, size, resident `$DATA` content inline, and the non-resident
  data-run cluster list. Raw sector reads are *required* here (`$MFT` is OS-locked) and conveniently
  satisfy the no-`atime` rule.
- **APFS** — walk container → container-omap → volume superblock → FS-tree, then diff
  snapshot-vs-live. **On a FileVault volume this reads ciphertext** — disclosed, not faked.
- **ext4** — ext4 zeroes a deleted inode's extent tree in the *live* inode, so live-inode undelete
  fails outright. The **jbd2 journal** retains recent copies of the inode-table blocks, so parsing
  the journal recovers the inode number, size, MACB times including `i_dtime`, and the extent
  cluster list. Directory blocks captured in the journal are scanned to re-link filenames, in two
  passes over the same bytes: the **live `rec_len` entry chain**, and **directory-block slack**. The
  second pass is what recovers a *deleted* file's name — ext4's unlink splices a dirent out of the
  chain by extending the *previous* entry's `rec_len` over it rather than zeroing it, so the freed
  name and inode survive in the gap and are found by scanning every byte offset instead of trusting
  the chain's stride.

  Because ext4 **reuses inode numbers**, a recovered name is a name-to-inode-*number* mapping at some
  unknown past moment, so every name and every path component is corroborated before it is reported:

  - **`file_type` vs. `S_IFMT`** — a dirent claiming a directory cannot name a regular-file inode.
    Mechanical, but weak alone (seven legal values, so any two regular files agree).
  - **Transaction order** — jbd2 is a circular log read in *physical* order, which interleaves old
    and new transactions, so sightings are ranked by the `h_sequence` of the transaction that wrote
    them, never by arrival order. A name still *chained live* in a transaction after the one that
    recorded the inode as deleted belongs to the number's next tenant and is rejected.
  - **Live outranks slack** — this gate is asymmetric on purpose. A live chain sighting proves the
    name was linked in that directory as of transaction N; a slack carve's transaction is only an
    *upper bound* on how old the dead dirent is. Ranked by sequence alone, a stale carve sitting in a
    block that a high-churn directory (podman overlay, dpkg staging) journaled seconds ago outranks
    the truth — which is how a real host produced `/home/priyanshu/fsrecov/l2/...` for a file whose
    directory was `alpha`. So the post-delete sequence gate applies to live sightings only: applying
    it to slack would discard exactly the post-delete carve this tier exists to recover.
  - **Collisions are reported, never resolved.** Two or more names of equal weight surviving for one
    inode yields `path_confidence = name_ambiguous` with both names in `name_candidates`, and
    `file_name`/`full_path` left null. A blank beats a confident guess.

  **Ancestor directories get the same treatment as the filename**, resolved as of each file's own
  delete transaction rather than the journal's final state — otherwise a directory inode reused after
  the file died splices its next tenant's name into the middle of an otherwise complete path, at full
  confidence, where no structural check can catch it.

  **Noise posture** — classify, never hard-exclude. Rows whose resolved path lands in package or
  service churn (`/var/lib/dpkg`, `/usr/share`, `/usr/lib`, `/usr/libexec`, `/var/snap`,
  `/var/lib/snapd`, NetworkManager/chrony/gdm3 state, machine-generated dependency caches, per-user
  `.cache`) are tagged by the Gateway #19 classifier and thinned from the report. Nothing is dropped
  at *collection*: `/usr/lib` and `/usr/share` are precisely where an attacker plants a binary
  because it blends into noise, and a row excluded before the analysers run can never be scored,
  whereas a classified row survives whenever an analyser scores it Medium or above. Never filtered:
  `/usr/bin`, `/usr/sbin`, `/usr/local`, `/opt`, every user home, `/tmp` and `/var/tmp`, and
  container upper layers. Filtering is keyed on a resolved path only — a row carrying just a filename
  is never judged on the name alone.

  Measured ceiling: names carved from an **htree** (hash-indexed) directory's leaf blocks are
  recovered, but cannot be *placed* — ext4 keeps `.` and `..` only in such a directory's root block,
  so a leaf-block name carries no self-reference identifying its owner and is reported `name_only`.

- **XFS and Btrfs** (Linux, elevated). XFS: the file system's internal log is read for the names of deleted files. Btrfs: older internal copies of the tree (backup roots) and orphaned leaves are read for traces of deleted files. Both recover names and metadata only.

#### Data flow

```
Trash structures ──────────────→ managed parse ─┐
raw device (elevated) → FS-tree walk ───────────┼→ Facts → store
                                                └→ Recoverability Disclosure Fact
```

The **Recoverability Disclosure** sub-artifact exists because "nothing found" and "could not look"
are different results, and a report that cannot tell them apart is not evidence.

#### Works with

`crossplatform.carving` (Lab, 10.5) is the tier below this one: when metadata is gone entirely, carving
recovers bodies with no names. Deleted-file recovery produces the cluster list; carving extracts it.

### Document Text — `crossplatform.contentextraction`

> Gateway Review #9 · `docs/decisions/doc-ocr-content-extraction.md` · **`--lab` + `--content-extraction`** · every OS

**Sub-artifact:** `Document Content`. Lab Mode only.

`--content-scope <folder>` (repeatable) limits the walk to the named folders instead of all of `--target`; it controls cost and does not filter by relevance, and the Scan Activity Log names what was not read. `--no-ocr` turns OCR off and keeps the text parsers.

#### In plain language

Reads what documents actually *say*. Live Triage can tell you a file called `ledger.xlsx` exists;
this reads the numbers in it. It also runs OCR, so a photographed page or a scanned PDF — an image
with no text layer at all — becomes searchable text.

This is the module that turns "there are 40,000 files" into "three of them mention the account
number you are looking for".

#### Technically

**The one module that genuinely walks `--target`.** File Category never reads `--target` (it walks
catalog locations), so this module does its own targeted, bounded-depth, extension-filtered walk.

It emits **facts only** — no scoring, no severity. That is what makes it powerful with zero
analyser changes: `analyzers.keywordhash` already iterates every string field of every fact, so the
moment a `text_content` field exists, keyword, regex and PII matching reach document *contents* for
free.

#### Formats

| Family | Extensions |
|---|---|
| PDF | `.pdf` |
| Office Open XML | `.docx .dotx .docm .xlsx .xlsm .xltx .pptx .pptm` |
| Legacy OLE2/CFB | `.doc .dot .xls .xlt .ppt .pps` |
| Rich text | `.rtf` |
| Plain text | `.txt .csv .log .ini .cfg .conf .json .xml .md` |
| Key, login and settings files (read as text) | `.env` and `.env.*`, `.pem .key .ppk .p8 .asc .ovpn .yml .yaml .properties .toml .tfvars .tfstate`, `.npmrc .netrc .pgpass .pypirc .s3cfg .git-credentials`, `credentials`, private keys in `.ssh`, `.kube/config` |
| Email | `.eml` (RFC 5322), `.msg` (Outlook CFB) |
| Images → OCR | `.png .jpg .jpeg .tif .tiff .bmp .webp` (HEIC and HEIF are not read: the OCR library has no decoder for them) |

#### Logic and algorithm

1. **Bounded walk** of `--target`, filtered by extension before any file is opened.
2. **Format dispatch** by extension, then by container validation — a `.doc` that is not a valid
   OLE2 file is skipped with a Scan Activity Log entry naming the exception, not a crash. *(Observed on the
   sample corpus: `eicar-inside-document.doc` is a text file with a `.doc` extension; it was skipped
   with `CFFileFormatException: Invalid OLE structured storage file` and the run continued.)*
3. **Tier 1 — managed parsers.** In-process for every text-bearing format. No shell-out.
4. **Tier 2 — native OCR sidecar.** Images and image-only PDFs go to a vendored `tesseract`/`pdfium`
   CLI, invoked with an **argument array**, never a shell string. An image-only PDF is rasterised
   first, then OCR'd.
5. **Attachments** are extracted to bounded depth — an `.eml` with a PDF attachment yields both.
6. **Cap and truncate.** Extracted text is capped per file; truncation is recorded.
7. **Emit** one `Document Content` fact per file with a `text_content` field.

#### Data flow

```
--target → extension-filtered bounded walk
        → managed parser (Tier 1)  ─┐
        → OCR sidecar (Tier 2)     ─┼→ text_content → Fact → store
                                    │
                                    └→ analyzers.keywordhash scans text_content
                                       → PII / keyword / regex findings
                                    └→ ContentIndexExporter (if --export-index)
```

#### Per-OS behaviour

**Cross-platform.** Identical everywhere. Tier-1 parsing is managed code; the walk is
`Directory.EnumerateFiles`.

**Per-OS difference is the OCR sidecar binary only** — `tesseract`/`pdfium` are vendored per
platform under the sidecar. If the binary for the running platform is absent, the OCR tier logs a
skip naming what was not provisioned and Tier-1 parsing continues unaffected. Missing OCR costs you
image text; it does not cost you the module.

**Disclosed OCR ceiling — JBIG-encoded TIFF is not decoded (Linux sidecar, from 2026-09-24).** The
Linux `tesseract` closure is built against `libtiff 4.7.2` compiled `--disable-jbig`, because the
JBIG-KIT library is GPL and could not be redistributed with this product (`THIRD-PARTY-NOTICES.md`
§2.1). Every other TIFF codec is intact and verified end to end — uncompressed, LZW, Deflate/zip,
JPEG, LZMA and Zstd all OCR correctly on both `linux-x64` and `linux-arm64`. A TIFF whose image data
is JBIG-encoded returns no transcription and is disclosed in the Scan Activity Log rather than silently
skipped. JBIG-in-TIFF is rare in practice (it appears mainly in some fax-derived scans); JBIG2 inside
a PDF was already undecodable on every platform and is unchanged by this.

#### Works with

- **`analyzers.keywordhash`** — the pairing that matters. Every PII, keyword and regex finding
  against document *contents* exists because this module ran.
- **`ContentIndexExporter`** — feeds `--export-index`. Note the ordering constraint: the index is
  built **before** thumbnails are attached, because the index body-builder indexes every non-empty
  field value and would otherwise swallow megabytes of base64 image data as "searchable text".

#### Persistent search index — `--export-index`

> **`--lab` + `--export-index` + a key mode.** Output: `content-index.fts.db` beside `report.html`

**In plain language**

The report is a snapshot. The index is a **queryable database** of everything the scan extracted,
which you can re-open weeks later and search without re-touching the evidence.

**Encryption is mandatory — and why**

The index holds **extracted evidence content at rest**. That is a conscious, disclosed choice, and it
is why encryption cannot be turned off. Two mutually exclusive key modes:

| Mode | Flag | Derivation | Trade |
|---|---|---|---|
| **Passphrase** | `--index-passphrase <p>` | Argon2id | Portable — any reviewer with the passphrase opens it anywhere |
| **Licence-bound** | `--index-license-bound` | HKDF over the licence + the tool medium's controller serial | Stricter — unreadable off the creating stick |

**Ordering constraint**

The index is exported **before** the thumbnail stage attaches base64 previews to facts. The index
body-builder indexes every non-empty field value; run in the other order it would swallow megabytes
of base64 image data as "searchable text", bloating the database and poisoning results.

**Re-opening**

```
triage search --index <path>/content-index.fts.db --query "<terms>"
```

`--index-soft-cap-mb` (default 1024) sets a soft cap on total indexed text. Exceeding it emits a
Scan Activity Log warning; indexing continues. There is no hard cap.

### Carved Files — `crossplatform.carving`

> Gateway Review #12 · `docs/decisions/unallocated-carving.md` · **`--lab` + `--carve-unallocated` (free space) or `--carve-whole-disk`** · every OS

**Sub-artifacts:** `Recovered Pictures` · `Recovered Documents` · `Recovered Archives` · `Recovered Databases` · `Recovered Media` · `Carving Summary`

#### In plain language

The last resort, and the only tier that works after everything else has been destroyed. When a file
is deleted and its filesystem record is gone — trash emptied, volume formatted, `$MFT` overwritten —
the file's **bytes are often still on the disk**, just unreferenced. Carving finds them by
recognising what file formats look like, with no filesystem involved at all.

The trade is real and worth stating plainly: **you get the content, you do not get the name, the
path, or any timestamp** — except on NTFS, where a deleted `$MFT` record whose data run starts exactly at
the carve offset lends its name, path and deleted time (rule 6 below). The report shows a thumbnail grid
of recovered pictures and lists the other groups; a run that recovers nothing says why in `Carving Summary`.

#### Technically

FS-agnostic. It reads `--target` as a **raw surface** — a disk image, a block device, or an ordinary
file — and scans bytes for signatures. Nothing about NTFS, APFS or ext4 is used or needed.

#### Signature set

Every format is accepted only on a **full structural parse** — a header match is a candidate, never a result.
Headers are probed only at cluster starts (512-byte steps when no allocation map exists).

| Format | Accepted only when |
|---|---|
| JPEG | Every Huffman symbol of every scan decodes with the file's own tables, restart markers in order, MCU count equals what SOF implies. Baseline/extended-sequential only |
| PNG | Every chunk CRC, valid IHDR, IDAT inflates to exactly the expected size, filter bytes ≤ 4. Bifragment reassembly kept (PNG only, CRC-confirmed) |
| GIF | Block walk from LSD to trailer, frames inside the canvas |
| BMP | PhotoRec header checks plus size consistent with offset + stride × height |
| PDF | A `%%EOF` whose preceding `startxref` points at a real xref / `/XRef` object (last-to-first walk) |
| ZIP / OOXML / ODF | Central directory agrees with every local header; every entry inflates to its CRC-32. Type named from entries (`docx`/`xlsx`/`pptx`/`odt`/`epub`) |
| GZIP | Whole deflate stream inflates, CRC-32 + ISIZE match, ≤ 64 members; bomb caps on size and ratio |
| SQLite | Header fields, page size, version-valid-for, b-tree page types over sampled pages |
| 7-Zip | Start-header CRC and next-header CRC |
| WAV | Chunk walk lands exactly on the RIFF end |

**Disclosed recall ceilings (precision over recall):**
- **SQLite:** a deleted database whose freelist pages have since been reused can fail the sampled page-type check and is then not carved; the check is deliberately not widened, because a looser one lets garbage through.
- **BMP:** compression types 1, 2, 4 and 5 (RLE, JPEG, PNG-in-BMP) are accepted on the header and declared sizes only — their pixel data is not decoded. Those rows say so in Contents ("compressed BMP type N: header checked, pixel data not decoded").
- **PDF:** at most 4,096 `%%EOF` markers are examined per candidate; if the cap is hit the row (or drop) says so.

**Not carved (disclosed in the Scan Activity Log):** TIFF, RAR, progressive/arithmetic JPEG — no sound cheap structural validator.

#### Logic and algorithm

1. **Guard.** If `--output` is on the carve surface's device, the WHOLE run is refused by a `ScanRunner` pre-flight before `--output` exists (and again inside the module, fail closed). `--target` is canonicalised first (`//dev/sda`, `/./dev/sda`, a symlink to a device all count) and every non-regular-file target is guarded; a loop device is followed to its backing file, swap on the surface blocks a tmpfs output, a macOS disk-image or Windows virtual-disk output is refused as unprovable. A tmpfs/ramfs output is otherwise allowed.
2. **Stride scan** of the free extents (or the whole target with `--carve-whole-disk`); after a validated object the scan resumes past it.
3. **Validate** with the format's full parser (above); truncated, corrupt, magic-only and bomb candidates are dropped and counted.
4. **Relevance** (by pixel size, never byte size): known-bad hash → keep; known-good hash → drop; duplicate SHA-256 → one row with `Copies Found`; pictures under 80 px and square icons (transparent, or a Windows icon size; JPEG exempt) → drop.
5. **Surface verdict.** All-zero blocks and byte entropy are sampled; ciphertext (BitLocker/FileVault/Apple-silicon APFS) stops the sweep early with an `encrypted` verdict and 0 carves; `mostly zeros` explains TRIM.
6. **Name merge (NTFS).** `CarvedNameAnalyzer.MergeIntoCarves` folds a corroborated deleted-`$MFT` name onto the carve row (Original Name/Path, Deleted, User Account, Naming Caveat). If that record is itself system noise the carve is removed with it — except a row standing for several copies or a known-bad hash, which is always kept. ext4/APFS: no block extents, so no merge.
7. **Validator budget.** Validators may read at most 4× the swept length in total (256 MiB floor); crafted headers at every stride cannot make the scan quadratic. Exhausting it stops the run with a disclosed reason, like a cancel or an output-write failure, and the summary, verdict and per-format lines are still published.
8. **Write** kept bodies to `--output/carved/` with create-new semantics (a planted link or stale file at the name is never followed or overwritten; the row is dropped as "output name already existed"), hash (SHA-256 + MD5), publish once at the end (dedupe updates the first row).
9. **Disclose** per format `found → validated → relevant → kept` with every drop reason; `found = Σ drops + kept`.

#### Scope: free space (default) vs. `--carve-whole-disk`

**`--carve-unallocated` carves the filesystem's free extents only**, guided by the allocation map
(an operator decision). Much faster, and free space is where deleted bodies live, but it scans
**less**: file slack, volume slack and partially-overwritten allocated regions are skipped.
**`--carve-whole-disk` carves everything** — allocated space too — and turns carving on by itself.
`--no-carve` vetoes both.

Recognises FAT16/FAT32/exFAT, ext4, NTFS and APFS, bare, MBR- or GPT-partitioned (4Kn GPT disks too).
APFS additionally unions the space manager's **free queue** — blocks freed within the last few
transactions but not yet folded into the bitmap — because that is exactly where the newest deletions
live; a bitmap-only map would systematically miss them. **On any volume whose map cannot be read (an
ext4 volume with META_BG group descriptors, an NTFS volume whose $Bitmap carries an $ATTRIBUTE_LIST or
a sparse run, or an APFS container with a Fusion device or a non-contiguous checkpoint area) the carve
falls back to the full surface and says so in the Scan Activity Log** — it never silently scans a subset
while implying it scanned everything. On an APFS container where any volume is encrypted, the
Scan Activity Log additionally carries a disclosure that carved free space may be ciphertext (`docs/decisions/unallocated-carving.md` §4.5) — never a
refusal, since container-level metadata still parses. A container whose volume superblocks aren't all
reachable through a single-leaf object map does not refuse the map either; it makes that same
disclosure say the encryption state is **unresolvable** rather than known, which is a weaker claim, not
a failure.

**A partitioned disk (MBR or GPT) is all-or-nothing: if ANY used partition's filesystem is not one this
reader recognises (BitLocker, LUKS, HFS+, an APFS container this round refuses), the WHOLE map refuses,
naming that partition by number and offset** — a FAT ESP next to an unreadable main partition must
never report "free space ONLY" while silently never having looked at the partition the evidence is
actually on. An MBR carrying an extended/logical partition (type 0x05/0x0F/0x85) also refuses outright,
since this reader does not walk logical partitions and cannot vouch for what is inside one. When every
partition IS recognised, the space **between** partitions — before the first, between two, after the
last — is free too and is added as its own extent(s); a disk image is not obligated to have every byte
claimed by a partition table entry.

**NTFS verification status:** the reader cross-checks that MFT record 6 genuinely identifies itself as
`$Bitmap` (in-use, correctly named, correctly sized) and that the derived map does not mark cluster 0 or
the `$MFT`'s own start cluster as free, before trusting it — refusing by name otherwise. Validated
against synthetic fixtures AND a real `mkntfs`-built, `ntfscp`-populated image (free-cluster count and
the record-6 identity fields matched `ntfsinfo -m` exactly); Homebrew's `ntfs-3g` refuses to build on
macOS (`depends_on :linux`) and every macOS NTFS mount driver needs a closed-source macFUSE kernel
extension, so a populate-then-**delete** real-fs cross-check (ntfsprogs ships no delete utility outside
a FUSE-mounted filesystem) and the actual Real-Host Verification Gate — a live or Windows-VM volume —
remain outstanding.

**These real-filesystem cross-checks skip silently, not as a failure, when their toolchain is absent**
(`AllocationMapExt4RealFsTests` needs e2fsprogs — `mkfs.ext4`/`debugfs`/`dumpe2fs`/`e2freefrag`/`e2fsck`;
`AllocationMapNtfsRealFsTests` needs a self-built ntfsprogs — `mkntfs`/`ntfscp`/`ntfsinfo`). Neither
toolchain is installed on this project's CI runner, so **CI does not re-run the dumpe2fs/ntfsinfo
cross-check on every commit** — it ran once, on a dev host with the tools present, at the time each test
was written (results recorded in the class doc comments). A change to `AllocationMap.Ext4.cs`/`.Ntfs.cs` that regresses the real-fs match will pass CI green;
it is only caught by re-running these tests by hand on a host with the toolchain installed.

#### Elevation

A **file or image** target needs no elevation. A **raw block device** does.

#### Data flow

```
--target (image | device | file) → cluster-stride signature scan → full validate → [confirmable? reassemble]
   → guard → relevance/dedupe → write body to --output/carved/ → SHA-256 + MD5 → Fact(SubArtifact = "Recovered <Group>") + Carving Summary
```

#### Works with

Complements `crossplatform.deletedfiles`. That module recovers **metadata** — names, MACB times,
cluster lists — while metadata survives. This one recovers **bodies** once it does not. On NTFS they
compose directly: `$MFT` recovery yields the data-run cluster list, carving extracts what those
clusters still hold.

## 10.6 Windows

### Windows Artifacts — `windows.artifacts` and `windows.artifacts.lab`

> Gateway #15 phase-1a/1b/1c · `docs/decisions/filesystem-system-artifacts.md` · **Windows only** · the Lab id is `LabOnly`

#### Sub-modules

| Sub-artifact | Tier | Source | Tells you |
|---|---|---|---|
| `Prefetch` | Live | `C:\Windows\Prefetch\*.pf` | What ran, how often, when, and what it loaded |
| `Amcache` | Live | `Amcache.hve` | Program presence with SHA-1 |
| `Shimcache` | Live | `SYSTEM` hive `AppCompatCache` blob | Executables the OS saw, even unrun |
| `BAM/DAM` | Live | `SYSTEM` hive `Services\bam` and `dam`, per user SID | When each program was last run, per user account |
| `UserAssist` | Live | Each user's `NTUSER.DAT`, `Explorer\UserAssist` | Programs launched from the desktop or Start menu, with counts |
| `Outgoing RDP Connections` | NTUSER.DAT `Terminal Server Client`: computers each user connected to with the built-in Remote Desktop app, and the account name used. The time is when the entry was last saved |
| `ShellBags` | Live | `NTUSER.DAT` and `UsrClass.dat`, `BagMRU` | Folders browsed in File Explorer, including removable media no longer attached |
| `Run Keys` | Live | `SOFTWARE` + every `NTUSER.DAT` | Autostart persistence |
| `Scheduled Tasks` | Live | Task Scheduler XML under `%WINDIR%\System32\Tasks` (and `SysWOW64\Tasks`) | Tasks set to run automatically, one row per `Exec` action |
| `LNK Files` | Live | `%APPDATA%\...\Recent\*.lnk` | Files opened, incl. from removed media |
| `JumpList (AutomaticDestinations)` | Live | OLE2/CFB containers | Per-application recent files |
| `JumpList (CustomDestinations)` | Live | Concatenated shell-link records | Application-pinned items |
| `Page & Hibernation Files` | Live | `pagefile.sys` / `hiberfil.sys` / `swapfile.sys` via raw `$MFT` | Whether recoverable memory evidence exists on disk, and how much |
| `File Activity Timeline` | Lab | `$MFT`, every file record in scope | A timeline of file creation and change, with both timestamp sets |
| `NTFS $UsnJrnl` | Lab | `$Extend\$UsnJrnl:$J` alternate data stream | Create, delete, rename and change transitions |
| `Page & Hibernation Files — Export` | Lab, opt-in | The same three files, off the raw volume | The memory evidence itself |
| `Volume Shadow Copies` | Lab | The VSS catalogue file in `System Volume Information` | Which point-in-time copies of the disk exist |

USB device history, mounted-device mapping and the USB event trail are collected by `crossplatform.osmetrics` as `USB Device History` (10.5), not here.

#### Live Triage tier
#### In plain language

Windows keeps unusually good records of what was run and what was opened, largely for performance
reasons. Prefetch exists to make programs start faster; it also happens to be a near-complete
execution log. LNK files and JumpLists record files opened from a USB stick — **and survive the
stick being gone**, embedding its volume serial and label.

#### Logic and algorithm

- **Reads hive *files*, not the live registry.** `RunKeysCollector` parses `SOFTWARE` and each
  user's `NTUSER.DAT` directly off disk. This works dead-box, bypasses any lock, and needs no live
  registry. (The live-registry surface is covered separately, and differently, by
  `crossplatform.liveioc`.)
- **Prefetch parsing** is delegated to Eric Zimmerman's `Prefetch` library (MIT) — no hand-rolled
  `.pf` parser. Directory listing is a single non-recursive enumeration purely to discover
  filenames; every file's **bytes** then go through the raw-volume-first reader.
- **Shimcache** is a versioned **binary blob inside a registry value**, not a key tree, and is
  hand-parsed with fail-closed bounds checking: an unrecognised version is **rejected outright,
  never guessed at**.
- **Amcache and Shimcache are separately fault-isolated** despite living in one source file — a
  corrupt `Amcache.hve` must not take Shimcache down.
- **Scheduled Tasks** are plain Task Scheduler XML, so `System.Xml.Linq` is the right tool.
  `ComHandler`/`SendEmail`/`ShowMessage` action types are deliberately not decoded and are disclosed.
- **BAM/DAM, UserAssist and ShellBags** are read from hive files as well. BAM/DAM probes both the modern and the legacy key shape and discloses which it found. UserAssist decodes ROT13 value names and the 72-byte Windows 7-and-later payload, and fails closed on any other length. ShellBags walks `BagMRU` recursively and decodes each shell item, which reconstructs the full folder path a person opened, including on removable media no longer attached; both hives are tried on every run because the split between `NTUSER.DAT` and `UsrClass.dat` is not guaranteed.
- **Execution signer filter.** An `Amcache` or `Shimcache` row is dropped only when its binary carries a trusted Authenticode signature **and** sits where the operating system keeps vendor payload. Either signal alone keeps the row, so every unsigned, untrusted or unreadable-signature binary and everything under a user profile stays visible, and the count dropped is disclosed.

**A disclosed deviation from the original brief:** it describes `MountedDevices` as living under
`SOFTWARE\Microsoft\Windows NT\CurrentVersion\...`. On a real Windows install that key does not
exist there — `MountedDevices` is a **root-level key of the SYSTEM hive**. The collector (now part of `USB Device History`, 10.5) reads the
real location and says so, rather than silently "fixing" the brief.

#### Works with

Feeds the analysers. Pairs with `windows.artifacts.lab` (`$MFT` timeline, `$UsnJrnl`, memory and swap export, shadow copies), described below.

#### Page & Hibernation Files

Reports whether `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` exist, their size, and their
creation/modification times — read from the `$MFT` **without reading a byte of their content**, so
this stays a fast on-scene answer to one question: *is there recoverable memory evidence on this
disk, and how much?*

All three are locked while Windows runs and are reachable only through the raw-volume reader; the
raw route also satisfies the no-`atime`-mutation rule. `pagefile.sys`'s location comes from the
`SYSTEM` hive's `PagingFiles` value, whose resolved path is recorded on the fact — a suspect can
repoint that value, and the record makes the substitution visible rather than hiding it behind the
filename. Note the value's default form on a stock install is the literal placeholder
`?:\pagefile.sys`, meaning "boot volume, size managed by the OS".

Where a hiberfil is present at a plausible size, the fact says so explicitly: if live RAM acquisition
is unavailable on the host — the current Windows reality, with WinPmem's driver on Microsoft's
vulnerable-driver blocklist — that file may be the only obtainable memory evidence.

Presence is tri-stated. If the `$MFT` index cannot be built, the answer is **unknown**, never
"absent": reporting three confident absences on a host where the files exist would read as "no memory
evidence here" and end the enquiry. Likewise `HibernateEnabled` being missing from the registry is
recorded as *not confirmed*, not *disabled* — measured on a real host with hibernation fully
available, no registry value, and a 1.7 GB `hiberfil.sys` present.

Extracting the actual content is a Lab-tier, opt-in operation, described below.

#### Lab Mode tier — `windows.artifacts.lab`

**In plain language**

A complete, minute-by-minute timeline of everything that happened to every file on the volume. This
is what you build when you need to prove *sequence* — that a document was created before an email
was sent, that a USB stick was attached in the ten minutes a file went missing.

It is Lab-only because a real volume has millions of records.

**Collection scope.** The tool does not search the whole volume. The `$MFT` timeline, the `$MFT` deleted-record walk and `$UsnJrnl` walk a declared scope: the folders that record a person's actions. The Scan Activity Log prints every root walked verbatim, so a scope is never summarised. `--all-filesystem-records` widens the walk to every record.

**`$MFT` timeline — and the timestomp signal**

Walks the FILE records inside the declared collection scope, not just the path-resolvable subset, and emits one fact per
record carrying **both** timestamp sets side by side:

- `$STANDARD_INFORMATION` MACB times — what Windows shows, and what anti-forensic tools rewrite
- `$FILE_NAME` MACB times — a second copy, which most timestomping tools do **not** update

**A mismatch between the two is a documented timestomp-detection signal.** Deciding what a mismatch
*means* is the analyser layer's job; this collector only emits both sets as neutral facts. That
separation is the point — the collector never accuses.

**`$UsnJrnl` change journal**

Decodes every `USN_RECORD_V2`/`V3` entry: create, delete, rename, close-with-data-change — **including
for files that no longer exist**. Hand-rolled from Microsoft's own fixed-layout structs (documented
in `ntifs.h`), with fail-closed bounds checking:

- An unrecognised `MajorVersion` is **rejected outright, never guessed at**
- A declared `RecordLength` inconsistent with the buffer terminates the parse rather than
  over-reading

A journal is exactly the kind of artifact an attacker can corrupt deliberately. Guessing at a
malformed record produces confident, wrong evidence — which is worse than no evidence.

**Memory and swap file export — `--recover-memory-swap-files`**

Streams `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` off the raw volume into
`--output/memory-artifacts/`, each with a SHA-256 computed while writing. Double-gated: `--lab` AND
the explicit `--recover-memory-swap-files` opt-in, because this writes multi-gigabyte files (a real
host measured 1.4 GB + 1.6 GB + 16 MB) and no fast on-scene pass should do that by accident.

**Why it matters.** `pagefile.sys` holds paged-out virtual memory from any process that ever ran —
chat text, decrypted document buffers, credentials, URLs. `hiberfil.sys` is a full physical-memory
image written at hibernation. On a host where live RAM capture is blocked — which is the current
Windows reality, since WinPmem's driver sits on Microsoft's vulnerable-driver blocklist — these are
often the **only obtainable memory evidence**.

All three are locked while Windows runs: `Copy-Item` fails `Access is denied` even elevated. They are
reachable only through the raw-volume reader, which also satisfies the no-`atime`-mutation rule. The
Live tier reports existence, size and MACB from the `$MFT` without reading a
byte of content; only this Lab tier reads the content.

**`hiberfil.sys` is exported still compressed.** It uses Xpress-Huffman (MS-XCA), and `Lznt1.cs`
implements LZNT1 — a different algorithm with no Huffman stage. Decoding one with the other yields
garbage, so ForenSight does not attempt it. Decompress downstream with `hibr2bin`, Volatility3's
`windows.hibernation` plugin, or by mounting via MemProcFS.

**Two disclosed ceilings, both measured on a real host:**

- **These files are not reproducible.** Across three consecutive exports with no reboot, `pagefile.sys`
  hashed differently every time and `hiberfil.sys` was stable twice then changed on the third run
  (Fast Startup rewrites the hibernation image). A differing SHA-256 across two acquisitions is
  expected live-acquisition behaviour, **not** evidence of tampering.
- **A string sweep of an exported pagefile will surface the victim machine's own antivirus
  definitions.** A 32 MB slice of a real export carried 322 Windows Defender engine markers plus
  Microsoft's threat taxonomy (`Backdoor:Win64/CobaltStrikeLoader.CT!dha`, `Behavior:Win32/Dexphot.F`)
  and the malicious URLs those definitions contain by design. Any keyword/YARA/IOC hit against a
  pagefile must be corroborated before being treated as evidence of user activity. ForenSight's own
  analysers do not scan `--output`, so this affects downstream tooling, not the report.

Where `--output` sits on the same volume as the target, the Scan Activity Log records a warning: writing
gigabytes onto the seized volume consumes unallocated space and can overwrite deleted-file evidence.

**Requirements**

Elevation, for the raw volume read. Raw sector reads are required anyway (`$MFT` is OS-locked) and
conveniently satisfy the no-`atime`-mutation rule.

**Works with**

Reuses the same raw-volume bootstrap as `MftDeletedCollector` rather than re-deriving `$MFT`'s data
runs. `$MFT` and `$UsnJrnl` are complementary: `$MFT` is the current state of every record,
`$UsnJrnl` is the log of transitions between states.

**Volume Shadow Copies**

`Volume Shadow Copies` lists the point-in-time copies of the disk that Windows keeps. The VSS catalogue file in `System Volume Information` is read through the raw volume (the standard file API is refused even when elevated), and no child process is started: no `vssadmin`, no `diskshadow`, no WMI. A raw-route failure degrades to an empty, disclosed result.

### Event Logs — `windows.eventlogs` and `windows.eventlogs.lab`

> Gateway #20 · `docs/decisions/windows-event-logs.md` · **Windows only** · the Lab id is `LabOnly`

#### Sub-modules

| Sub-artifact | Content | Tier |
|---|---|---|
| `Logon Events` | 4624/4625/4634/4647/4648/4672/4776: logon type, account, source IP | Live, Lab |
| `Interactive Sessions` | Terminal Services LocalSessionManager 21–25 where the record's own address is the local console | Live, Lab |
| `RDP Sessions` | RemoteConnectionManager 1149, and LocalSessionManager 21–25 where the record's address is remote | Live, Lab |
| `Application Installs and Removals` | Application log, MsiInstaller 1033 (installed) and 1034 (removed). Programs with their own uninstaller do not write these | Live, Lab |
| `Account Changes` | 4720/4722/4726/4728/4732/4756 | Live, Lab |
| `Service Installs` | 7045/7034/7036/4697 | Live, Lab |
| `Process Execution` | 4688 (with command line where audited)/4104/4103 | Live, Lab |
| `Device Events` | System 20001 (device installation) | Live, Lab |
| `Log Tampering` | 1102 + 104: audit log cleared, emitted as a neutral fact | Live, Lab |
| `Task Events` | TaskScheduler 106/140/141/200/201 | Live, Lab |
| `Log Integrity` | Per channel: chunk count, CRC pass/fail (naming affected chunks), dirty/full flags, records parsed vs. malformed | Live, Lab |
| `Event Record` | Records in the Lab target set that no named bucket covers (scheduled task created or updated 4698/4702, Kerberos 4768, share access 5140/5145, classic PowerShell 400/800, every Sysmon record). With `--all-event-ids`, every other record as well | Lab |

USB device events on the Partition and Kernel-PnP channels belong to `USB Device History` in `crossplatform.osmetrics` (10.5), not to this module.

#### In plain language

Who logged in, when, from where; what services and scheduled tasks got installed; whether the audit log was cleared to cover tracks. This is the artifact every tier-one triage tool reads and, before this module, ForenSight could not see at all. Windows keeps this evidence in a proprietary binary format (EVTX) that neither the standard file API (a live `Security.evtx` refuses to open — the Event Log service holds it exclusively while Windows is running) nor a light-touch scan can reach without a dedicated reader.

**Live Triage** reads 8 curated channels (Security, System, Application, both PowerShell logs, the two Terminal Services session logs and Task Scheduler), keeping the ~40 event IDs that carry almost all the triage value (Chainsaw and Hayabusa's Sigma rule coverage concentrates on the same set), not all 213 channels a Windows install can have.

**Lab Mode** reads **every `.evtx` file actually present** on the machine, not a hardcoded 213-channel list (the exact channel set differs by Windows build and role, so "every file under `winevt\Logs`" is what "all channels" means on a given host). By default it keeps the investigative event set: the logon, account, privilege, process, scheduled-task, Kerberos, share-access, service and log-clearing events, the PowerShell events, and every Sysmon record (Sysmon does not ship with Windows, so any record in it was configured by someone). `--all-event-ids` keeps every record. Each Lab record also carries a bounded raw-XML field, so an analyst can inspect the exact structure Windows wrote rather than trust only the curated field extraction.

#### Logic and algorithm

- **No library dependency and no live API call.** Eric Zimmerman's `evtx` package is the obvious first choice, but it hard-depends on ServiceStack.Text, which declares commercial licence terms and is disqualified by the bundle-licence audit. `System.Diagnostics.Eventing.Reader` / `wevtapi` was measured refusing to open a live `Security.evtx` at all, and would render event message strings against the **examiner's** provider registry rather than the target's. So the parser (`EvtxParser.cs`) is hand-rolled and bounded: file header, chunk header and BinXML fragment, template-instance, element and substitution decode, bounds-checked against the chunk's own 64 KB window at every read (never the whole file array: an unchecked read past a chunk boundary would silently return the next chunk's unrelated bytes). It is fed bytes by the same raw-volume reader every other Windows collector uses.
- **Fail-closed on hostile input, isolated per record.** A record's magic, declared size and trailing size copy are validated independently of its BinXML content, so the chunk walk always advances correctly and one malformed record never stalls the walk or discards records already parsed.
- **Dirty or failed-CRC chunks are parsed and disclosed, never refused outright.** Refusing would lose evidence from a log that was simply open at acquisition time, the normal case on a live machine. Every affected chunk is named in the `Log Integrity` artifact.
- **Every channel absent from the target is disclosed as absent, never silently skipped.** A channel that was never enabled or rolled produces a Scan Activity Log line naming it, not a quiet gap a reader could mistake for "nothing to see".
- **Live: a disclosed per-channel record cap, applied after curated-ID filtering, newest first.** Capping the raw parse itself would silently keep the oldest records on disk (chunks are walked oldest-first) and could zero out an entire sub-artifact whose matches sit in newer chunks. This failure mode was found and fixed during real-host verification (decision record `docs/decisions/windows-event-logs.md` §7).
- **`4688` command lines are audit-policy-dependent.** Process-creation command lines only appear if "Include command line in process creation events" was enabled on the target, which is usually off. When a channel yields 4688 records without one, the Scan Activity Log discloses the audit-policy dependency so a blank column is never misread as "nothing ran".
- **Lab: nothing carrying a finding is dismissed.** The records outside the target set are dismissed with a per-channel count in the Scan Activity Log, but every record that has a named bucket is kept regardless of the set, which keeps 1102/104 log clearing, the one record class with a severity floor, always collected. The set keys on what a record is (its own event ID), never on which channel it came from.
- **Live and Lab split the `LocalSessionManager` events by the record itself.** Events 21–25 fire for a local console session exactly as for a real RDP one, so the bucket comes from the record's own `Address` field, never from the channel name or the writer.

#### Requirements

Elevation, for the raw volume read that bypasses the Event Log service's lock. Measured on a virtual machine, a live `Security.evtx` refuses `[IO.File]::Open` ("used by another process") while the service holds it open, so the raw route is the only reliable way in. Lab falls back to the disclosed standard-file-API route where the raw route is unavailable.

#### Works with

The Live and Lab tiers share one parser (`EvtxParser.cs`) and one channel-reading path (`EventLogsCollector.cs`); only the channel list, the event filter, the raw-XML inclusion and the record cap differ. Both feed the analysers like every other collector.

## 10.7 macOS

### macOS Artifacts — `macos.artifacts` and `macos.artifacts.lab`

> Gateway #15 phase-2a/2b · Gateway #22 (Spotlight) · Gateway #25 (unified logs) · **macOS only** · the Lab id is `LabOnly`

#### Sub-modules (Live Triage tier)

| Sub-artifact | Source |
|---|---|
| `Persistence (On-Disk Catalog)` | LaunchAgents/LaunchDaemons (user + global + `/System/Library`), login items, cron, emond |
| `App Usage` | The app-usage and focus event store, merged into sessions |
| `App Usage Day` | One row per local day: seconds of foreground use per app, hour by hour |
| `App Intents` | Messages sent, calls placed and media or alarm actions taken on the Mac, from the system's intents service; incoming messages and calls are not listed |
| `Download Provenance (Quarantine)` | `QuarantineEventsV2` — where a downloaded file came from |
| `Downloads Without Source URL` | Downloads the quarantine database recorded with no source address, listed separately |
| `Privacy Grants (TCC)` | Per-user and system `TCC.db` |
| `Recent Items (MRU)` | Per-app Shared File List (`*.sfl2`/`*.sfl3`/`*.sfl4`) |
| `Shell Command History` | `.zsh_history`, `.bash_history`, `.python_history` |
| `OS Install Log` | `/var/log/install.log` |
| `Application Installs and Removals` | `/Library/Receipts/InstallHistory.plist`. Installs only |
| `Removed Applications` | `App Usage` rows and `~/Library/Saved Application State`. Applications with usage traces and no copy in the Applications, Downloads or Desktop folders, with the last use. macOS keeps no removal date. The report shows it under Deleted Files |
| `AirDrop History` | Received items from `QuarantineEventsV2` (items under 10 seconds apart are one transfer; no sender; file names come from the quarantine tag on received files still in the user folders or Trash) and sent transfers from the system log, which keeps only recent days. The report shows it under OS Artifacts |
| `Gatekeeper Configuration` | `SystemPolicyConfiguration` |
| `Unified Logs` | One curated `log show` pass (Gateway #25): sudo, SSH, screen-share and console logins, screen unlock, rejected passwords, password changes, Gatekeeper/XProtect checks and detections, manual profile installs |

#### In plain language

macOS records app usage minute by minute in `knowledgeC.db`, and every downloaded file carries a
quarantine record naming the URL it came from. Together those two answer "what were they doing, and
where did this file come from" better than almost anything else on the platform.

`Privacy Grants (TCC)` shows which apps were given camera, microphone or full-disk access — useful
both as evidence and as a check on what the machine could observe.

#### Logic and algorithm

- **SQLite artifacts** (`knowledgeC.db`, `QuarantineEventsV2`, `TCC.db`) use the *same* safe-open
  idiom as Browser Artifacts: immutable read-only open on a closed DB, scratch-copy-then-open on a
  live WAL-mode DB, never a read-write open of the on-target path.
- **Epoch care.** `TCC.db`'s `last_modified` is a plain Unix epoch, **not** the Mac-absolute epoch
  the other macOS SQLite artifacts use. Getting this wrong shifts timestamps by 31 years.
- **zsh history** has two on-disk shapes depending on `EXTENDED_HISTORY`
  (`: <epoch>:<duration>;<command>` vs. plain lines). Both are handled. Two further encoding layers
  are also reversed, because without them an intact history reads as corruption: zsh **metafies**
  the file (every high-bit byte is stored as a `0x83` marker plus `byte XOR 0x20`), and it escapes
  a command's embedded newlines as a trailing `\` before the line break. The first is undone at the
  byte level before UTF-8 decoding; the second rejoins the physical lines into the one logical
  command that was typed, so a heredoc is reported as the script it is rather than as orphan lines.
- **Shared File Lists** are NSKeyedArchiver-wrapped, bookmark-encoded plists. The archive's string
  table does **not** hold the recent-file paths — it holds only format vocabulary
  (`com.apple.LSSharedFileList.DesignatedRequirement`, `MaxAmount`). The target of each entry lives
  in an embedded Apple bookmark blob, which is decoded to recover the real path. Every generation
  (`.sfl2`/`.sfl3`/`.sfl4`) is read: macOS keeps older generations, and on a modern host the live
  lists are `.sfl3`/`.sfl4`, so reading only `.sfl2` skips nearly the whole store. Per-entry access
  **timestamps** still require a full keyed-archiver unpack and remain a disclosed ceiling.
- **Login items** (`backgrounditems.btm`) are decoded the same way, for the same reason.
- **`auth_value`** in `TCC.db` is reported both raw and named (0 Denied / 1 Unknown / 2 Allowed /
  3 Limited). Values outside Apple's documented enum are labelled unrecognised **carrying their
  number** rather than guessed at — macOS 26.2 stores values 4 and 5 that are in no published enum.
- **App usage is sessionised.** `/app/usage` is a focus-interval stream: macOS closes and reopens an
  interval on every focus change, so alt-tabbing produces a row every few seconds (on a real host,
  4,062 of 9,978 rows were under five seconds). Consecutive intervals of the same app less than 60s
  apart are merged into one session carrying its duration and a `segment_count` stating exactly how
  many intervals were merged.
- **Quarantine URL fields are frequently empty, and that is the artifact's limit, not a failure.**
  macOS logs the event; the URL is written by the downloading application, and many never write it
  (AirDrop via `sharingd` has no URL by nature). On the verification host 1,212 of 1,238 events had
  no data URL, with `OriginTitle`/`SenderName`/`SenderAddress`/`OriginAlias` empty throughout — so
  there is no fallback column. The count and the worst-affected agents are disclosed in the
  Scan Activity Log, and the origin of those downloads must be corroborated from Browser Artifacts instead.
- **Persistence here is a different artifact class** from the `crossplatform.liveioc` persistence
  scan. That one skips `/System/Library` as Apple-baseline noise for an on-scene quick look; this
  one deliberately includes it, because the catalog asks for the full launchd surface.

#### Unified Logs (Gateway #25)

One read-only `log show --style ndjson --predicate <curated>` child (never `log collect`, never
`--info`/`--debug`), 5-minute timeout, started before the other macOS tiers and awaited after them so
its ~60 s overlaps theirs. It keeps only rows recording an act a person performed; `tccd`,
`loginwindow` UI chatter, screen lock, firewall and clean XProtect scans are excluded on measured
evidence (the broad predicate was 896,853 rows in 193 s; the curated one is ~107 rows in ~60 s).

| Column | Meaning |
|---|---|
| Event | Sudo Command, Sudo Authentication Failure, SSH Login / Failed / Invalid User, Screen Sharing Authentication, Console Login, Screen Unlocked, Password Rejected, Account Password Changed / Change Failed, Downloaded File Opened, Gatekeeper Blocked File, XProtect Remediator Detection, Configuration Profile Change (manual) |
| Event Time | UTC |
| User Account | Parsed from the message; `opendirectoryd` GeneratedUIDs resolved from the local directory plists (root only), otherwise the GUID; else the log row's uid |
| Unlock Method | On Screen Unlocked: `Touch ID` when an `APEventTouchIDMatch` falls within 10 s before the unlock, otherwise `Password or other`. The match row is folded in; an `APEventTouchIDNoMatch` is its own `Touch ID Rejected` row (Failure) |
| Outcome, Command, Run As, Working Directory | sudo `COMMAND=`, `USER=`, `PWD=` |
| Remote Address, Authentication Method | SSH |
| File Path, Risk Indicator | Gatekeeper destination URL (decoded) and risk category; XProtect `status_message` / `caused_by` |
| Logging Process, Records Merged, Log Message | Rows of one act within 2 s merge; every original message is kept verbatim |

`AirDrop Transfer` and `Bluetooth Device Activity` rows are also collected in Live Triage, in their own pass:

| Event | Source | Notes |
|---|---|---|
| AirDrop Transfer | `sharingd` `AirDrop.TransferResult` metric; `Successfully issued sandbox extension for` | Direction (Sent/Received), size bucket, success, source app; the sandbox line gives the file path (best-effort) |
| Bluetooth Device Activity | `bluetoothd` `Server.TimeLine.Device` | **One row per device per UTC day**: first/last seen, connect/disconnect counts. At most 20 raw messages kept per row, disclosed |

Ceilings, disclosed in the Scan Activity Log: only the ring-buffer's retained window (about 11 days on the
dev host) is covered; Apple redacts dynamic arguments as `<private>` at write time and root does not
unredact; the `log` child may update the atime of `tracev3` files; USB attach events are not collected
from the unified log; a timeout returns empty, never partial.

#### The System/Data volume split — the trap on modern macOS

Since Catalina, `/` is a read-only **System** volume and user data lives on a separate **Data**
volume. Some paths are firmlinked back onto `/` and some are not:

| Path | Reachable at `/` | On the Data volume |
|---|---|---|
| `.fseventsd`, `.Spotlight-V100`, `.DocumentRevisions-V100` | ❌ **no** | ✅ yes |
| `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, TCC db, cron | ✅ (firmlinked) | ✅ yes |

This is not academic: a collector reading `/.fseventsd` returns zero facts on **every** Catalina-or-
later Mac while throwing no error and failing no test. `DriveInfo.GetDrives()` is also unreliable
here — it omits `/System/Volumes/Data` *and* reports an unmounted `/Volumes/Macintosh HD`, matching
neither the mount table nor reality.

#### Works with

`macos.artifacts.lab` adds FSEvents, the Spotlight store and further unified-log events, described below. `analyzers.osartifacts` rates the Privacy Grants and download artifacts (10.10).

#### Lab Mode tier — `macos.artifacts.lab`

Sub-artifacts: `macOS FSEvents` · `Spotlight Store` · `Unified Logs (Lab)`

#### Unified Logs (Lab) — Gateway #25 §9

One read-only `log show --style ndjson --predicate <lab clauses>` child (10-minute timeout), started
before FSEvents and awaited after Spotlight so it overlaps them. It queries **only** the Lab clauses;
the Live clauses already run in `macos.artifacts`, so nothing is duplicated.

| Event | Source | Notes |
|---|---|---|
| System Sleep / System Wake | `powerd` `sleepWake` | Reason field. Maintenance, Sleep Service and Notification Wake rows are dropped as machinery |
| Screen Locked / User Logout | `loginwindow` | Pattern of life |
| Application Crash | `ReportCrash` `recordCrashEvent` | Application name from the report filename; file path is the `.ips` report. Rows with an empty `log:` are dropped |
| System Extension State | `sysextd` `now in state` | Deduplicated on extension + version + state: first/last seen, record count |
| Network Share Connection | `NetAuthSysAgent` `URL = ` | Remote address is the URL. Not seen on the dev host |
| USB Mass Storage Attached | `kernel` `USBMSC` | Best-effort serial / vendor / product parse. Not seen on the dev host |
| Browser Safe Storage Access | `securityd` | Prompted vs Denied. Not seen on the dev host |
| Firewall Blocked Connection | `socketfilterfw` `Deny` | Not seen on the dev host |

**Declined, and disclosed in the Scan Activity Log:** Wi-Fi association (every SSID is redacted), volume mounts
(the volume name is `<private>`), app launches (knowledgeC App Usage covers them), TCC prompts
(`TCC.db` is collected). Account attribution follows the Live rule: a uid-0 writing daemon is never
reported as the user. Ceilings are the same as the Live tier: the ring-buffer's retained window,
`<private>` redaction, a possible tracev3 atime update, and a timeout returns empty.

#### Spotlight Store — Gateway #22

Reads Apple's own metadata index, `.Spotlight-V100/Store-V2/<uuid>/store.db` and `.store.db`. This
is the index behind Spotlight search, and it holds a record per file the OS indexed.

**What it gives you.** A file name for essentially every indexed record, the content type, the
indexing timestamps, and — the reason this module is worth having — `kMDItemWhereFroms`, which is
**where a downloaded file came from**. On the dev host that produced real provenance such as
`Polyverse-Wider-V2.0.0.dmg` from `polyversemusic.com` and `mern-crud-basic.zip` from `chatgpt.com`.

It also reads the **per-user CoreSpotlight index** (`~/Library/Metadata/CoreSpotlight`), which the
volume store does not cover and which is where the user's **contacts, calendar events, notes and
reminders** are indexed. Those come out as named columns — a contact's `title`,
`contact_phone_numbers` and `contact_alternate_names`; an event's `event_start_utc`, `event_end_utc`
and `event_calendar` — not as raw `kMDItem*` fields.

**Where it lives.** Not at `/`. Since Catalina the volume store is on the **Data** volume and is not
firmlinked, so `/.Spotlight-V100` does not exist on any modern Mac. Elevation is required for it; an
unelevated run is disclosed as *denied*, never as empty. The per-user CoreSpotlight index sits under
the home directory and is readable without elevation.

**Honest ceilings — read these before quoting the output.**

| Claim | Status |
|---|---|
| A file existed and was indexed | ✅ supported |
| Where a download came from | ✅ supported via `kMDItemWhereFroms` |
| The full path of the file | ✅ supported **where the parent chain resolves** — `path_complete` says which |
| The file was deleted | ⚠️ `liveness = ProvablyAbsent` where a path resolved and the file is now gone |

Path chains were proved against byte-exact ground truth on a purpose-built 300 MB APFS image: 125 of 125 chains resolved, none to a path that does not exist. Liveness depends on that chain.

The real remaining limits:

- **A chain is still incomplete when an ancestor was not parsed** — evicted from the index, or beyond
  the per-file cap. That is reported as `path_complete = False` with an explicit "NOT RECONSTRUCTED"
  note, never as a path rooted at `/`, because "this file sat at the volume root" is a claim about
  where evidence lived that the data does not support.
- **Liveness is checked against the volume the store was found on**, not the examiner's boot disk, and
  a reconstructed name that escapes the volume root is never stat'ed at all — a recovered name is
  seized-media data and may contain `..`.
- **`Undeterminable` is never reported as a deletion.** A permissions error on a parent directory
  looks exactly like an absent file, and only `ProvablyAbsent` claims the file is gone.
- **The store is a cache** whose entries are evicted and which `mdutil -E` erases outright, and
  anything excluded from indexing (`.noindex`, Spotlight Privacy) never had a record at all — so
  **absence proves nothing**.
- **Records that do not decode to exactly their declared length are dropped and counted**, not
  reported: a garbled filename is a false statement about a suspect. On the stores measured,
  only the store's own plist record is affected; a dropped record still
  contributes its header and file name to the path map.
- **Record headers are walked past the fact cap** to build the path map, so only the facts are capped, unless the parse time budget, the path-map size cap or an impossible record length stops the walk, in which case the Scan Activity Log says so and omits "every record was still walked". Past the cap a record is read for its name only, is not evaluated for ownership, and its name is trusted for path building only when it is the record's first property.
- **Kind** is the English translation of the localized list (or the dbStr-5 string); **usage history**
  (`last_opened_utc`, `open_count`, `opened_dates`) is the one field here that exists nowhere else on the file system.
- **Binary property values are reported as extracted printable text, not as hex.** The underlying
  preview is capped at 128 bytes upstream, so a longer value says so; a value with no readable text is
  labelled as undecoded with its true length rather than silently emptied.

**What is removed before you see it** (removed from both `facts.json` and
`report.html`, and disclosed with counts in the Scan Activity Log):

- Records for files **owned by root or a system daemon** (`_kMDItemOwnerUserID` < 500). On a real boot
  volume that is 65% of the artifact, and it subsumes the entire Xcode-toolchain question. A record
  carrying no owner at all is KEPT — an absent field is not evidence of system ownership.
- **The OS's own catalogues** in the per-user index, keyed on content type: the stock System Settings
  pane list and Siri's suggested menu actions. Keyed on the content type and **not** on the
  `com.apple.*` bundle id, because that names the daemon that wrote the record — dropping on it would
  delete the user's own address book and diary.
- **Indexer bookkeeping** inside the property dump: derived date decompositions, embedding/keyphrase
  schema versions, text-index and thumbnail state, and fields measured to be exact duplicates of a
  column that survives.

#### FSEvents — `macOS FSEvents`

macOS keeps a coarse log of filesystem changes per volume, and **it survives the files themselves
being deleted** — the log says a path was removed, which does not require the path to still exist.
It is the closest macOS equivalent to the Windows `$UsnJrnl`.

**Technically**

Reads every per-volume `/.fseventsd/<hex>` gzip-compressed log file and decodes the DLS1/DLS2 page
format. Targeted enumeration only: the boot volume's `.fseventsd`, its Data-volume split, and every
other locally-mounted volume under `/Volumes/<name>`. Never a filesystem walk.

**The path trap this module exists to document**

`.fseventsd` **does not exist at `/`** on any Catalina-or-later Mac. It lives on the Data volume and
is **not** firmlinked back onto `/` (see the System/Data volume split above).

A version of this collector that read `/.fseventsd` shipped and returned **zero facts on every
modern Mac for a week** — silently, with no exception and no failing test, because "empty" is a
legitimate forensic result. It is the reason this project requires every OS-specific collector to be
run against the real host before it is called done.

**Access requirements — Full Disk Access is not enough**

`/System/Volumes/Data/.fseventsd` is mode `700`, owned by `root:wheel`.

**Full Disk Access does not help.** FDA grants TCC exemptions; it does not override POSIX
permissions. This artifact requires **root**, full stop.

*Verified on this host: with FDA granted, Safari's `History.db`, `TCC.db` and `~/Library/Mail` all
became readable, and `/System/Volumes/Data/.fseventsd` remained `DENIED`. The sample Lab report in
this repository therefore contains **no** FSEvents facts, and its Scan Activity Log says so explicitly.*

**Works with**

`macos.artifacts` (Live) covers persistence, TCC, quarantine and usage. This adds the change
timeline underneath them.

## 10.8 Linux

### Linux Artifacts — `linux.artifacts` and `linux.artifacts.lab`

> Gateway #15 phase-3a/3b · **Linux only** · the Lab id is `LabOnly`

#### Sub-modules (Live Triage tier)

| Sub-artifact | Source |
|---|---|
| `Auth / Logons (wtmp/btmp/utmp)` | Fixed-layout glibc binary records |
| `Auth / Logons (wtmpdb/lastlog2)` | The modern SQLite replacements |
| `Auth / Logons (journald)` | Authentication events (sshd, sudo and similar) read from the journal |
| `Last Login (lastlog)` | Fixed-size binary record per UID |
| `Auth/Sudo Log` | `auth.log` (Debian) or `secure` (RHEL) |
| `Shell Command History` | `.bash_history`, `.zsh_history`, `.python_history` |
| `Persistence (systemd units)` | `/etc/systemd/system`, `~/.config/systemd/user`, `/lib` or `/usr/lib` |
| `Persistence (cron)` | `/var/spool/cron/**`, `/etc/cron.d/*`, `/etc/crontab` |
| `Persistence (rc.local)` | The legacy vector |
| `Persistence (XDG autostart)` | `~/.config/autostart/*.desktop` |
| `SSH Keys/Trust` | `authorized_keys`, `known_hosts`, `id_*` |
| `Package History (dpkg/apt)` · `Package History (dnf/yum)` · `Package History RPMDB` | Text logs + `rpmdb.sqlite` |
| `Accounts (passwd/group)` · `Mount Config (fstab)` · `Recent Files (XBEL)` | Config files |

#### In plain language

Who logged in, from where, what they typed, what starts at boot, and which machines this one trusts
over SSH. On a server, `authorized_keys` and `known_hosts` are often the most valuable thing present
— they map the lateral-movement graph.

#### Logic and algorithm

- **`struct utmp` is a fixed layout whose *size varies by architecture*** — 384 bytes where
  `__WORDSIZE_TIME64_COMPAT32 == 1` (x86-64, ppc64, s390x) and **400** where it is 0 (aarch64,
  riscv64, loongarch64), which widens `ut_session`/`ut_tv` and moves `ut_tv`/`ut_addr_v6`. Both
  layouts are handled. Assuming one produces plausible-looking garbage on the other, not an error.
- **`rpmdb.sqlite`'s `Packages` table has exactly two columns** (`hnum`, `blob`). The blob is RPM's
  own opaque binary header-tag-value record — the *same* format the legacy BerkeleyDB backend
  stores. SQLite is just a different container for identical bytes, so one header parser serves both.
- **SSH private keys are noted for presence only.** Files matching `id_*` without a `.pub` sibling
  are never opened, encrypted or not. The evidentiary value is "a key exists for lateral movement",
  not the key material, which is genuinely sensitive and out of scope. Key *type* comes from the
  public sibling.
- **Distro-family path variance** is handled by trying every candidate, not by detecting the distro.
  A collector that branches on `/etc/os-release` breaks on a derivative; one that tries all known
  paths does not.
- **Only the current log file is read** for `Auth/Sudo Log`; rotated `.1`/`.gz` siblings are not walked. Disclosed.

#### Works with

`linux.artifacts.lab` adds journald, syslog and auditd, described below. `crossplatform.osmetrics` deliberately does **not**
collect user accounts or logon history on Linux, to avoid double-counting.

#### Lab Mode tier — `linux.artifacts.lab`

| Sub-artifact | Source |
|---|---|
| `System Journal (journald)` | `/var/log/journal/<machine-id>/*.journal` + `/run/log/journal/...` |
| `System Log (syslog/messages)` | `/var/log/syslog`, `/var/log/messages` |
| `Audit Log (auditd)` | `/var/log/audit/audit.log` |

**In plain language**

The system's own diary. journald is systemd's binary log — every service start, every login, every
error. auditd, where enabled, records syscall-level activity: which process opened which file.

**Logic and algorithm**

**journald** is a real binary format, decoded in-process, including LZ4- and ZSTD-compressed objects. XZ-compressed objects (used only by journald builds before v246 that lack lz4 and zstd) are counted as unsupported and disclosed. By default only records produced by a person's or account's own actions are kept (the test is the record's producer and message, never its severity); `--all-log-records` keeps everything. Authentication events are left to `Auth / Logons (journald)` in the Live tier, so they are not counted twice. Enumeration is targeted: the persistent
root plus the volatile runtime root (present where persistent logging is disabled), **one level** of
machine-id subdirectories, never recursive. `*.journal~` — a file journald marks dirty after an
unclean shutdown — is still the same valid on-disk format and **is** read, because an unclean
shutdown is exactly when the interesting entries are.

**syslog** is plain text: RFC3164 (classic BSD) and RFC5424 line formats, covering non-systemd
distros and systemd distros that also forward to a classic daemon. The newest plain-text rotated `.1` sibling is read with the active file.

**auditd** is plain text too — `type=TYPE msg=audit(unixtime.msec:serial): key=val …`. Several lines
commonly share one `msg=audit(...)` event id (SYSCALL/CWD/PATH/PROCTITLE records for a single
syscall). The collector **merges the sibling lines of one event into one row**, keyed on the timestamp *and* the serial together (the serial alone resets and collides across timestamps), decodes the hex `PROCTITLE` into the command line, and keeps every original `raw_line` so the whole record survives. By default ambient records are dropped and counted; `--all-log-records` keeps them.

Only the newest plain-text rotated `.1` sibling is read for syslog and auditd; older rotations (`.2` and later, plain or gzipped) are not walked, and that is disclosed. The journald files are read as listed above.

**Works with**

`linux.artifacts` (Live) covers logons, persistence, SSH and packages. This adds the system's own
narrative underneath them.

### Containers — `linux.containers` and `linux.containers.lab`

> Gateway #21 · `docs/decisions/linux-container-artifacts.md` (+ log and volume amendment) · **Linux only** · the Lab id is `LabOnly`

#### Sub-modules

| Sub-artifact | Tier | Content |
|---|---|---|
| `Docker Container` | Live | Containers set up on the machine, from Docker's own configuration files |
| `Docker Container Log` | Live | Selected lines from container output logs |
| `Docker Volume` | Live | Persistent storage areas that remain when containers are removed |
| `Docker Daemon Socket` | Live | Whether Docker's control channel exists |
| `Docker Registry Credentials` | Live | Online image registries Docker is configured to sign in to (one row per user home) |
| `Podman Container` | Live | Rootful containers and the rootless containers of each user home, with running and exit state |
| `Podman Container Log` | Live | Selected lines from Podman container logs |
| `Podman Upper Layer` | Live | A list of files written inside each container since it was created |
| `Podman Volume` | Live | Podman's persistent storage areas |
| `Container Log Summary` | Live | Per container: each log file and how many lines were kept |
| `Podman Container Changes` | Lab | Files created or changed inside Podman containers after they started |
| `Podman Image Baseline` | Lab | The files that came with a container's original image |
| `Podman Deleted File (Whiteout)` | Lab | Files deleted from inside a Podman container |
| `Podman Volume Content` | Lab | Files in Podman's persistent storage areas |

#### In plain language

Docker and Podman keep an entire working environment inside a few directories: which containers exist, how they were set up, what was written inside them and what was deleted. Those folders are the record of that environment.

#### Logic and algorithm

- **Targeted roots, never a crawl.** The Docker root, the rootful Podman root and each user home's rootless Podman root are resolved explicitly. When none exists, the Scan Activity Log says no container software was found.
- **Live reads configuration, state and logs.** Docker 29 is containerd-backed: its `config.v2.json`, host configuration and logs are plain JSON, but layer contents sit behind a containerd BoltDB that this build does not parse. That ceiling is disclosed, never silent. Podman's `db.sql` (running state and exit code) is opened with the same safe-open scratch copy the browser collectors use.
- **Container logs are filtered by an indicator ruleset** that keeps security-relevant lines. The ruleset is disclosed; `--all-container-logs` keeps every line. A per-container `Container Log Summary` states how many lines were kept.
- **Lab adds the layer walk.** It reads each Podman container's full lower and upper layers, detects whiteout files (the marker for a file deleted inside the container), lists volume contents and hashes layers and volumes. Lab no longer re-reads container logs, because the Live tier already reads the same bytes under the same ruleset.

#### Works with

Container artifacts feed `analyzers.keywordhash` like any other collector.

## 10.9 Phones

> Gateway #26 (Android) · `docs/decisions/android-phone-triage.md` · Gateway #27 (iPhone) · `docs/decisions/ios-phone-triage.md` · any host OS · `--device`

Four modules read a phone over USB: `mobile.android`, `mobile.android.syslogs`, `mobile.ios` and `mobile.ios.sysdiagnose`. They run only for a `--device android:<serial>` or `--device ios:<udid>` target (the identifiers `triage devices` prints) and are offered in no computer run. The phone must be unlocked and have approved the computer. They are Live-tier modules: there is no separate Lab tier for a phone. `--phone-data` chooses the categories to collect: `os` (OS Artifacts), `browser` (iPhone only), `comms` (Messages & Calls), `whatsapp` (iPhone only), `photos` and `notes` (iPhone only).

Every phone artifact follows the common field vocabulary in [12 — Data formats](12-data-formats.md) section 12.2, and each row names the route that produced it (`source`).

### In plain language

A phone holds the messages, calls, contacts and installed apps of its owner, and a laptop scan cannot see any of it. These modules read it without rooting the phone and without a full-file-system image, through the doors that are open to a trusted computer: an encrypted backup (iPhone), a small Collector app and `adb` (Android), and the phone's own diagnostic bundles.

**A phone scan changes the phone, and the report says how.** An iPhone with no backup password has a temporary one set for the backup and removed afterwards; if the connection drops, removal can fail and must be checked by hand. On Android the Collector app is installed and then removed, and the phone's package and system logs keep a record of both. The Scan Activity Log lists each change.

### Android: `mobile.android` and `mobile.android.syslogs`

| Sub-artifact | Source | Tells you |
|---|---|---|
| `Device` | `getprop`, `adb` serial, root and bootloader signs | Identity, build, security patch, root and unlocked-bootloader signs, device owner; IMEI from `service call iphonesubinfo`, maker properties or the saved bugreport, accepted only with a valid Luhn digit. Android 10 and later withhold it without root, and the row then tells the examiner to dial `*#06#` |
| `Messages` | SMS and MMS providers (Collector app) | Messages with direction and counterpart |
| `Call Log` | Call-log provider | Calls with direction and duration |
| `Contacts`, `Calendar` | Providers | Address book and calendar entries |
| `Installed Applications` | `pm`, `dumpsys package` | Sideloaded apps, install and update times |
| `App Usage` | `UsageStatsManager` events (Collector app), `dumpsys usagestats` fallback | Foreground sessions per app. The Collector ends a session at the app's pause or stop, or for every open app at screen-off or shutdown, and records which in `How It Ended`; a session still open at collection has no end. A session that overlaps the next app's is cut where that app begins |
| `Media` | MediaStore | A list of photos and videos by name and metadata; the files are not copied |
| `Screenshot Text` | `adb pull` of DCIM/Screenshots and Pictures/Screenshots (Live: `--ocr-screenshots`; Lab: on) | The words OCR read in each screenshot, one row per screenshot that held text |
| `Phone Documents` | `adb shell find` with `stat` on `Download` and `Documents`, then `adb pull` per file (the `files` category) | The text of documents a person saved, with phone path, times and SHA-256; trashed files are flagged |
| `Accounts` | `dumpsys account` | Accounts signed in on the phone |
| `Bluetooth Devices` | `dumpsys` | Paired devices |
| `Android Wi-Fi Networks` | `dumpsys wifi` | Networks the phone has joined |
| `Crash History`, `Permission Use`, `Trusted ADB Keys`, `Android Log Events`, `Logged Process Starts`, `Running Processes` | `adb bugreport` and `logcat -d` (`mobile.android.syslogs`) | Native crashes and ANRs kept for days, which app actually used the camera, microphone or location and when, which computers the phone trusts for debugging, curated log events, and the processes running at capture. The live log buffers hold hours only; screen, unlock and shutdown events from the bugreport's usage statistics and the boot-reason history reach further back, and the Scan Activity Log states each source's time window |

Takeover-access settings (accessibility services, notification listeners and device administrators, the stalkerware trio) are collected as part of the Android phone scan. App-private databases (`/data/data/<app>/databases`) are not reachable without root.

**Cryptocurrency wallets on Android.** A wallet app's recovery phrase and private keys live in its own `/data/data/<package>` sandbox (Android Keystore and the app's private files), which Android does not open to a non-root USB reader, so they cannot be read on scene the way an iPhone's keychain-held phrase can. On Android a seed phrase is surfaced only where the person left it outside the sandbox — a screenshot (`--ocr-screenshots`), a note, or a file in Downloads — the same as before. Reaching `/data/data` needs root or a full file-system extraction, which this triage does not perform.

### iPhone: `mobile.ios` and `mobile.ios.sysdiagnose`

| Sub-artifact | Source | Tells you |
|---|---|---|
| `Device` | Lockdown service, backup | Identity, build, jailbreak indicators, installed configuration profiles (MDM) and supervision |
| `Installed Applications`, `Crash Logs` | Lockdown and the crash-report service | Apps and copies of crash reports (the originals stay on the phone) |
| `Messages`, `Call Log`, `Contacts`, `Contact Interactions`, `Browsing History`, `Accounts`, `Notes`, `Photos` | Encrypted backup | Messages (SMS), calls including WhatsApp and FaceTime calls where the system logged them, address book, Safari history, accounts, notes, and a list of camera-roll items with their metadata |
| `WhatsApp Messages`, `WhatsApp Calls`, `WhatsApp Group Summary`, `WhatsApp Group Events` | Encrypted backup | Chats, calls, group rosters and notices, broadcast lists |
| `iPhone Wi-Fi Networks` | Encrypted backup, including its keychain | Known and removed networks, and each saved password decrypted from `keychain-backup.plist`. Items stored for this device only cannot be decrypted from a backup and are counted as such |
| `Wallet Contents` (iPhone) | The backup's keychain (`keychain-backup.plist`) | Recovery phrases and private keys that wallet apps (MetaMask, Trust Wallet, Coinbase Wallet, Exodus, Phantom, Rainbow and others) store in the iOS keychain, decrypted from the backup and shown in full in Keys & Secrets. A wallet that stores its phrase with this-device-only protection is among the keychain items that cannot be decrypted from a backup. Comes with the OS Artifacts category |
| `Screenshot Text` | The backup's camera-roll files for Photos rows typed Screenshot (Live: `--ocr-screenshots`; Lab: on) | The words OCR read in each screenshot, one row per screenshot that held text |
| `Phone Documents` | The backup's Files app storage (`On My iPhone`, with Recently Deleted); in Lab Mode also app `Documents` folders (the `files` category) | The text of documents a person saved, with phone path, times and SHA-256 |
| `Shutdown Delays`, `Running Processes`, `App Install History`, `Process Activity`, `Activation History`, `iPhone Unified Log Events` | A sysdiagnose bundle (`mobile.ios.sysdiagnose`) | One row per restart with the programs that delayed it (processes under unusual paths are a known sign of some spyware), processes at capture, every app install and removal, per-process activity from the power log, activation and reset events, and security-relevant log entries |

The backup is an **encrypted** backup because only it carries call history and Safari history. A sysdiagnose is created **by the person at the phone** (both volume buttons and the side button together for about a second; the bundle appears after about ten minutes); ForenSight never triggers it and pulls it over USB through the crash-report service, before the backup starts. The sysdiagnose unified log is decoded only on a Mac host, because it needs `log show`; on Windows and Linux the archive is kept and hashed, not decoded. The sysdiagnose parsers were checked against one real bundle; the standalone module is not yet verified on hardware.

### Screenshot Text

People photograph a seed phrase, password or account number instead of typing it, and a screenshot is the usual way. With `--ocr-screenshots` (the **Read Text in Screenshots** checkbox; on by itself in Lab Mode; off with `--no-ocr`) the phone modules read the screenshots with the bundled tesseract and write one `Screenshot Text` row for each that held text (`file_name`, `path`, `taken_utc`, `ocr_text`, `ocr_engine`, `sha256`). On an iPhone the files are the pictures Photos marks as screenshots, decrypted from the backup into the run's scratch folder; one Photos keeps only in iCloud is not in the backup and is counted as skipped. On Android they are the pictures in DCIM/Screenshots and Pictures/Screenshots, copied with `adb pull` (nothing is written to the phone, but reading a file can update its last-accessed time). The Scan Activity Log counts screenshots found, read, held text, skipped and failed. The seed-phrase and PII checks read `ocr_text` like any other text, including a phrase that OCR broke across lines or numbered; OCR can misread a word, so a phrase that fails its checksum is shown as unvalidated. Formats the OCR tool cannot open (HEIC) count as failed.

### Phone Documents

A phone holds files a person saved on purpose: a recovery phrase in a text file, a wallet backup, a scanned ID. The `files` category (`--phone-data files`; the **Files** tick box in the GUI; on by default) reads them.

- **iPhone.** Files listed in the encrypted backup that the Files app shows under On My iPhone, with Recently Deleted marked. In Lab Mode, document formats in app `Documents` folders are read as well. Files stored only in iCloud Drive are not in a backup and are not read.
- **Android.** One read-only `find` with `stat` over `Download` and `Documents`, then `adb pull` of each file into scratch. A file the phone trashed is marked. Pulling a file can update its last-accessed time on the phone; nothing is written to the phone.
- **What is read.** The same readers as Document Text: text, Office, PDF and e-mail files; a small file with an unknown extension is read when it is text; an image is read with OCR only when OCR is on (`--ocr-screenshots`, or Lab Mode). Each row has `file_name`, `path`, `location`, `modified_utc`, `size_bytes`, `sha256`, `format` and `text_content`. A byte-identical copy is not read again; it is a row with `same_content_as`.
- **Dropped by rule and counted in the Scan Activity Log.** Empty files, `.nomedia` and `.DS_Store` markers, audio and video, pictures (when OCR is off), app state files and non-documents in app folders, and names with control characters or `..`.
- **Live caps.** 50 MB per file, 1 GB in total and 2,000 files, newest first; a file past a cap keeps a row that says "not read". Lab Mode has the 200 MB per-file limit of Document Text only.
- **What it feeds.** The text goes through the same analysis as every other artifact, so a seed phrase in a document becomes a Seed Phrases item and a keyword or regex list match becomes a hit. A document with a find keeps its copy (see Keeping files with a find).
- **Ceiling.** Times from a backup or `stat` are file times, not proof of when a person acted. The keyboard's learned words are not in an iPhone backup and Android keeps them in the keyboard app's private storage, so they are not read.

### Keeping files with a find

After analysis ForenSight keeps only the files that matter. A file matters when its row fed a Keys & Secrets item or an operator keyword or regex list hit. This runs on every scan.

| Target | What is kept | Where |
|---|---|---|
| Computer | A copy of each regular file with a find, under its original folder path | `<output>/files-with-finds/`, with `evidence-manifest.csv` |
| iPhone and Android | The scratch copy of a document or screenshot with a find; the rest are deleted | `<output>/phone/documents/`, `<output>/phone/screenshots/`, with `retained-copies-manifest.csv` |

- **Limits (computer).** 50 MB per file, 1 GB in total, files with Keys & Secrets items first. A file past a limit is listed in the Scan Activity Log as not copied.
- **Safety.** The file is opened read-only (`O_NOATIME` on Linux) and never through a link. A network share, a cloud-only placeholder, a file outside the selected volume and this scan's own output are not read.
- **Evidence.** SHA-256 is taken while copying and checked against the digest already taken in the scan when one exists; a file that changed in between is flagged in the manifest. Every row of a kept file carries `export_file` and `export_sha256`.
- **No redaction.** Every value is shown in full in `facts.json`, `case.sqlite` and the report, and kept copies are the original files. Handle `files-with-finds/` and `phone/documents/` as evidence.
- **Containers.** A find inside an archive or document container keeps the container file, since that is the file on disk.
- **Disclosed.** The Scan Activity Log states how many files were copied, their size, how many were not copied and why, and, on a computer, that reading a file to copy it can update its last-access time on macOS and Windows. For phones it states how many copies were kept and how many were deleted after reading (deleted, not overwritten).

### Indicator matching

Phone data is matched against indicator lists on the tool medium (`sidecar/mobile/indicators`: Amnesty `mvt-indicators` STIX2 bundles and Echap `stalkerware-indicators`; operator-supplied, never fetched, SHA-256 disclosed). A match is `Phone Indicator Match`, a matching app name is `Known Stalkerware Package`, and a heuristic is `Phone Indicator Heuristic`. The result wording is **"no known indicators found"**, never "not compromised": a match is evidence of a match to a list, not proof of compromise. A watchlist of phone numbers, UPI payment IDs and IMEI numbers produces `Phone Watchlist Hit`.

### Verification and ceilings

- iPhone: verified on one iPhone 15 Pro (iOS 26.3.1). Android: verified on one Samsung Galaxy M21 (Android 12). Other models, makers and versions may return partial or empty results, and a scan says so. iPhone iMessage rows have not been checked against a real phone.
- Backups of large phones take tens of minutes over USB 2.
- Android reaches the same data as a full-file-system image only where a provider, `dumpsys`, `pm`, `logcat` or `bugreport` exposes it. Gmail, Chrome, Maps, WhatsApp (`bugle_db`), vendor galleries, keyboard dictionaries (and so the keyboard's learned words) and `locksettings.db` are app-private and need root or a lab image.
- iPhone data that exists only in a full file system (`knowledgeC.db`, `routined`, data usage, Mail, keyboard lexicon) is not reachable at triage.

### Coverage against the SANS FOR585 reference

The SANS FOR585 poster *The Most Relevant Evidence per Gigabyte* (v3.1, 2020, iOS 13 and Android 10 era) is the planning reference for phone coverage. Paths drift between versions, so each row was checked in a real backup or device before it was built. Its iOS columns map to the two routes above (Backup and Sysdiagnose); its Android table lists full-file-system paths, which triage reaches through other doors. The poster is a path-and-field reference only: iLEAPP and ALEAPP (Brignoni) are used to check artifact paths, MVT (Amnesty, restrictive licence) is the reference for the backup and bugreport checks, and none of their code is copied.

| Evidence | Route | Status |
|---|---|---|
| iPhone `sms.db`, `CallHistory.storedata`, `AddressBook.sqlitedb`, Safari history, accounts, contact interactions, notes, configuration profiles, Photos | Backup | Built |
| iPhone Wi-Fi known networks | Backup | Built |
| iPhone SIM identity (`com.apple.commcenter.plist`, `CellularUsage.db`) | Backup | Candidate: ICCID, phone number, every SIM used |
| iPhone `TCC.db` | Backup | Candidate: which apps were granted camera, microphone, location or contacts (a strong stalkerware signal) |
| iPhone `com.apple.MobileBackup.plist`, `purplebuddy.plist` | Backup | Candidate: restore and setup history ("recently wiped or restored") |
| iPhone paired Bluetooth devices, `DeviceRegistry` (paired Apple Watch) | Backup | Candidate |
| iPhone Safari bookmarks, downloads and cookies; Voice Memos metadata; Maps history | Backup | Candidate |
| iPhone `mobile_installation.log`, power log, container-manager logs, `shutdown.log`, process list | Sysdiagnose | Built |
| Android SMS, MMS, call log, contacts, calendar | Collector app providers | Built |
| Android accounts, installed apps, app usage, device properties | `dumpsys account`, `pm`, `dumpsys usagestats`, `getprop` | Built |
| Android permission use (`appops`), crashes and ANRs (tombstones, dropbox), trusted ADB keys | `bugreport` | Built |
| Android Wi-Fi networks | `dumpsys wifi` | Built (some makers hide entries) |
| Android SIM and telephony, battery statistics, notification history, recent tasks | `dumpsys` | Candidate |
| Android `device_policies.xml` (device owner) | `dumpsys device_policy` | Built; not verified on hardware |

Lessons from the poster that stay in force: WAL and journal files carry the newest rows; Apple timestamps are seconds since 2001-01-01 (`+978307200`) while Chrome's are microseconds since 1601 (the converters handle both); column names drift between iOS versions (`ZACCOUNT7` against `ZACCOUNT2`), so optional columns are guarded and schemas are declared.

## 10.10 Analysers

Analysers read artifacts the collectors already placed in the store, plus local sidecar files. They never touch the target and never touch the network, and they are the only code that assigns a severity (see [11 — Findings and severity](11-findings-and-severity.md)). They run after every collector, in the order registered in `ModuleRegistration.cs`.

### Keyword Matches — `analyzers.keywordhash`

> Gateway Review #4 · `docs/decisions/keyword-hash.md` · OS-agnostic

#### Sub-modules

| Sub-artifact | Severity |
|---|---|
| `Keyword Hit`, `Regex Hit` | From the operator list's own severity, stepped down by confidence (11.6) |
| `PII Hit` | From confidence and the sensitivity of the kind of value (11.3 to 11.5) |
| `Hash Match` | Per-set default (High unless the filename overrides it) |
| `Hash Match (Conflict)` | High: the same file is on a known-bad and a known-good set |
| `Crypto Address Watchlist Hit` | High: an address on the supplied list was found |
| `YARA Hit` | High — **Lab only** |
| `YARA Scan Result` | Coverage record of the YARA tier |

On a phone scan the same analyser also produces `Phone Indicator Match`, `Phone Indicator Heuristic`, `Known Stalkerware Package` and `Phone Watchlist Hit` (10.9).

#### In plain language

Everything collected gets read for things that matter: names and terms from the investigator's own
word lists, personal data like emails and phone numbers, and files whose fingerprint is already
known to be bad.

#### Technically

**Zero target access by construction.** Its only inputs are facts already in the ephemeral store and
local sidecar files on the tool's own media. It never touches the target and never touches the
network. This is what lets scoring be re-run and audited without re-touching evidence.

#### Logic and algorithm

For every fact, for every non-empty string field:

**1. Keyword lists** — `<sidecar>/keywords/*.txt`, one term per line. `name.substr.txt` loads in
substring mode; every other `*.txt` is whole-word. Terms compile into **one alternation regex per
list**, so a 5,000-word list costs one pass, not 5,000.

**2. Regex lists** — `<sidecar>/keywords-regex/*.txt`. Compiled **individually**, because user
patterns may carry capture groups or backreferences that do not compose safely under alternation.
Every pattern carries a hard match timeout; a timeout degrades that one pattern to "no match".

> **Provisioning trap, learned the hard way.** Regex lists compile with `RegexOptions.IgnoreCase`
> **forced**. A pattern like `\b[A-Z]{6}[A-Z0-9]{2}\b`, intended to match a SWIFT/BIC code, therefore
> matches *every eight-letter word*. On a real scan of this machine that single pattern produced
> **39,225 findings** — "Messages", "metadata", "Contents". Wrap case-sensitive patterns in
> `(?-i:…)`. The corrected list produces 56.

**3. Built-in PII engine** — two-step, and the two steps are what make it usable. Stage 1 matches the shape; Stage 2 validates it. A passed check raises the hit's confidence, and the severity then follows from confidence and from how sensitive the kind of value is (11.3 to 11.5); no checksum maps straight to a tier. The engine covers email, phone, UPI ID, payment card, Bitcoin, Ethereum, Aadhaar, PAN, IFSC, bank account, IBAN, SWIFT, CVV, passport, payment links and keys, Solana, Tron, Monero, seed phrases, private keys, cloud and API keys, database credentials, JWT, US SSN, UK NINO, IP and MAC addresses, social and Telegram handles, IMEI, ICCID, onion addresses, GPS coordinates and GSTIN, EIN, VAT and TIN identifiers. The per-kind checks are in 11.3. The original detectors:

| Kind | Stage 1 (shape) | Stage 2 (validation) |
|---|---|---|
| Email | RFC-ish pattern; matches ending in a file extension are dropped | Real top-level domain; placeholder and vendor addresses are vetoed |
| Phone | See below | Calling code, length and number plan |
| UPI ID | `handle@psp` where the PSP handle is one NPCI actually assigned | Handle assigned by NPCI |
| Credit card | Shape **plus a real issuer prefix at a length that issuer uses** | **Luhn** |
| Bitcoin | Base58Check `[13]…` or bech32 `bc1…` | **Base58Check / bech32** |
| Ethereum | `0x` + 40 hex | **EIP-55** mixed-case |

**The phone rule**, which carries the most false-positive risk of any pattern in the tool:

- Written **internationally** (leading `+`): **8–15 digits**, groups of 2–5. The `+` is the writer
  declaring E.164 form, which is what safely admits Norway, Denmark, Hong Kong and Iceland — the
  countries whose national numbers are genuinely shorter than ten digits.
- Written **bare**: **exactly 10 or 11 digits**. Eleven admits one leading trunk digit (the NANP
  long-distance `1`, the European trunk `0`).
- Written **unseparated**: exactly 10 digits **beginning 2–9**. That leading-digit rule is what
  separates real numbers from Unix epoch-seconds timestamps, which are also 10 digits and **all
  begin with 1** for every date between 2001 and 2033.
- Rejected regardless: IPv4-shaped runs, dotted version/build numbers, all-same-digit filler.

**Field gating** is the second, independent layer. Some fields never contain a human-typed phone or
card, whatever the value looks like: network addresses, URLs, command lines, paths, digests,
hardware identifiers — and **any field name ending `_bytes`, `_size`, `_count`, `_offset`, `_port`,
`_ms`, `_url`, `_uri`, `_path`, `_hash` or `_digest`. The suffix rule exists because the exact-name
list could not keep up: a real scan surfaced five different byte counters, each reporting
`8589934592` — eight gibibytes — as a telephone number. `_id` is deliberately **excluded**, because
`caller_id` really is a phone number.

**4. Hash matching** — `<sidecar>/hashsets/known-good/` and `known-bad/`. The folder decides the
kind; no manifest format to invent. Severity comes from a filename suffix (`name.high.txt`).
Known-good is checked **before** known-bad, and **both algorithms are evaluated**, so a SHA-256
known-bad can never silently override an MD5 known-good — a conflict surfaces as a finding.

> **Format trap:** the loader reads one hash per line, optionally `hash,size`. It splits on a comma.
> A line written `<hash>␣␣<filename>` parses as **nothing** — the whole line fails the hex check and
> the entry is dropped silently. A hashset that "does not work" is usually this.

**5. YARA** — Lab only; see the Lab Mode tier below.

#### Data flow

```
ephemeral store (every fact)
   ├→ keyword lists  ─┐
   ├→ regex lists    ─┤
   ├→ PII engine     ─┼→ Finding Facts (with Severity) → back into the store
   └→ hash matcher   ─┘
sidecar (tool media, never the target, never the network)
```

#### Works with

**Everything.** It is the one module that reads every other module's output. Its yield is therefore
a direct function of what was collected: with Lab Mode content extraction adding document text, the finding count rises several-fold on the same corpus (see the measured example in 10.11).

#### Lab Mode tier — YARA

Sub-artifacts: `YARA Hit` (severity **High**) and `YARA Scan Result`.

**In plain language**

Hash matching finds files you have seen before, byte for byte. YARA finds files that *look like*
something you have seen — a family of malware, a document with a particular structure, a tool with a
recognisable string. It catches the variant that hashing misses.

**Logic and algorithm**

**Runs only on residue** — candidates that were neither known-good-suppressed nor known-bad-matched.
The gateway's rule is *"hash-first, YARA-last, never the bottleneck"*: hashing is an index lookup,
YARA is a full content scan, and running YARA first would make it the cost of every scan.

Candidates are further bounded by:

- **Extension** — `.exe .dll .so .dylib .scr .bat .cmd .ps1 .sh .py .js .vbs .jar .zip .7z .rar
  .doc .docx .xls .xlsx .pdf .rtf`
- **Size** — ≤ 64 MB

Invocation is the bundled per-OS **yara-x** CLI through an argument array — never a shell string.
The runner compiles the rules **once** to a `.yarc`, then invokes `yr` per file, because yara-x's
CLI takes exactly one target path (batching argv would be wrong).

**Output is parsed as NDJSON, not yara's default text lines.** This is not a preference: the text
format is genuinely ambiguous and cannot be parsed correctly at all. Rule metadata is echoed raw and
unescaped inside brackets, so a `]` in any metadata value ends the bracket group early and a comma in
a description splits a field. Verified against yara-x 1.19.0.

**Provisioning — the two things that silently disable this tier**

| Requirement | Path | Note |
|---|---|---|
| Binary | `<sidecar>/yara/` | `yr`, `yara`, or `yara-macOS-arm64` / `yara-linux-aarch64` / `yr.exe` |
| Rules | `<sidecar>/yara-rules/rules.yar` | **The filename must be exactly `rules.yar`.** A rules file under any other name is not found. |

Absent binary or rules is a **normal, expected, logged skip** — the log states how many
candidates *would* have been scanned. It is never a throw and never a silent no-op.

*Verified on the sample corpus: with yara-x 1.19.0 and the yara-forge core rule set provisioned as
`rules.yar`, four EICAR test files were flagged by rule `TRELLIX_ARC_Malw_Eicar`. Two more did not
fire, correctly: a `.txt` is not in the candidate extension set, and the EICAR string inside a
deflated ZIP is not present in the container's bytes, which is what yara-x scans.*

### Encryption Risk — `analyzers.encryption`

A deterministic **state → severity lookup** over the neutral facts `crossplatform.encryption` and
the File Category file-triage emit. Collectors never score; this maps.

| Neutral fact | Severity |
|---|---|
| Active FDE (`fde_active` / `fde_signature`), or a running encryptor process | **Critical-FDE** |
| EFS-encrypted file, or an archive with the encryption bit set | High |
| Entropy-heuristic container | Medium, labelled verbatim *"Potential Encrypted Container (heuristic — not confirmable)"* |

That verbatim label is a deliberate honesty constraint. Promoting it to High needs a chi-squared
discriminator, which is a Lab-mode ceiling not yet implemented — so the label says what the finding
is worth rather than overstating it.

### Threat Signals — `analyzers.liveioc`

Runs entirely over facts `crossplatform.liveioc` already collected. Reuses the Gateway #4
hash-matching engine against the **same** `hashsets/` folders as the file engine, plus an `ioc/`
sidecar for C2 IPs, domains and filename patterns, plus the encryptor-process dictionary.

| Condition | Severity |
|---|---|
| Known-bad process image hash **currently running**, or an **ESTABLISHED** socket to a known-bad endpoint | **Critical-IoC** |
| The same indicator matched dormant / on-disk only | High |
| `Binary Integrity Heuristic` — header/extension/location mismatch | Medium–High |
| `Persistence Path Evasion` — an automatic start-up entry that launches a program from a temporary or shared folder | Rated by the analyser |
| `Suspicious Command Behaviour` — a start-up entry or running program whose command line matches known attack techniques | Rated by the analyser |
| `Duplicate MAC Address` — one hardware address seen on more than one IP address in the ARP cache | Rated by the analyser |

The live-vs-dormant distinction is the whole point: a known-bad file sitting on disk is a lead; the
same file executing with an open connection is an incident.

### Artifact Risk — `analyzers.osartifacts`

Rates artifacts that the collectors report neutrally, mainly on macOS. It produces three artifact types:

| Artifact type | What it rates | Severity |
|---|---|---|
| `Privacy Grant Risk` | A `Privacy Grants (TCC)` entry. Grants that reach the whole machine (Full Disk Access, Accessibility, Screen Recording, Input Monitoring, input synthesis, Developer Tool, system administration files, Endpoint Security, Apple Events) set the ceiling | High when such a grant is held by a command interpreter or a loose binary; Medium for a third-party application; Low for an Apple application. Grants that reach user data but not the whole machine score one tier lower |
| `Executable Download` | A download of a program, installer or script, from `Download Provenance (Quarantine)` | Medium |
| `Unusual-Hours Activity` | Application use outside this machine's usual quiet-hours baseline | Medium |

### Carved Names — `analyzers.carvedname`

Gives a carved body back its filename. A carved file has no name; a deleted `$MFT` record knows the name and the cluster runs. The analyser matches each `Recovered …` row to a deleted record only when four tests all hold, and leaves the carve unnamed otherwise (`Carved File Naming` records the outcome): the carve offset falls inside one of the record's data runs; it is exactly the first byte of a run; the carved length fits what the record allocated; and exactly one deleted record covers that offset. The cluster size is derived from the data (`allocated_bytes` divided by the total run clusters), never assumed, and records that disagree are refused rather than averaged. The tests exist because an `$MFT` slot is reused, and a sequence-blind resolver once produced 1,005 confidently wrong paths on one sweep. It runs as an analyser because the deleted records it needs are stamped system activity and removed after this stage, so it is the only layer that can still see them. NTFS only: ext4 and APFS carve rows have no block extents to match.

### Correlation: concealment signals — `COR-POSTURE-01` and Off-host Evidence

> Decision record · `docs/decisions/correlation-engine.md` §4c (supersedes `docs/decisions/machine-posture.md`) · part of the correlation engine, not a separate analyser

#### In plain language

One finding that reads the concealment signals of the whole machine together. Each sub-module answers
a narrow question, and each answer is individually unremarkable: plenty of people run a VPN, plenty
run Tor. Six of them together is a lead worth reading as one.

#### Logic and algorithm

1. Scan the facts for weighted signals (Tor with bridges, a wiper set to overwrite free space, a
   recorded container on absent or remote media, a torrent uploaded in excess of what was taken in,
   multiple VPN profiles, a wallet, a watchlisted address). The weights are the retired analyser's.
2. **De-duplicate** so one artifact cannot score twice through a weak and a strong form:
   Tor-with-bridges supersedes Tor-present.
3. Sum the weights. The finding is **Medium**. It is **High** only when the sum is 9 or more AND a
   contributing record is already High. It is never Critical.
4. List every contributing signal as a step with its source record, so the finding can be checked
   against the underlying facts.
5. Carry `posture_score`, `posture_signals` and `not_examined` (the modules whose absence left a
   signal family unexamined: `crossplatform.filecategory`, `crossplatform.encryption`). The rule
   appears in Correlation Coverage as evaluated, no match, or not evaluable.

#### The calibration that matters

**Off-host evidence is listed but never scored.** A VM whose files are not on this host, a container
on absent media, and cloud-only content each become one `Off-host Evidence` fact (`item_kind` is `vm`,
`container` or `cloud`). They mean *"the evidence is elsewhere, go and get it"*, not *"this person is
concealing something"*. An early build scored them and rated an ordinary developer Mac "ELEVATED
POSTURE" off nothing but iCloud and a VMware entry.

#### Honesty constraints

- The weighted count is **not a probability and not a measure of guilt**.
- **A low score is never evidence of innocence.** A module that did not run contributes nothing, and
  `not_examined` says so.
- When no signal exists, no finding is emitted.
- Severity ceiling is **High**. The Critical tiers mean FDE / live-IoC specifically.
- The playbooks-off switch turns `COR-POSTURE-01` off with the other built-in rules; Off-host Evidence
  facts stay.

#### Works with

Every collector and analyser: it runs inside the correlation stage, after all of them, so it sees the
collector facts and the analysers' own findings. The watchlist signal reads the sidecar address list
itself and also matches the analyser's watchlist-hit fact.

### Correlation engine, in brief

The correlation engine runs after every collector and analyser. It joins artifacts that name the same file, account, device or address into Correlated Findings made of numbered steps, using built-in rules plus any HQ rule packs under `sidecar/correlation/` (7.9). Every artifact type a module emits is either projected in `CorrelationTable.cs` (the act it records, its time, its join keys) or listed there as not an act, with a reason. It also produces `Activity Day`, the Triage Assessment (`Triage Verdict`) and `Correlation Coverage`. How a correlated finding is rated is in 11.2; its data shapes are in [12 — Data formats](12-data-formats.md).

## 10.11 Cross-cutting passes and how modules combine

### Hash Collected Files — every module (opt-in)

Off by default. Enabled by `--hash-collected` or the Case-screen switch "Hash Collected Files (MD5 + SHA-256)". It works the same in Live Triage and Lab Mode (in Lab Mode it also covers the Lab-tier artifact types that `FactFilePaths` resolves, its stage time is added to the scan total, and `--hash-all` does not lift its 500 MB limit), and it is not a module: it is a stage of the scan that runs after every module and the exclusion of system activity. A phone scan never runs it. It is separate from `--hash-all` (Lab Mode, CLI only), which widens the malware hashing sweep; the two do not depend on each other.

#### In plain language

The artifacts a scan collects name files: a download target, a program that ran, a shortcut target, a wallet, a document. This pass opens each of those files once, records its MD5 and SHA-256 on the artifact, and also hashes each file a module parsed its artifacts from (a log, a database), listing it once under `Artifact Store`. Digests are matched against any known-bad hashset already loaded. An investigator can then cite a digest for every file the report points at, not only for the files a malware or document module chose to read.

#### Logic and algorithm

1. **Resolve.** `FactFilePaths` names, for every artifact type, the field that holds the file (`target_path`, `path`, `image`, `source_path`, `content_pointer` and so on), or lists the type under `NoLiveFile` with a reason. A path is accepted only when it is one local, fully qualified path: joined lists, URIs (other than a `file://` link, which is decoded), device and network forms, `/proc`, `/sys`, `/dev`, and paths with environment variables are refused. Volume-relative NTFS paths are joined to the selected drive, and FSEvents paths must stay under their own volume. Records of a deleted object name no file.
2. **Reuse.** An artifact that already carries its own MD5 and SHA-256 (File Hash, Binary Integrity, Document Content, carves and so on) is not read again; other artifacts naming the same path take that digest and the status `Hashed earlier in this scan`.
3. **Probe.** Each distinct path is checked in parallel: this scan's own output, the tool medium, the sidecar folder and snapshot mounts are skipped; network paths and paths outside the selected volume are skipped. On macOS and Linux `lstat` decides: a symbolic link, folder or special file is skipped, a macOS dataless file is a cloud-only placeholder, and a file over 500 MB is skipped before it is opened. On Windows the file attributes decide: reparse points, offline and recall files, devices and reserved device names.
4. **One read per file.** Paths with the same device and inode (a firmlinked `/Users/x` and `/System/Volumes/Data/Users/x`) share one read; on Windows paths compare case-insensitively. Files are read in device and inode order (path order on Windows), one MD5 and one SHA-256 over a single pass, in 80 KB chunks, by `--workers` threads. The file is opened without following a link, and its type is checked on the open handle.
5. **Changed-while-read check.** Size, modification time and change time are taken before and after the read. If any differ, or the byte count differs from the size, the digest is discarded and the status is `Not hashed — changed while being read`.
6. **Stall watchdog.** A read with no progress for 15 seconds is marked stalled, its thread is abandoned and replaced, and a device with two stalls is skipped. If more threads are abandoned than there are workers, the pass stops and the rest are marked `the pass stopped before this file`. The abandoned threads remain until the process exits, and the Scan Activity Log says so.
7. **Stamp and match.** Artifacts are copied with `file_md5`, `file_sha256`, `file_hashed_path`, `file_hashed_size_bytes`, `file_hashed_utc` and `file_hash_status` (see [12 — Data formats](12-data-formats.md)). New digests are matched against the loaded known-bad sets and each match becomes a `Hash Match` finding with `named_by_count` and `found_by`.

#### Per-OS behaviour

| OS | Read | Access time |
|---|---|---|
| **Linux** | `open` with `O_NOATIME`, `O_NONBLOCK` and `O_CLOEXEC`, no link followed | The access time is not updated. When the process neither owns the file nor holds `CAP_FOWNER` the kernel refuses `O_NOATIME`; the file is then opened normally and the count of such files is stated in the Scan Activity Log |
| **macOS** | Normal read-only open, no link followed; dataless files are skipped | No equivalent of `O_NOATIME`: a read can move the access time. Modification and change times do not move |
| **Windows** | Read-only open sharing read, write and delete; reparse points refused | The access time may move, depending on the volume's last-access setting. Modification and change times do not move |

On every OS the Scan Activity Log records the files read, bytes, speed and workers; the files not read by reason; the artifacts stamped per artifact type; the access-time posture; the matching line; and the number of artifacts excluded as system activity, which were never hashed. The search index (`index.db`) is built before this pass and carries no file digests. Stage time is recorded, and the scan end time includes the hashing.

#### Disclosed ceilings

- A record that names two files stamps the first acceptable one only (a shortcut stamps its target, not its folder).
- Artifact types whose objects are folders or application bundles, command lines or registry values, deleted objects, this scan's own output, paths inside containers, URLs, system metrics and phone data are `NoLiveFile`; their artifact stores are still hashed. The Quarantine download-source type (`Download Provenance (Quarantine)`) and `Downloads Without Source URL` are `NoLiveFile` because their path field has not been verified on a real host; the `NoLiveFile` entries are a back-fill item.
- Files over 500 MB, cloud-only placeholders, files on network shares or other volumes, and files that changed during the read have no digest. A file without a digest has not been checked and is not recorded as a non-match.
- Digests are the state of the file at the moment of the read. A live file that changes afterwards hashes differently.
- Findings from this pass are not correlated with other artifacts.

### `--hash-all` (Lab Mode only)

Two effects, both opt-in:

1. **Widens the sweep from the high-value directories to every readable file, at full depth, on the
   fixed volume(s)** — stock system directories included, deliberately. This pipeline applies no
   path exclusions and shares nothing with the system-noise pipeline: `\Windows\System32` and the
   servicing store are the single most common place a real attacker plants a binary *because* they
   blend into noise. Only pseudo-filesystems, volume re-entry points and this scan's own output
   folder are skipped, none of which are files on the target.
2. Hands that sweep to **size-less** known-bad sets. A size-less list (a plain hash-per-line export)
   cannot prefilter on size, so every candidate handed to it is opened (see "Hashing scope" under File Types, 10.5). A **sized** set already receives
   the high-value sweep in Live Triage at no read cost, because it rejects non-candidates from
   directory metadata alone.

**The 500 MB per-file cap still applies**, on this run as on every other. `--hash-all` widens *where*
we look, never how big one file may be — an uncapped whole-volume pass would spend hours streaming
VM disk images, pagefiles and hibernation files whose hash answers no triage question. Anything
larger is named individually in the Scan Activity Log as not read and therefore not matched.

Files still reach a hash only after Stages 1–2 of the malware pipeline: a file whose extension claims a flat, non-container
format **and** whose 32-byte header confirms it is skipped without being hashed, and the count is
disclosed. Nothing executable, no archive/Office/PDF/LNK container and no `.tmp` is ever eligible for
that skip.

#### `--hash-scope` — narrowing the sweep

Repeatable. Narrows the widened sweep to the named root(s) — a mounted volume **or** any directory:

```bash
triage scan -m crossplatform.filecategory --lab --hash-all \
  --hash-scope /Users --hash-scope /Applications \
  --target / --output ./report --case-number 2026-CF-0042 --license ./license.forensight
```

Omit it and every fixed volume is swept. This is a **cost control, never a relevance filter**: a root
left out is simply not examined. Every omitted fixed volume is named in the Scan Activity Log, in those
words, so a scoped run's silence about a volume is never read as a clean result.

When the sweep is withheld, the Scan Activity Log names how many candidates were held back, why, and that
a non-match for them is **not** a clearance.

### Extension/content mismatch

Stage 2 produces a second result for free: a file whose name claims a flat format but whose header is
an executable or a container (`holiday.jpg` opening with `MZ`). Every tier-1 tool reports this —
X-Ways calls it file-type verification. It is a decoded **fact** about the artifact, carried as a
`Risk Indicator` on the file's own row, never a score; severity stays with the analysers.

### How modules combine

Findings that require more than one module are where the tool earns its keep.

#### Database acquisition + YARA + hashing — the shared file pipeline

```
crossplatform.filecategory  walks catalog locations, matches a file by name/path
        │
        ├─ is a known-bad hashset present on the sidecar?
        │     no  → no hashing at all (nothing to compare against)
        │     yes → promote to a full-content read → MD5 + SHA-256 → "File Hash" Fact
        │
        ▼
analyzers.keywordhash
        ├─ hash ∈ known-good  → SUPPRESS (no finding, counted)
        ├─ hash ∈ known-bad   → "Hash Match", severity from the set
        └─ neither → RESIDUE
                 └─ extension ∈ {exe,dll,ps1,js,doc,pdf,zip,…} and size ≤ 64 MB?
                        └─ Lab Mode → YARA scan → "YARA Hit" (High)
```

Three things are worth drawing out:

1. **Hash-first, YARA-last.** YARA runs only on what the hash tiers could not resolve. Hashing is
   O(1) per file against an index; YARA is a full content scan. Running YARA first would make it the
   bottleneck on every scan.
2. **Known-good suppression happens before known-bad.** A file on both lists surfaces as an explicit
   conflict finding rather than being silently resolved either way.
3. **The tier switches itself off cleanly.** No YARA binary or rules on the sidecar → the tier logs
   how many candidates it *would* have scanned and skips. Not an error, not a silent no-op.

*Verified on the sample corpus: 6 of 6 planted hashes matched, and the EICAR test string was caught
by the real `TRELLIX_ARC_Malw_Eicar` rule from the yara-forge set.*

#### File Category + Encryption triage — one walk, two consumers

The encryption file-triage stage does **not** do its own filesystem walk. It receives File
Category's matched-file list and its unclassified residue list, and samples only what passes the
size gate. One traversal, two sets of findings, one `atime` posture to disclose.

#### Collector → analyser for every severity

No collector anywhere sets a severity. `crossplatform.encryption` reports *"FileVault is on"*;
`analyzers.encryption` decides that is Critical. This is what makes the scoring rules auditable as a
separate artifact from the evidence — you can change the severity map and re-run without re-touching
the disk.

#### Browser + PII — and why the denylist exists

Browser history is the richest PII source and the richest noise source simultaneously. The same URLs
that carry a real email address also carry video IDs, timestamps and tracking tokens that are
digit-runs of exactly phone-number length. The field-name gate is what makes this module pair usable
rather than a source of tens of thousands of phantom findings.

```
crossplatform.contentextraction      walks --target, parses/OCRs bodies
        │                            → Fact { text_content: "…9876543210… hawala …" }
        ▼
analyzers.keywordhash                iterates every string field of every fact
        ├─ PII engine  → "PII Hit"      (phone, email, UPI, card, BTC, ETH)
        ├─ keyword list→ "Keyword Hit"
        └─ regex list  → "Regex Hit"
        │
        ▼
ContentIndexExporter                 → encrypted content-index.fts.db
```

**This is why content extraction has zero analyser changes.** The analyser was already iterating
every string field of every fact. Adding a module that produces a `text_content` field made document
*contents* searchable without touching a line of analyser code. That is the payoff of the strict
collector/analyser split.

#### The file pipeline in Lab Mode

The shared file pipeline above gains wallet deep parsing in both Live Triage and Lab Mode (`Wallet Contents`, whose Bitcoin and Ethereum addresses become PII findings with checksum validation), and YARA on the residue in Lab Mode.

#### Deleted-file recovery + carving

```
crossplatform.deletedfiles   →  $MFT record: name, MACB times, DATA-RUN CLUSTER LIST
                                      │
                                      └──→ crossplatform.carving extracts what those clusters hold
```

Metadata tier and body tier. Either alone is half an answer: recovery gives you a name with no
content, carving gives you content with no name. Together they give you a file.

### Measured example: the same corpus in Live and Lab

Both scans ran against `~/Desktop/ForenSight-Test-Corpus` on this macOS host, with Full Disk Access
granted and **without** root.

| | Live Triage | Lab Mode |
|---|---|---|
| Facts | 42,592 | 43,251 |
| Findings | 78 | **483** |
| `Document Content` | 0 | 150 |
| File Category facts | 6 | 138 |
| `PII Hit` | 64 | **320** |
| `Keyword Hit` | 0 | 90 |
| `Regex Hit` | 6 | 56 |
| `Hash Match` | 0 | 6 |
| `YARA Hit` | 0 | 4 |

The shape of that difference is the whole argument for Lab Mode: the **fact** count barely moves,
while the **finding** count goes up 6×. Lab Mode does not find many more artifacts — it reads deeper
into the ones Live Triage already found.

**What these sample reports do not contain, and why**

Stated explicitly rather than left as an inference:

- **No FSEvents.** `/System/Volumes/Data/.fseventsd` is `root:wheel` mode `700`; the scans ran
  unelevated. `macos.artifacts.lab` returned empty and disclosed the reason per volume.
- **No carved files.** `--target` was a directory, not a raw surface. Carving requires
  `--target <image|device|file>`; the corpus ships `unallocated-surface.raw` and a
  `_GROUND-TRUTH.json` listing every embedded object's offset, length and SHA-256 for that test.
- **No Windows or Linux artifacts.** The host is macOS. Those modules are runtime-gated and returned
  empty cleanly, which is the correct behaviour on the wrong platform.
