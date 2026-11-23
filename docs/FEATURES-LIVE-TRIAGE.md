# ForenSight — Live Triage feature reference

**Live Triage is the default mode.** It is what an investigator runs standing at a seized machine,
on-scene, with minutes rather than hours. Everything in this document runs without `--lab`.

For the heavy analysis tier, see [FEATURES-LAB-MODE.md](FEATURES-LAB-MODE.md).

---

## Table of contents

- [How to read this document](#how-to-read-this-document)
- [The shape of a scan](#the-shape-of-a-scan)
- [What "Live Triage" actually means](#what-live-triage-actually-means)
- **Collectors**
  - [1. OS Artifacts — `crossplatform.osmetrics`](#1-os-artifacts--crossplatformosmetrics)
  - [2. Browser Data — `crossplatform.browser`](#2-browser-data--crossplatformbrowser)
  - [3. File Types — `crossplatform.filecategory`](#3-file-types--crossplatformfilecategory)
  - [4. Encryption — `crossplatform.encryption`](#4-encryption--crossplatformencryption)
  - [5. Live System — `crossplatform.liveioc`](#5-live-system--crossplatformliveioc)
  - [6. Live Memory — `crossplatform.ramacquisition`](#6-live-memory--crossplatformramacquisition)
  - [7. Deleted Files — `crossplatform.deletedfiles`](#7-deleted-files--crossplatformdeletedfiles)
  - [8. Windows Live — `windows.artifacts`](#8-windows-live--windowsartifacts)
  - [9. Event Logs — `windows.eventlogs`](#9-event-logs--windowseventlogs)
  - [10. macOS Live — `macos.artifacts`](#10-macos-live--macosartifacts)
  - [11. Linux Live — `linux.artifacts`](#11-linux-live--linuxartifacts)
- **Analyzers**
  - [12. Keyword Hits — `analyzers.keywordhash`](#12-keyword-hits--analyzerskeywordhash)
  - [13. Encryption severity — `analyzers.encryption`](#13-encryption-severity--analyzersencryption)
  - [14. Live IoC severity — `analyzers.liveioc`](#14-live-ioc-severity--analyzersliveioc)
- [Hash Collected Files — every module (opt-in)](#hash-collected-files--every-module-opt-in)
- [How modules combine](#how-modules-combine)
- [What Live Triage deliberately does not do](#what-live-triage-deliberately-does-not-do)

---

## How to read this document

Every module is described in the same six parts:

| Heading | What it answers |
|---|---|
| **In plain language** | What this finds, explained to someone who is not an engineer |
| **Technically** | What it actually reads, in the artefact's own vocabulary |
| **Logic and algorithm** | The decision procedure — how raw bytes become a fact |
| **Data flow** | Where the bytes come from and where they go |
| **Per-OS behaviour** | Cross-platform first, then Windows / macOS / Linux specifics |
| **Works with** | Which other modules consume or feed this one |

A **module** is one registry entry — one checkbox in the GUI, one `-m` id on the CLI. A
**sub-module** (called a *sub-artifact* in the code and the report) is one named evidence type
inside it, e.g. `USB Device History` inside `crossplatform.osmetrics`. The report's navigation is
built from these names automatically, so what you read here is exactly what you see in the report.

---

## The shape of a scan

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

**The one-way rule.** Data moves left to right and never back. A collector cannot ask an analyzer
anything, and an analyzer cannot touch the target. This is not stylistic — it is what lets the tool
state, and a court accept, that the scoring logic never influenced what was collected.

**The case folder.** Everything a run writes lands in `<--output>/<case-number>/`. Re-running the
same case number nests the new run under a `run-<UTC-timestamp>` sub-folder instead of overwriting,
so a completed exhibit is never destroyed by a repeat scan.

---

## What "Live Triage" actually means

Live Triage is defined by what it **refuses to do**, not by a time limit:

- **No file-body reads outside a bounded sample.** Content extraction, OCR and deep document
  parsing are Lab-only. Live Triage reads metadata, headers and first blocks.
- **No deep recovery.** Carving unallocated space, deleted-SQLite-record recovery and full `$MFT`
  super-timelines are Lab-only.
- **Row caps on every database query.** A browser history with 400,000 rows returns the cap, not
  all of it, and the cap is disclosed. Live Triage is a lead-generation pass, not a reconstruction.
- **Targeted enumeration, never a crawl.** Every collector goes straight to known artefact
  locations. Nothing walks a whole disk.

The consequence worth understanding: **`--target` is not a folder to scan.** Most Live Triage
modules ignore it entirely and read fixed OS locations instead, because that is where the evidence
lives. `--target` identifies the volume/scope; it is not a search root.

---

## 1. OS Artifacts — `crossplatform.osmetrics`

> Gateway Review #1 · `docs/gateways/os-artifacts-metrics.md` · every OS

### Sub-modules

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

### In plain language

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
- **Linux** keeps no equivalent either. This sub-artifact is what is attached **right now**;
  historical attachments live in the kernel log, collected by `linux.artifacts`.

This section reports **external media only**. On macOS that means installers are excluded: mounting a
downloaded `.dmg` creates a `/Volumes/…` entry that is indistinguishable from a USB drive by name.
The bookmark that Finder stores says which is which — a volume served by a disk image carries an
extra resource level naming the image file, and a volume on physical media does not. Volumes sitting
on the machine's own internal disk are excluded the same way, by cross-checking the live storage map.
On a real dev Mac this took the section from 113 rows to 8. Every suppressed entry is counted in the
footprint log; nothing is skipped unread.

`Installed Applications` applies the same discipline. macOS reports only bundles under
`/Applications`, a user's `~/Applications` or a download folder — `/System`, `/Library`, `/usr` and
`/private` hold CoreServices helpers, framework-embedded agents and uninstaller stubs, which are
plumbing, not installed software (427 bundles → 73 on the dev host). Windows suppresses Uninstall
keys flagged `SystemComponent`, typed as an update/hotfix, or owned by a parent product. Both are
**reporting** filters with a counted footprint entry, never a collection limit.

### Technically

One registry-visible parent module fanning out to three per-OS sub-collectors. The registry, CLI and
GUI only ever see the single id `crossplatform.osmetrics`; the OS routing is internal.

### Logic and algorithm

1. Detect host OS at runtime (never at build time).
2. Dispatch to the matching sub-collector.
3. Each sub-artifact runs **independently**, wrapped so one failure cannot take down the others.
4. A failure is recorded as a footprint entry naming the sub-artifact and the reason — never a
   silent empty result, and never a thrown exception.

That third point is the whole fault model: a Full Disk Access denial on one artefact costs you that
artefact and nothing else.

### Data flow

```
runtime OS detect → per-OS sub-collector → OS API / config file / argument-array child process
                  → parse → Fact(SubArtifact = "USB Device History", Fields{...}) → store
```

### Per-OS behaviour

**Cross-platform (identical everywhere).** The module id, the sub-artifact names, the fact shape,
and the fault-isolation model. A report from a Windows scan and a report from a Linux scan have the
same navigation tree.

**Column names are normalized across all three OSes** — one key per concept, and a collector with
nothing for a column leaves it null rather than inventing a differently-named one. `vendor`,
`serial_number`, `device_kind`, `attached_now`, `last_seen_utc`, `install_location`,
`model_identifier`, `cpu_type`, `physical_memory`. `physical_memory` uses the same probe and
formatter everywhere, so it no longer reads `8 GB` on macOS, `8039312 kB` on Linux and blank on
Windows. The full contract is in
`WINDOWS-VM-PROGRESS.md` / `LINUX-VM-PROGRESS.md`.

**Windows.** Registry-driven. `SYSTEM\ControlSet00x\Enum\USBSTOR` yields USB vendor/product/serial
with the key's last-write time as an attach-recency proxy — USBSTOR records mass storage only, so a
keyboard or dongle never appears; `SYSTEM\MountedDevices` maps devices to drive letters; the
Uninstall keys yield installed applications; `cpu_type` comes from the live `HARDWARE` hive, never
from WMI (`Win32_Processor` spawns a provider host, and `Win32_Product` triggers an MSI
reconfiguration — a WRITE on a seized machine).

**macOS.** Argument-array CLI shell-out to `system_profiler`, `scutil`, `dscl`, `networksetup` and
`security` — each child process recorded in the footprint log. Native IOKit reads are a deferred
optimisation, not v1 scope. Some artefacts need Full Disk Access; a denial degrades that one
sub-artifact with the grant-FDA guidance attached. External-media history is the exception to the
shell-out rule: it is parsed in-process from the Finder's `FavoriteVolumes` shared-file-list,
including the stale `.sfl2`/`.sfl3` generations, which hold volumes already dropped from the current
list. `cpu_type` reads Apple Silicon's `chip_type` as well as Intel's `cpu_type` — the column was
blank on every M-series Mac until it did.

**Linux.** Direct config and `sysfs` file reads — **no** `dpkg`, `nmcli` or `lsusb` shell-out at
all. USB devices are classed by their USB-IF class code so hubs, keyboards and webcams stay out of an
external-media section; the test is **fail-open** — only a positive non-storage match suppresses, so a
device whose class cannot be read is still reported rather than silently dropped. This is deliberately below the footprint budget the open-source baseline (UAC) accepts: no
child PID, no process-accounting entry, nothing for the target's own audit log to record beyond an
`open()`. User accounts and logon history are deliberately *not* collected here because
`linux.artifacts` already reads `passwd`/`group`/`wtmp` — a second copy would double-count.

### Works with

Feeds `analyzers.keywordhash`, which scans every string field. Note the deliberate carve-out: the
built-in PII engine skips `publisher`, `vendor`, `maintainer` and `signer` fields. On a real Ubuntu
host all 1,515 dpkg packages carry the same distro mailing-list address, which would otherwise emit
1,515 identical "PII Hit" findings. Operator-supplied keyword lists still scan those fields.

---

## 2. Browser Data — `crossplatform.browser`

> Gateway Review #2 · `docs/gateways/browser-artifacts.md` · every OS

### Sub-modules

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
| `Top Sites` | ✅ | The browser's own frequency ranking |
| `Cache (Metadata)` | ✅ | Entry metadata only |
| `Extensions` | ✅ | Installed add-ons, including wallet extensions |
| `Recoverability Disclosure` | ✅ | States what was *not* recoverable and why |
| `Deleted History (Recovered)` | ❌ Lab only | See the Lab document |

### In plain language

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
what it always did and the analyzers — which scan every string field — still see every URL. Only the
row count changes.

### Technically

A parent module fanning out to three sub-collectors: the **Chromium family** (Chrome, Edge, Brave,
Opera, Opera GX, Vivaldi — one on-disk format, six profile roots), **Firefox**, and **Safari**
(macOS-only, internally OS-gated).

### Logic and algorithm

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
4. **Cap.** Every SQL query carries a row cap, and the cap is disclosed in the footprint.
5. **Normalise.** Chromium's WebKit epoch, Firefox's microsecond epoch and Safari's Mac-absolute
   epoch all become one UTC field, so a timeline across three browsers is directly comparable.
6. **Group.** Browsing history is collapsed per (browser, profile, title, host) by one shared
   helper, so Chromium, Firefox and Safari cannot drift into three row shapes for one idea. Chromium
   search terms are grouped per term within each profile. Firefox has no `keyword_search_terms`
   equivalent (its searches are ordinary history URLs), so it contributes no `Search Terms` rows on
   any OS.

### Data flow

```
profile roots → safe-open (immutable | scratch-copy) → SQL / plist / LZ4 parse
              → epoch normalisation → Fact(SubArtifact = "Browsing History", ...) → store
              → analyzers.keywordhash scans url/title/search_term for PII + keywords
```

### Per-OS behaviour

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

### Works with

The largest single feeder into `analyzers.keywordhash` — `url`, `title` and `search_term` are where
PII and keyword hits mostly come from. **Important interaction:** because browser URLs are dense
with long digit runs, `url`, `uri`, `origin_url`, `source_url` and any field ending `_url` are on
the PII engine's phone/card denylist. Without that gate a single history table produces tens of
thousands of phantom "phone numbers".

---

## 3. File Types — `crossplatform.filecategory`

> Gateway Review #3 · `docs/gateways/file-category.md` (+ Amendment A, 2026-08-27) · every OS

### Sub-modules

Sub-artifacts are the **catalog categories** themselves, so the report's navigation picks up a new
category automatically when the catalog gains one. Each category holds both the walk's own
presence matches and the post-walk intelligence for that category, separated by a `record_type`
field — there is deliberately **one** sub-artifact per category, never a parallel one beside it:

`Crypto Wallet Files` · `Crypto Wallet Apps` · `Cloud-Sync` · `Dark-Web Apps` · `P2P Apps` ·
`VPN Apps` · `Messaging Apps` · `Encryption & Anti-Forensics` · `Gaming Apps` ·
`Virtual Machine Apps` · `Virtual Machine Disk Files` · plus `File Hash`, `Archive Contents` and
the encryption file-triage sub-artifacts described in §4.

### In plain language

Answers two questions in one pass: **what kind of machine is this**, and **what was actually done
with it**.

The first is presence — Tor Browser installed, a VeraCrypt container, a Bitcoin wallet, a torrent
client, a VPN. The second is the part that changes a case. Presence alone is a weak signal for most
of this catalog: "VeraCrypt is installed" says nothing, while "VeraCrypt recorded mounting a volume
that is not attached to this host" is a seizure instruction.

### The intelligence stage (Amendment A)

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

### Technically

A single-pass, targeted, parallel walk driven by an **embedded JSON catalog**, then the intelligence
stage over what it found. Three rule types:

| Rule type | Matches on | Example |
|---|---|---|
| `path` | A directory existing at a location | `/Applications/Tor Browser.app` |
| `filename` | A file mask inside a location | `wallet.dat`, `UTC--*` |
| `signature` | Magic bytes, as a **Stage-2 confirm** | Berkeley DB `0x00053162` at offset 12 |

### Logic and algorithm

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
8. **Scope disclosure.** The footprint records how many catalog roots resolved, how many existed
   and were searched, that `--target` is **not** walked by this module, and — per collector —
   the difference between "found nothing" and "did not look".

### Hashing scope (Amendment A.3)

Hashing is demand-driven: **no known-bad hashset on the sidecar means no file is hashed at all.**
When one is loaded, what gets hashed depends on whether that set carries per-entry sizes:

| Loaded set | Candidates | Why |
|---|---|---|
| **has sizes** | catalog matches **+ Downloads, Desktop, removable roots** | the size prefilter rejects a non-candidate from directory metadata alone — widening costs no file reads |
| **size-less** (a plain hash-per-line list) | catalog matches only, unless `--hash-all` | nothing can be prefiltered, so every candidate handed to it is **opened** — measured at 3,688 files and 6.12 GB on a real host |

`--hash-all` (Lab Mode only) does both halves: hands the wide sweep to size-less sets **and** lifts
the 500 MB per-file cap. When the sweep is withheld the footprint names how many candidates were
held back and that a non-match for them is **not** a clearance.

### Data flow

```
embedded catalog JSON → OS filter → root resolution → grouped bounded walk
                      → name/path match → optional Stage-2 magic confirm
                      → Fact(SubArtifact = category)
                      → CategoryIntelligence: per-category config/state read
                      → [known-bad hashset present?] → File Hash promotion
                      → store → analyzers.keywordhash / correlation engine (COR-POSTURE-01)
```

### Per-OS behaviour

**Cross-platform.** The walk engine and the intelligence stage are both OS-independent; only root
resolution and each application's config location differ.

**Windows.** `%APPDATA%`/`%LOCALAPPDATA%` app data, `Program Files` installs, Steam outside the
profile. **macOS.** `/Applications/*.app`, `~/Library/Application Support`. **Linux.**
`~/.config`, `~/.local/share`, `/opt`, `/usr/share/applications/*.desktop`.

Cloud-only placeholder detection is a **kernel-flag read** and exists on macOS (`SF_DATALESS`) and
Windows (recall attributes) only; on Linux the fact and the footprint both state that detection was
unavailable rather than reporting zero.

### Works with

- **`crossplatform.encryption`** — the §9.2 file-triage stage *rides this walk*. See §4. An entropy
  candidate whose path also appears in the recovered container history is promoted Medium→High.
- **`analyzers.keywordhash`** — category-matched and swept files are hashed and matched; wallet
  addresses in any fact field are checked against `<sidecar>/crypto-addresses/`.
- **The correlation engine** — `COR-POSTURE-01` counts this module's concealment signals into one finding, and its off-host items become `Off-host Evidence` facts. See §15.

---

## 4. Encryption — `crossplatform.encryption`

> Gateway Review #5 · `docs/gateways/encryption-fde.md` · **high-risk, individually gated** · every OS

### Sub-modules

| Sub-artifact | Source |
|---|---|
| `FDE Volume State` | The OS's own full-disk-encryption status query |
| `Volume Header Signature` | A raw first-sector read of each volume |
| `Running Encryptor Process` | The live process table against a signature dictionary |
| `EFS Encrypted File` | Windows `FileAttributes.Encrypted`, metadata only |
| `Archive Encryption` | ZIP general-purpose flag bit 0, header bytes only |
| `Potential Encrypted Container` | Shannon entropy over a first-block sample |
| `BitLocker Recovery Key` | Opt-in, Windows, elevated — reads a real secret |

### In plain language

Answers the question that decides whether the machine can be seized powered-off: **is this disk
encrypted, and is it unlocked right now?** A running machine with FileVault or BitLocker active is
readable while it is on and a brick once it is shut down. That is a decision the investigator must
make on-scene, in the first minute, which is why this fires *before* deep traversal.

It also flags files that look like encrypted containers — a 6 GB file with no recognisable format
and near-perfect randomness is a VeraCrypt volume until proven otherwise.

### Logic and algorithm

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

### Data flow

```
launch → OS state query ─┐
       → raw sector read ─┼→ neutral Facts → store → analyzers.encryption assigns severity
       → process table   ─┘
File Category walk → unclassified residue → 4 KB sample → entropy → Fact
```

### Per-OS behaviour

**Windows.** BitLocker via `manage-bde`; EFS bit is Windows-only in effect; `--bitlocker-recovery-key`
reads the protector the OS already holds — opt-in, elevated, and disclosed in both the footprint and
the report because it extracts a genuine secret.
**macOS.** FileVault via `fdesetup status` and `diskutil apfs list`.
**Linux.** LUKS via `lsblk -f` and `/etc/crypttab`.

### Works with

`analyzers.encryption` is the severity half — the collector emits neutral state, the analyzer maps
it. `Active Full-Disk Encryption` maps to **Critical-FDE**, a distinct finding class on the same
fourth UI tier as Critical-IoC, never a fifth tier.

---

## 5. Live System — `crossplatform.liveioc`

> Gateway Review #6 · `docs/gateways/live-ioc.md` · every OS

### Sub-modules

`Process Snapshot` · `Network Connections` · `Persistence` · `Connected Devices (ARP)` ·
`Firewall` · `Binary Integrity` · `Saved Wi-Fi Networks` · `Saved Wi-Fi Passwords` (opt-in) ·
`Wi-Fi Networks (Visible)` · `Mapped Network Drives` · `External IP` (opt-in) ·
`Desktop Screenshot` (opt-in) · `C2 Endpoint Match`

### In plain language

A photograph of the machine as it is running. What is executing, what it is talking to, what starts
automatically, what else is on the network. All of it disappears the moment the machine is powered
off, which is why it is captured first.

`Binary Integrity` is the quiet one: it checks whether a running program's file header matches what
its extension and location claim. A "PDF" executing from a temp directory is not a PDF.

### Logic and algorithm

1. **Process table** — PID, PPID, image path, command line, user, start time.
2. **Socket table** — local and remote endpoints, state, owning PID.
3. **Socket→PID join** — the part that makes the data useful. On Linux this is a pure metadata
   read: `/proc/net/{tcp,tcp6,udp,udp6}`'s inode column matched against every `/proc/<pid>/fd/*`
   symlink target. No P/Invoke, no shell-out.
4. **Persistence enumeration** — autostart entries as they exist on disk.
5. **ARP cache** read passively. With `--active-network-sweep`, one UDP datagram is sent per
   candidate host on eligible /24-or-narrower interfaces to make the host's own stack ARP-resolve
   them, then the cache is re-read. **This emits packets other machines can see**, so the subnets
   and datagram count are disclosed in the footprint. Skipped in Lab Mode.
6. **Binary header vs. extension** comparison per running image.

### Data flow

```
/proc | libproc/CLI | Win32 → parse → socket↔PID join → neutral Facts → store
   → analyzers.liveioc matches image hashes against known-bad + endpoints against the ioc/ sidecar
```

### Per-OS behaviour

**Cross-platform.** Sub-artifact names and fact shape are identical on all three.

**Windows.** Native API and interop for the process and socket tables.
**macOS.** *The only hardware-verified path* (the development host). Argument-array `lsof -i -n -P`,
`netstat -anv`, `ps` and `arp` as the disclosed fallback. `libproc` P/Invoke is deliberately **not**
shipped in v1: its struct layouts are version-sensitive native memory reads, and a wrong field
offset on a forensic tool corrupts evidence silently rather than degrading cleanly.
**Linux.** Pure `/proc` reads for every core surface.

Windows and Linux are fixture-tested real code behind the same runtime OS gate, and are labelled as
such in their own source files. **This document does not claim a real-hardware run happened on
Windows or Linux.**

### Works with

`analyzers.liveioc` scores it, reusing the *same* `hashsets/known-bad` and `known-good` sidecar
folders as the file engine — a malicious hash is a malicious hash whether it is found on disk or as
a running process image. A known-bad image hash **currently running**, or an **ESTABLISHED** socket
to a known-bad endpoint, maps to Critical-IoC. A dormant on-disk-only match stays High.

---

## 6. Live Memory — `crossplatform.ramacquisition`

> Gateway Review #7 · `docs/gateways/ram-acquisition.md` · **high-risk, individually gated** · opt-in only

### Sub-modules

`Hardware Memory` · `Memory Statistics` · `Memory Pressure` · `Swap Usage` ·
`Process Memory Footprint` · `Process Memory Map` · `RAM Capture Manifest`

### In plain language

Captures what is in RAM — encryption keys, decrypted documents, chat windows, anything that exists
only while the machine is on.

**This is the one module that cannot be zero-footprint.** On Windows and Linux, capturing physical
memory requires loading a driver or kernel module into the target. ForenSight does not pretend
otherwise: every step is written into the footprint log, and honest disclosure is this module's
governing rule rather than an afterthought.

### Logic and algorithm

Capture-only. It emits the image plus **neutral manifest facts** — no verdict, no dump parsing.
Analysing the image is deliberately out of scope.

| OS | Mechanism | Footprint |
|---|---|---|
| **Windows** | Vendored acquirer (DumpIt) | Loads a signed kernel driver — disclosed |
| **Linux** | Vendored AVML / LiME | Loads a kernel module — disclosed |
| **macOS** | **Logical volatile state only** | No driver, no module |

The macOS case deserves the detail because it is a genuine ceiling, not a shortcut: **a full
physical RAM bitstream is not achievable on Apple Silicon** under SIP and Secure Boot. This is an
industry-wide limit — Volexity Surge and Cellebrite Digital Collector fall back the same way.
ForenSight collects memory-relevant live state instead (`vm_stat`, `memory_pressure`,
`sysctl vm.swapusage`, `system_profiler SPHardwareDataType`, a memory-sorted process table) **and
separately emits an explicit "physical unsupported" fact** so the report never implies an image was
taken when it was not.

### Data flow

```
--capture-ram → capacity check → destination check (must be --output / external media)
   → acquirer spawn (arg array) → image written OFF-target → SHA-256 → manifest Fact
```

**The image is written only to `--output` or external media, never to the target disk.** This is
locked, not configurable.

### Works with

Nothing consumes the image in v1. `Process Memory Footprint` facts are ordinary facts and are
scanned by `analyzers.keywordhash` like any other — which is precisely why fields ending `_bytes`
are on the PII denylist. Without that rule, `physical_ram_bytes = 8589934592` is reported as a
telephone number.

---

## 7. Deleted Files — `crossplatform.deletedfiles`

> Gateway Review #11 · `docs/gateways/deleted-file-recovery.md` · every OS

### Sub-modules (Live Triage tier)

| Sub-artifact | Tier |
|---|---|
| `Trash` / `Recycle Bin` | Live — pure managed parsing, no elevation |
| `Recoverability Disclosure` | Live — states what was *not* recoverable and why |
| `NTFS $MFT (Deleted)` | Elevated raw read |
| `APFS Snapshot (Deleted)` | Elevated raw read |
| `ext4 Journal (Deleted)` | Elevated raw read |
| `QuickLook Thumbnail Cache` | Elevated, snapshot-mount only — see below |


### QuickLook Thumbnail Cache — added 2026-08-23 (Gateway #11 feature spec)

macOS caches a rendered preview every time a file is previewed in Finder, and **the thumbnail
outlives the file**. That makes it the strongest "this file existed and someone looked at it"
artifact on a Mac.

**It can only be reached through a snapshot mount, and that is not a limitation we chose.** The
cache directory is a kernel-enforced **DataVault**: it denies reads to *root*, with Full Disk Access
granted — verified on a real host. The seal does not follow into a read-only APFS snapshot, so the
collector mounts an existing local snapshot read-only, reads inside it, and unmounts. Requires
`--recover-filevault-snapshots`.

**No snapshot on the target means no thumbnails.** Creating one was proposed and **declined**,
because it writes to the evidence disk (`docs/gateways/deleted-file-recovery-quicklook-thumbnails.md`
§16). On a Mac with no local snapshots this artifact is unreachable, and that is reported as a
disclosed ceiling — never as "no thumbnails found", which would read as evidence of absence.

**Live Triage reads metadata only** and never opens `thumbnails.data`. Lab Mode (`--lab`)
additionally extracts and decodes the bitmap, and only for rows whose source file is gone.

**Ceiling found by running it.** The real `index.sqlite` carries **no path and no filename** — only
`fsid`, an inode — so source identity is an inode, not a path. The paths live in
`cloudthumbnails.db`, which this collector does not yet parse. Thumbnails are also low-resolution
derivatives, never a substitute for the original bytes, and a missing thumbnail means only that
QuickLook was never invoked on that file.

### In plain language

What was deleted, when, and from where. Deletion is rarely destruction: the Recycle Bin keeps the
original path and deletion time, and even after that is emptied the filesystem's own bookkeeping
remembers the entry for a while.

### Logic and algorithm

**Trash tier** (no elevation, safe on-scene):

- **Windows** — `<vol>\$Recycle.Bin\{SID}\$I*` metadata files paired with their `$R*` content
  siblings. Yields original path, deletion time, size.
- **Linux** — XDG `~/.local/share/Trash/{files,info}`, `.trashinfo` metadata.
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
  because it blends into noise, and a row excluded before the analyzers run can never be scored,
  whereas a classified row survives whenever an analyzer scores it Medium or above. Never filtered:
  `/usr/bin`, `/usr/sbin`, `/usr/local`, `/opt`, every user home, `/tmp` and `/var/tmp`, and
  container upper layers. Filtering is keyed on a resolved path only — a row carrying just a filename
  is never judged on the name alone.

  Measured ceiling: names carved from an **htree** (hash-indexed) directory's leaf blocks are
  recovered, but cannot be *placed* — ext4 keeps `.` and `..` only in such a directory's root block,
  so a leaf-block name carries no self-reference identifying its owner and is reported `name_only`.

### Data flow

```
Trash structures ──────────────→ managed parse ─┐
raw device (elevated) → FS-tree walk ───────────┼→ Facts → store
                                                └→ Recoverability Disclosure Fact
```

The **Recoverability Disclosure** sub-artifact exists because "nothing found" and "could not look"
are different results, and a report that cannot tell them apart is not evidence.

### Works with

`crossplatform.carving` (Lab) is the tier below this one: when metadata is gone entirely, carving
recovers bodies with no names. Deleted-file recovery produces the cluster list; carving extracts it.

---

## 8. Windows Live — `windows.artifacts`

> Gateway #15 phase-1a/1b · `docs/gateways/filesystem-system-artifacts.md` · **Windows only**

### Sub-modules

| Sub-artifact | Source | Tells you |
|---|---|---|
| `Prefetch` | `C:\Windows\Prefetch\*.pf` | What ran, how often, when, and what it loaded |
| `Amcache` | `Amcache.hve` | Program presence with SHA-1 |
| `Shimcache` | `SYSTEM` hive `AppCompatCache` blob | Executables the OS saw, even unrun |
| `Run Keys` | `SOFTWARE` + every `NTUSER.DAT` | Autostart persistence |
| `USB Device History` | `SYSTEM\...\Enum\USBSTOR` | USB **mass-storage** ever attached, with serials |
| `Mounted Devices` | `SYSTEM\MountedDevices` | Device → drive-letter mapping |
| `LNK Files` | `%APPDATA%\...\Recent\*.lnk` | Files opened, incl. from removed media |
| `JumpList (AutomaticDestinations)` | OLE2/CFB containers | Per-application recent files |
| `JumpList (CustomDestinations)` | Concatenated shell-link records | Application-pinned items |
| `Page & Hibernation Files` | `pagefile.sys` / `hiberfil.sys` / `swapfile.sys` via raw `$MFT` | Whether recoverable memory evidence exists on disk, and how much |

### In plain language

Windows keeps unusually good records of what was run and what was opened, largely for performance
reasons. Prefetch exists to make programs start faster; it also happens to be a near-complete
execution log. LNK files and JumpLists record files opened from a USB stick — **and survive the
stick being gone**, embedding its volume serial and label.

### Logic and algorithm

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

**A disclosed deviation from the original brief:** it describes `MountedDevices` as living under
`SOFTWARE\Microsoft\Windows NT\CurrentVersion\...`. On a real Windows install that key does not
exist there — `MountedDevices` is a **root-level key of the SYSTEM hive**. The collector reads the
real location and says so, rather than silently "fixing" the brief.

### Works with

Feeds the analyzers. Pairs with `windows.artifacts.lab` (`$MFT` super-timeline, `$UsnJrnl`) — see
the Lab document.

---

### Page & Hibernation Files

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

Extracting the actual content is a Lab-tier, opt-in operation — see `docs/FEATURES-LAB-MODE.md`.

---

## 9. Event Logs — `windows.eventlogs`

> Gateway #20 · `docs/gateways/windows-event-logs.md` · **Windows only**

### Sub-modules

| Sub-artifact | Content |
|---|---|
| `Logon Events` | 4624/4625/4634/4647/4648/4672/4776 — logon type, account, source IP |
| `Account Changes` | 4720/4722/4726/4728/4732/4756 |
| `Service Installs` | 7045/7034/7036/4697 |
| `Process Execution` | 4688 (with command line where audited)/4104/4103 |
| `RDP Sessions` | 1149 + LocalSessionManager 21–25 |
| `Device Events` | 20001/2003–2102/Partition 1006 |
| `Log Tampering` | 1102 + 104 — audit log cleared, emitted as a neutral fact |
| `Task Events` | TaskScheduler 106/140/141/200/201 |
| `Log Integrity` | Per-channel: chunk count, CRC pass/fail, dirty/full flags, records parsed vs. malformed |

### In plain language

Who logged in, when, from where; what services and scheduled tasks got installed; whether the audit
log was cleared to cover tracks. This is the artefact every tier-one triage tool reads and, before
this module, ForenSight could not see at all — Windows keeps this evidence in a proprietary binary
format (EVTX) that neither the standard file API (a live `Security.evtx` refuses to open — the Event
Log service holds it exclusively while Windows is running) nor a light-touch scan can reach without a
dedicated reader.

8 channels are read, curated to the ~40 event IDs that carry almost all the triage value (Chainsaw
and Hayabusa's Sigma rule coverage concentrates on the same set) — not all 213 channels a Windows
install can have. The full-channel, full-record pass lives in Lab Mode (`windows.eventlogs.lab`, see
the Lab document) for when the case actually needs the complete timeline.

### Logic and algorithm

- **No hand-rolled dependency, no live API call.** Eric Zimmerman's `evtx` package is the obvious
  first choice but hard-depends on ServiceStack.Text, which declares commercial licence terms —
  disqualified by §17's bundle-licence audit. `System.Diagnostics.Eventing.Reader`/`wevtapi` was
  measured refusing to open a live `Security.evtx` at all, and would render event message strings
  against the EXAMINER's own provider registry rather than the target's. So: a hand-rolled, bounded
  EVTX/BinXML parser, fed bytes by the same raw-volume reader every other Windows collector uses.
- **Every channel absent from the target is disclosed as absent, never silently skipped** — a
  channel that was never enabled/rolled produces a footprint line naming it, not a quiet gap in the
  report a reader could mistake for "nothing to see".
- **A disclosed per-channel record cap, applied AFTER curated-ID filtering, newest-first.** The cap
  bounds the RAW parse only by a generous hostile-input backstop; capping the raw parse itself to the
  disclosed number would silently keep the OLDEST records on-disk (chunks are walked oldest-first)
  and could zero out an entire sub-artifact whose matches happen to sit in newer chunks — this exact
  failure mode was found and fixed during real-host verification (see the gateway doc §7).
- **`4688` command lines are audit-policy-dependent.** Process-creation command lines only appear if
  "Include command line in process creation events" was enabled on the target — usually off. When a
  channel yields 4688s without one, the footprint discloses the audit-policy dependency so a blank
  column is never misread as "nothing ran".
- **Dirty/failed-CRC chunks are parsed and disclosed, never refused outright** — refusing would lose
  evidence from a log that was simply open at acquisition time, the normal case on a live box.

### Requirements

Elevation, for the raw volume read that bypasses the Event Log service's lock.

### Works with

Shares its parser (`EvtxParser.cs`) and channel-reading path (`EventLogsCollector.cs`) with
`windows.eventlogs.lab` — only the channel list, curated-ID filter, raw-XML inclusion, and record cap
differ between the two tiers. Feeds the analyzers like every other collector.

---

## 10. macOS Live — `macos.artifacts`

> Gateway #15 phase-2a · **macOS only**

### Sub-modules

| Sub-artifact | Source |
|---|---|
| `Persistence` | LaunchAgents/LaunchDaemons (user + global + `/System/Library`), login items, cron, emond |
| `App Usage` | The app-usage and focus event store |
| `Download Provenance (Quarantine)` | `QuarantineEventsV2` — where a downloaded file came from |
| `Privacy Grants (TCC)` | Per-user and system `TCC.db` |
| `Recent Items (MRU)` | Per-app Shared File List (`*.sfl2`/`*.sfl3`/`*.sfl4`) |
| `Shell Command History` | `.zsh_history`, `.bash_history`, `.python_history` |
| `OS Install Log` | `/var/log/install.log` |
| `Gatekeeper Configuration` | `SystemPolicyConfiguration` |
| `Unified Logs` | One curated `log show` pass (Gateway #25): sudo, SSH, screen-share and console logins, screen unlock, rejected passwords, password changes, Gatekeeper/XProtect checks and detections, manual profile installs |

### In plain language

macOS records app usage minute by minute in `knowledgeC.db`, and every downloaded file carries a
quarantine record naming the URL it came from. Together those two answer "what were they doing, and
where did this file come from" better than almost anything else on the platform.

`Privacy Grants (TCC)` shows which apps were given camera, microphone or full-disk access — useful
both as evidence and as a check on what the machine could observe.

### Logic and algorithm

- **SQLite artefacts** (`knowledgeC.db`, `QuarantineEventsV2`, `TCC.db`) use the *same* safe-open
  idiom as Browser Artifacts: immutable read-only open on a closed DB, scratch-copy-then-open on a
  live WAL-mode DB, never a read-write open of the on-target path.
- **Epoch care.** `TCC.db`'s `last_modified` is a plain Unix epoch, **not** the Mac-absolute epoch
  the other macOS SQLite artefacts use. Getting this wrong shifts timestamps by 31 years.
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
  footprint, and the origin of those downloads must be corroborated from Browser Artifacts instead.
- **Persistence here is a different artefact class** from the `crossplatform.liveioc` persistence
  scan. That one skips `/System/Library` as Apple-baseline noise for an on-scene quick look; this
  one deliberately includes it, because the catalog asks for the full launchd surface.

### Unified Logs (Gateway #25)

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

Ceilings, disclosed in the footprint: only the ring-buffer's retained window (about 11 days on the
dev host) is covered; Apple redacts dynamic arguments as `<private>` at write time and root does not
unredact; the `log` child may update the atime of `tracev3` files; USB attach events are not collected
from the unified log; a timeout returns empty, never partial.

### The System/Data volume split — the trap on modern macOS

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

### Works with

`macos.artifacts.lab` adds FSEvents — see the Lab document. Note that **FSEvents needs root, not
just Full Disk Access**: `/System/Volumes/Data/.fseventsd` is mode `700`, owned by `root:wheel`, and
FDA grants TCC exemptions rather than overriding POSIX permissions.

---

## 11. Linux Live — `linux.artifacts`

> Gateway #15 phase-3a · **Linux only**

### Sub-modules

| Sub-artifact | Source |
|---|---|
| `Auth / Logons (wtmp/btmp/utmp)` | Fixed-layout glibc binary records |
| `Auth / Logons (wtmpdb/lastlog2)` | The modern SQLite replacements |
| `Last Login (lastlog)` | Fixed-size binary record per UID |
| `Auth/Sudo Log` | `auth.log` (Debian) or `secure` (RHEL) |
| `Shell Command History` | `.bash_history`, `.zsh_history`, `.python_history` |
| `Persistence (systemd units)` | `/etc/systemd/system`, `~/.config/systemd/user`, `/lib` or `/usr/lib` |
| `Persistence (cron)` | `/var/spool/cron/**`, `/etc/cron.d/*`, `/etc/crontab` |
| `Persistence (rc.local)` | The legacy vector |
| `Persistence (XDG autostart)` | `~/.config/autostart/*.desktop` |
| `SSH Keys/Trust` | `authorized_keys`, `known_hosts`, `id_*` |
| `Package History (dpkg/apt)` · `(dnf/yum)` · `(RPM database)` | Text logs + `rpmdb.sqlite` |
| `Accounts (passwd/group)` · `Mount Config (fstab)` · `Recent Files (XBEL)` | Config files |

### In plain language

Who logged in, from where, what they typed, what starts at boot, and which machines this one trusts
over SSH. On a server, `authorized_keys` and `known_hosts` are often the most valuable thing present
— they map the lateral-movement graph.

### Logic and algorithm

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
- **Only the current log file is read** — rotated `.1`/`.gz` siblings are not walked. Disclosed.

### Works with

`linux.artifacts.lab` adds journald and syslog — see the Lab document. Deliberately does **not**
collect user accounts or logon history in `crossplatform.osmetrics`, to avoid double-counting.

---

## 12. Keyword Hits — `analyzers.keywordhash`

> Gateway Review #4 · `docs/gateways/keyword-hash.md` · OS-agnostic

### Sub-modules

| Sub-artifact | Severity |
|---|---|
| `Keyword Hit` | Medium |
| `Regex Hit` | Medium |
| `PII Hit` | Medium, promoted to **High** on Stage-2 checksum success |
| `Hash Match` | Per-set default (High unless the filename overrides it) |
| `YARA Hit` | High — **Lab only** |

### In plain language

Everything collected gets read for things that matter: names and terms from the investigator's own
word lists, personal data like emails and phone numbers, and files whose fingerprint is already
known to be bad.

### Technically

**Zero target access by construction.** Its only inputs are facts already in the ephemeral store and
local sidecar files on the tool's own media. It never touches the target and never touches the
network. This is what lets scoring be re-run and audited without re-touching evidence.

### Logic and algorithm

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

**3. Built-in PII engine** — two-step, and the two steps are what make it usable:

| Kind | Stage 1 (shape) | Stage 2 (checksum) |
|---|---|---|
| Email | RFC-ish pattern; matches ending in a file extension are dropped | — (stays Medium) |
| Phone | See below | — (stays Medium) |
| UPI ID | `handle@psp` where the PSP handle is one NPCI actually assigned | — |
| Credit card | Shape **plus a real issuer prefix at a length that issuer uses** | **Luhn** → High |
| Bitcoin | Base58Check `[13]…` or bech32 `bc1…` | **Base58Check / bech32** → High |
| Ethereum | `0x` + 40 hex | **EIP-55** mixed-case → High |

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

**5. YARA** — Lab only; see the Lab document.

### Data flow

```
ephemeral store (every fact)
   ├→ keyword lists  ─┐
   ├→ regex lists    ─┤
   ├→ PII engine     ─┼→ Finding Facts (with Severity) → back into the store
   └→ hash matcher   ─┘
sidecar (tool media, never the target, never the network)
```

### Works with

**Everything.** It is the one module that reads every other module's output. Its yield is therefore
a direct function of what was collected: in Live Triage on this machine it produced 78 findings; in
Lab Mode, where content extraction adds document text, it produced 483 from the same corpus.

---

## 13. Encryption severity — `analyzers.encryption`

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

---

## 14. Live IoC severity — `analyzers.liveioc`

Runs entirely over facts `crossplatform.liveioc` already collected. Reuses the Gateway #4
hash-matching engine against the **same** `hashsets/` folders as the file engine, plus an `ioc/`
sidecar for C2 IPs, domains and filename patterns, plus the encryptor-process dictionary.

| Condition | Severity |
|---|---|
| Known-bad process image hash **currently running**, or an **ESTABLISHED** socket to a known-bad endpoint | **Critical-IoC** |
| The same indicator matched dormant / on-disk only | High |
| `Binary Integrity Heuristic` — header/extension/location mismatch | Medium–High |

The live-vs-dormant distinction is the whole point: a known-bad file sitting on disk is a lead; the
same file executing with an open connection is an incident.

---

## 15. Machine-wide concealment signals — `COR-POSTURE-01` and Off-host Evidence

> Gateway Review · `docs/gateways/correlation-engine.md` §4c (supersedes `docs/gateways/machine-posture.md`) · part of the correlation engine, not a separate analyzer

### In plain language

One finding that reads the concealment signals of the whole machine together. Each sub-module answers
a narrow question, and each answer is individually unremarkable: plenty of people run a VPN, plenty
run Tor. Six of them together is a lead worth reading as one.

### Logic and algorithm

1. Scan the facts for weighted signals (Tor with bridges, a wiper set to overwrite free space, a
   recorded container on absent or remote media, a torrent uploaded in excess of what was taken in,
   multiple VPN profiles, a wallet, a watchlisted address). The weights are the retired analyzer's.
2. **De-duplicate** so one artifact cannot score twice through a weak and a strong form:
   Tor-with-bridges supersedes Tor-present.
3. Sum the weights. The finding is **Medium**. It is **High** only when the sum is 9 or more AND a
   contributing record is already High. It is never Critical.
4. List every contributing signal as a step with its source record, so the finding can be checked
   against the underlying facts.
5. Carry `posture_score`, `posture_signals` and `not_examined` (the modules whose absence left a
   signal family unexamined: `crossplatform.filecategory`, `crossplatform.encryption`). The rule
   appears in Correlation Coverage as evaluated, no match, or not evaluable.

### The calibration that matters

**Off-host evidence is listed but never scored.** A VM whose files are not on this host, a container
on absent media, and cloud-only content each become one `Off-host Evidence` fact (`item_kind` is `vm`,
`container` or `cloud`). They mean *"the evidence is elsewhere, go and get it"*, not *"this person is
concealing something"*. An early build scored them and rated an ordinary developer Mac "ELEVATED
POSTURE" off nothing but iCloud and a VMware entry.

### Honesty constraints

- The weighted count is **not a probability and not a measure of guilt**.
- **A low score is never evidence of innocence.** A module that did not run contributes nothing, and
  `not_examined` says so.
- When no signal exists, no finding is emitted.
- Severity ceiling is **High**. The Critical tiers mean FDE / live-IoC specifically.
- The playbooks-off switch turns `COR-POSTURE-01` off with the other built-in rules; Off-host Evidence
  facts stay.

### Works with

Every collector and analyzer: it runs inside the correlation stage, after all of them, so it sees the
collector facts and the analyzers' own findings. The watchlist signal reads the sidecar address list
itself and also matches the analyzer's watchlist-hit fact.

---

## Hash Collected Files — every module (opt-in)

Off by default. Enabled by `--hash-collected` or the Case-screen switch "Hash Collected Files (MD5 + SHA-256)". It works the same in Live Triage and Lab Mode, and it is not a module: it is a stage of the scan that runs after every module and the exclusion of system activity. A phone scan never runs it. It is separate from `--hash-all` (Lab Mode, CLI only), which widens the malware hashing sweep; the two do not depend on each other.

### In plain language

The artifacts a scan collects name files: a download target, a program that ran, a shortcut target, a wallet, a document. This pass opens each of those files once, records its MD5 and SHA-256 on the artifact, and also hashes each file a module parsed its artifacts from (a log, a database), listing it once under `Artifact Store`. Digests are matched against any known-bad hashset already loaded. An investigator can then cite a digest for every file the report points at, not only for the files a malware or document module chose to read.

### Logic and algorithm

1. **Resolve.** `FactFilePaths` names, for every artifact type, the field that holds the file (`target_path`, `path`, `image`, `source_path`, `content_pointer` and so on), or lists the type under `NoLiveFile` with a reason. A path is accepted only when it is one local, fully qualified path: joined lists, URIs (other than a `file://` link, which is decoded), device and network forms, `/proc`, `/sys`, `/dev`, and paths with environment variables are refused. Volume-relative NTFS paths are joined to the selected drive, and FSEvents paths must stay under their own volume. Records of a deleted object name no file.
2. **Reuse.** An artifact that already carries its own MD5 and SHA-256 (File Hash, Binary Integrity, Document Content, carves and so on) is not read again; other artifacts naming the same path take that digest and the status `Hashed earlier in this scan`.
3. **Probe.** Each distinct path is checked in parallel: this scan's own output, the tool medium, the sidecar folder and snapshot mounts are skipped; network paths and paths outside the selected volume are skipped. On macOS and Linux `lstat` decides: a symbolic link, folder or special file is skipped, a macOS dataless file is a cloud-only placeholder, and a file over 500 MB is skipped before it is opened. On Windows the file attributes decide: reparse points, offline and recall files, devices and reserved device names.
4. **One read per file.** Paths with the same device and inode (a firmlinked `/Users/x` and `/System/Volumes/Data/Users/x`) share one read; on Windows paths compare case-insensitively. Files are read in device and inode order (path order on Windows), one MD5 and one SHA-256 over a single pass, in 80 KB chunks, by `--workers` threads. The file is opened without following a link, and its type is checked on the open handle.
5. **Changed-while-read check.** Size, modification time and change time are taken before and after the read. If any differ, or the byte count differs from the size, the digest is discarded and the status is `Not hashed — changed while being read`.
6. **Stall watchdog.** A read with no progress for 15 seconds is marked stalled, its thread is abandoned and replaced, and a device with two stalls is skipped. If more threads are abandoned than there are workers, the pass stops and the rest are marked `the pass stopped before this file`. The abandoned threads remain until the process exits, and the Scan Activity Log says so.
7. **Stamp and match.** Artifacts are copied with `file_md5`, `file_sha256`, `file_hashed_path`, `file_hashed_size_bytes`, `file_hashed_utc` and `file_hash_status` (see `docs/report-data-contract.md`). New digests are matched against the loaded known-bad sets and each match becomes a `Hash Match` finding with `named_by_count` and `found_by`.

### Per-OS behaviour

| OS | Read | Access time |
|---|---|---|
| **Linux** | `open` with `O_NOATIME`, `O_NONBLOCK` and `O_CLOEXEC`, no link followed | The access time is not updated. When the process neither owns the file nor holds `CAP_FOWNER` the kernel refuses `O_NOATIME`; the file is then opened normally and the count of such files is stated in the Scan Activity Log |
| **macOS** | Normal read-only open, no link followed; dataless files are skipped | No equivalent of `O_NOATIME`: a read can move the access time. Modification and change times do not move |
| **Windows** | Read-only open sharing read, write and delete; reparse points refused | The access time may move, depending on the volume's last-access setting. Modification and change times do not move |

On every OS the Scan Activity Log records the files read, bytes, speed and workers; the files not read by reason; the artifacts stamped per artifact type; the access-time posture; the matching line; and the number of artifacts excluded as system activity, which were never hashed. The search index (`index.db`) is built before this pass and carries no file digests. Stage time is recorded, and the scan end time includes the hashing.

### Disclosed ceilings

- A record that names two files stamps the first acceptable one only (a shortcut stamps its target, not its folder).
- Artifact types whose objects are folders or application bundles, command lines or registry values, deleted objects, this scan's own output, paths inside containers, URLs, system metrics and phone data are `NoLiveFile`; their artifact stores are still hashed. The Quarantine download-source type (`Download Provenance (Quarantine)`) and `Downloads Without Source URL` are `NoLiveFile` because their path field has not been verified on a real host; the `NoLiveFile` entries are a back-fill item in `docs/MODULE-INTELLIGENCE-PASS.md`.
- Files over 500 MB, cloud-only placeholders, files on network shares or other volumes, and files that changed during the read have no digest. A file without a digest has not been checked and is not recorded as a non-match.
- Digests are the state of the file at the moment of the read. A live file that changes afterwards hashes differently.
- Findings from this pass are not correlated with other artifacts.

---

## How modules combine

Findings that require more than one module are where the tool earns its keep.

### Database acquisition + YARA + hashing — the shared file pipeline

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

### File Category + Encryption triage — one walk, two consumers

The encryption file-triage stage does **not** do its own filesystem walk. It receives File
Category's matched-file list and its unclassified residue list, and samples only what passes the
size gate. One traversal, two sets of findings, one `atime` posture to disclose.

### Collector → analyzer for every severity

No collector anywhere sets a severity. `crossplatform.encryption` reports *"FileVault is on"*;
`analyzers.encryption` decides that is Critical. This is what makes the scoring rules auditable as a
separate artefact from the evidence — you can change the severity map and re-run without re-touching
the disk.

### Browser + PII — and why the denylist exists

Browser history is the richest PII source and the richest noise source simultaneously. The same URLs
that carry a real email address also carry video IDs, timestamps and tracking tokens that are
digit-runs of exactly phone-number length. The field-name gate is what makes this module pair usable
rather than a source of tens of thousands of phantom findings.

---

## What Live Triage deliberately does not do

| Not done in Live Triage | Where it lives | Why |
|---|---|---|
| Read document/image bodies for text | Lab + `--content-extraction` | Minutes-budget; parsing is slow |
| OCR images and scanned PDFs | Lab + `--content-extraction` | Same |
| Carve free space (or the whole disk) | Lab + `--carve-unallocated` (or `--carve-whole-disk`) | Slow and false-positive-heavy |
| Recover deleted SQLite records | Lab | Deep-recovery pass over freelists and WAL frames |
| Full `$MFT` super-timeline | `windows.artifacts.lab` | Millions of records |
| journald / syslog | `linux.artifacts.lab` | Binary journal decode |
| FSEvents | `macos.artifacts.lab` | Per-volume gzip log decode |
| Wallet internals + extension LevelDB | Lab | Full structural parsing |
| YARA content scanning | Lab | Full content scan per candidate |
| Persistent full-text search index | Lab + `--export-index` | Writes evidence content at rest |

Every one of these is **disclosed in the footprint log when it is skipped**, naming the flag that
would enable it. A Live Triage report tells you what it did not look at.
