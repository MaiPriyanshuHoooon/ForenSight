# Deferred-Feature Matrix — what is left to build, per gateway

Scannable companion to `DEFERRED-FEATURES.md` (the prose ledger explaining *why* each item was
deferred) and `GATEWAY-TRACKER.md` (the checkbox build status). **This file re-cuts the same ledger
as one table per gateway**, so a feature can be read at a glance without reading the reasoning.

Nothing here is cancelled — except rows marked ➖ or ❌, which are permanent boundaries and must not
be built. Every other row is queued for the feature-completion pass.

### How to read the columns

| Column | Meaning |
|---|---|
| **Feature** | Two or three words naming the capability. |
| **What it does** | One plain line an investigator would understand. |
| **Technical requirement** | What building it actually involves in this codebase. |
| **Priority** | See the scale below. |

### Priority scale

| Level | Meaning |
|---|---|
| 🔥 **Critical** | Ships-broken or blocks a headline claim. Do first. |
| 🟠 **High** | A real capability gap a tier-1 competitor has and we don't. |
| 🟡 **Medium** | Quality, hardening, or depth. Noticeable but not blocking. |
| 🔵 **Low** | Polish, defensive-only, or convenience. |
| ➖ **Boundary** | Permanently out of scope. **Do not build.** |

### Status glyphs (carried over from the ledger)

🔴 whole capability missing · 🟡 built with a disclosed ceiling · ⚫ shipped inert (flag exists, no behaviour)

---

## Gateway #1 — OS Artifacts / Metrics

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Keychain secret parse | Recovers saved Wi-Fi and system passwords that macOS currently refuses to hand over | Read `/var/db/SystemKey` and parse `/Library/Keychains/System.keychain` directly (chainbreaker technique), bypassing the interactive ACL that makes `security find-generic-password` pop one GUI prompt per item. **Needs its own gateway review** — new secret-extraction surface | 🟠 High |
| 🟡 Native macOS reads | Collects Mac system facts without launching helper programs | Replace `system_profiler`/`scutil`/`dscl` arg-array shell-outs with native IOKit / SystemConfiguration calls. Removes N child-process footprint entries per scan | 🟡 Medium |
| 🟡 Raw-reader adoption | Makes existing modules read disks the zero-footprint way | `WindowsRawVolumeReader` is **built but has zero callers**. Wire Browser Data and File Types to it so they stop using the disclosed standard-API `atime` fallback | 🟠 High |

## Gateway #2 — Browser Artifacts

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Password decryption | Turns "a saved password exists here" into the actual password | Lab-Mode-gated DPAPI (Windows `Local State` AES key), macOS Keychain, and Firefox NSS `key4.db` decryption. Today only presence/absence is recorded | 🟠 High |
| ~~🔴 Deleted history~~ | ~~Recovers browsing history the suspect deleted~~ | ~~Carve WAL journals and unallocated space for evicted history rows~~ **BUILT 2026-08-11 (A7)** — Lab-Mode SQLite record recovery from rollback-journal pre-images, WAL frame images, freelist pages, freeblock chains and cell-pointer/content gaps, schema-matched per browser. Real-host verified: 3 genuine deleted rows recovered. **Incognito is NOT recovered and cannot be** (in-memory DB, nothing on disk) and free-space DISK carving is still not wired to this path — both now measured and disclosed per profile instead of asserted | 🟠 High |
| 🔴 Deep browser parse | Reads cache objects, local storage and sync data | LevelDB / Local Storage parsers, cache-object carving, and cross-artifact timeline correlation | 🟡 Medium |
| 🔴 Session URLs | Shows which tabs were open, not just that a session file exists | SNSS command-stream parser. Today only file-level metadata is collected | 🔵 Low |
| 🟡 Unix raw reads | Reads browser databases without touching file timestamps | No Unix raw-volume machinery exists; acquisition uses read-only `FileStream` and accepts a logged `atime` touch on `strictatime` mounts | 🟡 Medium |

## Gateway #3 — File Category

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| ~~✅ Wallet deep parse~~ | ~~Looks inside crypto-wallet files and browser wallet extensions~~ | ~~Structural parse of wallet internals plus MetaMask-style extension LevelDB. Lab-Mode depth~~ **BUILT 2026-08-07 (A3)** — Bitcoin Core BDB+SQLite, Electrum, Ethereum keystore, Exodus inventory, 10 Chromium extension wallets via a hand-rolled LevelDB reader | 🟠 High |
| 🔴 Catalog override | Lets a lab supply its own file-category rules | External catalog file that merges over the embedded one, plus wider/deeper walk roots and bulk collect-to-export | 🟡 Medium |
| 🟡 MFT fast enumeration | Finds files far faster on Windows | Switch the walk to `$MFT` enumeration via the built raw-volume reader instead of standard directory enumeration | 🟡 Medium |
| 🟡 Real user list | Finds every user account reliably on a shared machine | Read the OS user list instead of enumerating home directories (`ponytail:` upgrade path already marked in code) | 🔵 Low |

## Gateway #4 — Keyword Hits + Hash Matching

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 NSRL-scale hashsets | Lets the tool use the full national known-file database from a USB stick | Pre-sorted binary index read straight off USB with **no full materialisation**. Today's loader pulls everything into RAM first (capped 256 MB / 5 M entries), which cannot hold ~14 GB / ~879 M hashes | 🟠 High |
| 🔴 In-process YARA | Halves file reads when malware-rule scanning | Link `libyara` and call `yr_rules_scan_mem` on already-in-memory bytes. Today's CLI shell-out re-opens every candidate by path — one extra promoted read each. **Needs a gateway amendment** | 🟡 Medium |
| 🔴 Hash-all flag | Hashes every file when the hashset carries no sizes | `--hash-all` with a scope cap | 🔵 Low |
| 🟡 Regex time budget | Stops a bad keyword list from hanging the scan | Aggregate ReDoS circuit breaker. `MatchTimeout` currently bounds one call, not `N × timeout` across a whole list | 🟡 Medium |
| 🟡 YARA path allowlist | Stops a crafted filename from faking a rule match | Allowlist for `\n`-in-filename spoofing in YARA finding paths | 🔵 Low |
| 🟡 End-of-options guard | Stops a filename starting with `-` being read as a flag | `--` end-of-options handling in the CLI | 🔵 Low |

## Gateway #5 — Encryption / FDE Detection

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Chi-squared promotion | Raises confidence that a file really is an encrypted container | Chi-squared second discriminator to promote entropy hits from Medium to High. Today VeraCrypt-style hits stay "heuristic — not confirmable" | 🟡 Medium |
| 🔴 macOS raw device | Reads Mac disk encryption headers directly | Resolve a mount to `/dev/rdiskN` and read the raw header. Today `fdesetup`/`diskutil` OS queries are the only macOS FDE signal | 🟡 Medium |
| 🟡 RAR/7z enc-bit | Correctly identifies encrypted RAR and 7z archives | Decode the real encryption bit. Only ZIP's is decoded today; RAR/7z rely on magic-suppression to avoid entropy false positives | 🔵 Low |
| ⚫ BitLocker off-Windows | — | Flag is inert on macOS/Linux **by design** and disclosed. Nothing to build | ➖ Boundary |
| ➖ Decryption / cracking | — | Passphrase cracking, FVEK carving from RAM, VeraCrypt hidden-volume confirmation (mathematically undecidable). **Permanently out of scope** | ➖ Boundary |

## Gateway #6 — Live System Artifacts & IoC Radar

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| ✅ Active network sweep | Finds other devices on the suspect's network | ~~`--active-network-sweep` **exists but does nothing**~~ **BUILT A8 2026-08-12** — UDP-probe-then-re-read-ARP subnet discovery, `discovery_method` provenance on every fact, interface-type allowlist so VPN/overlay NICs cannot be swept, full footprint disclosure incl. CIDR + interface + probed/accepted/refused counts + the host's own ARP-cache mutation | 🟠 High |
| ⚫ Windows/Linux screenshot | Captures what was on screen at seizure | Only macOS captures. Windows and Linux accept the flag and disclose it as inert | 🟡 Medium |
| 🟡 Windows process detail | Shows the full command line and owning user of each running process | Populate cmdline + owner fields; extend socket tables past IPv4-only | 🟠 High |
| 🟡 macOS native live reads | Lists processes and connections without helper programs | libproc P/Invoke instead of `lsof`/`ps`/`arp` shell-outs (struct-layout risk is why it was deferred) | 🟡 Medium |
| 🟡 macOS login items | Shows programs set to auto-start | Parse NSKeyedArchiver-encoded login-item entries | 🔵 Low |
| 🟡 Linux clock ticks | Makes process CPU-time maths exact | Read `USER_HZ` from the system instead of assuming 100 | 🔵 Low |
| ➖ Live memory scanning | — | YARA over another process's address space, deep malware classification, sandboxing, unpacking. **Permanently out of scope** | ➖ Boundary |

## Gateway #7 — Per-OS RAM Acquisition

> The whole capture pipeline is built. Its real-run leg has **never executed** because no acquirer
> binary is shipped — every physical capture returns an honest "acquirer not provisioned" fact.

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| ✅ Ship the acquirers | ~~Actually makes memory capture work at all~~ | **DONE (verified 2026-08-05).** AVML (Linux x86-64 ELF, 7.5 MB) and WinPmem (Windows x86-64 PE, 5.2 MB) are embedded at `src/ForenSight.Modules/Resources/{avml,winpmem.exe}` and their SHA-256s match the Ed25519-signed `forensight-acquirers.manifest` exactly | ~~🔥 Critical~~ |
| ✅ Acquirer output mode | ~~Stops a capture silently producing an empty file~~ | **DONE (verified 2026-08-05).** The stdout-streaming assumption is gone: AVML uses positional dest (`avml [--compress] <dest>`) and WinPmem uses `--format raw -o <dest>` (`RamAcquisitionModule.cs:131,153`); `MemoryAcquirerRunner` hashes the *persisted file* (`:225`), with the 0-byte floor retained as a safety net | ~~🔥 Critical~~ |
| ✅ Real RAM-size probe | ~~Stops the tool refusing a capture it could have done~~ | **DONE 2026-08-10 (A6).** `RamCapacityCheck.ProbePhysicalRam()` probes `GlobalMemoryStatusEx.ullTotalPhys` / `sysctlbyname hw.memsize` / `/proc/meminfo MemTotal`, with the GC view kept only as a self-labelling fallback; size + probe source disclosed in the footprint line and the `physical_ram_bytes`/`physical_ram_source` manifest fields. Real-host verified on macOS: 8,589,934,592 B, byte-exact vs `sysctl -n hw.memsize` | ~~🟠 High~~ |
| ✅ Capture manifest UI | ~~Lets the investigator open the memory image from the report~~ | **DONE (built `2999911`, render-verified 2026-08-10 in A6).** `ram-manifest.js` renders the manifest card + sibling-file `<a download>` button; verified in headless Chromium that the href resolves to the real sibling image (200, exact bytes) with no page errors | ~~🟠 High~~ |
| 🔴 Driver footprint fields | Proves in court exactly what the kernel driver did | Structured service name, driver load **and unload** timestamps, `HKLM\...\Services` / `/proc/modules` delta, post-capture "driver unloaded" entry. Only the load side is disclosed today, in prose | 🟠 High |
| 🔴 LiME fallback | Captures Linux memory when the normal route is locked down | LiME `.ko` module-load path for when AVML's `/proc/kcore` → `/dev/crash` → `/dev/mem` are all restricted. Per-kernel-build burden is why it was deferred | 🟡 Medium |
| 🔴 Windows minidump | Salvages something when a full capture is blocked | Real selective-process `MiniDumpWriteDump` on the HVCI/VBS driver-block path. Today it emits a degraded fact and no dump | 🟡 Medium |
| 🔴 AFF4 / .dmp output | Writes memory images other tools can open | Additional output formats. Raw `.mem` (Windows) and LiME (Linux) only today | 🔵 Low |
| 🔴 Dump analysis | Reads what was inside the captured memory | Volatility-style parsing. v1 is capture-only; all analysis is a future gateway | 🟡 Medium |
| 🟡 FAT32 size check | Warns before a >4 GB capture fails halfway | Pre-check max **file** size on the output media, not just free space | 🔵 Low |
| 🟡 Plausibility floor | Rejects a capture too small to be real memory | Needs the real binary's minimum-size behaviour. Only a hard 0-byte floor ships | 🔵 Low |
| 🟡 SeDebugPrivilege | Lets lsass dumps actually work for admins | Enable the privilege before `MiniDumpWriteDump` — admins have it present but disabled. Fails cleanly today | 🔵 Low |
| 🟡 ARM64 Linux acquirer | Captures memory on ARM Linux targets | Embedded binaries are x64-only; needs an aarch64 AVML (multi-arch provisioning) | 🟡 Medium |
| 🟡 Download-link guard | Defensive hardening of the report's download link | Reject `.`/`..` segments in `relativeHref`. **Not attacker-reachable** (tool-generated filenames only) | 🔵 Low |
| 🟡 noexec detection | Handles USB media mounted no-execute | Authoritative detection needs an exec-attempt probe. Currently only FAT-formatted media diverts to `/dev/shm`; other cases degrade cleanly | 🔵 Low |
| ➖ macOS physical RAM | — | Impossible on Apple Silicon (SIP/Secure Boot; OSXPmem dead). Honest "unsupported" fact is emitted, never a fake image | ➖ Boundary |

## Gateway #8 — Licensing

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Real signing keys | Stops the shipped product trusting a forgeable dev key | Generate the real Ed25519 keypair, content key and fingerprint salt on an offline signing station; swap the committed **dev placeholders** (`license-pubkey.bin`, `entitlements.bin`, acquirer manifest); define key rotation; apply Authenticode + macOS codesign/notarization | 🔥 Critical |
| ✅ Release guard | Makes it impossible to ship with the dev key by accident | **BUILT 2026-08-06.** `Directory.Build.targets` → `ForenSightReleaseAnchorGuard`: on `publish -c Release`, hashes all four embedded anchors and aborts (`error FSG8001`) if any still matches the committed dev placeholder. Fires before any file lands in `-o`. Ceiling: does not catch a *locally regenerated* dev key | ✅ Done |
| ✅ Licence file picker | Lets an operator load a licence from anywhere, with a clear refusal message | **DONE 2026-08-07/10 (A5).** Shared `ScanSession.EffectiveLicensePath` (single owner, `LicensePathChanged` event — no cached copies after a code-review fix) + native `IStorageProvider.OpenFilePickerAsync` picker on both the Licensing tab and the Live Scan refusal banner (`HighRoseBrush` rose token, no blur — corrected from an initial Critical/CSAM-red mistake). An unreadable licence file resolves to a clean `LicenseStatus.Malformed` refusal, not an unhandled exception. Real-host verified: missing / valid-at-non-default-path / expired licence all render distinctly, including a retry sequence with no tab/gate divergence | 🟠 High |
| 🟡 Win/Linux serial readers | Binds a licence to a USB stick on Windows and Linux | `Win32_DiskDrive` / sysfs readers are parser-tested against fixtures only — never run on real hardware. They degrade cleanly on the wrong OS | 🟠 High |
| 🟡 Exact serial mapping | Binds precisely to the right disk behind a USB bridge | Cross-bus (USB-SATA/NVMe) mount→controller mapping. Internal APFS falls back to the host's sole storage serial, disclosed | 🟡 Medium |
| 🟡 Empty-entitlement report | Says "your licence allows nothing" instead of showing a successful empty scan | A valid licence with an unlisted tier resolves to zero modules and completes as ordinary success. Should report distinctly (fails closed, so nothing leaks) | 🟡 Medium |
| ⚫ Self-hash check | Detects a patched binary at launch | Signature-region-excluding in-process self-hash. OS code-signing is the primary tamper layer; this is documented defence-in-depth | 🔵 Low |

## Gateway #11 — Deleted-File Recovery

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| ✅ FileVault deleted files | Recovers deleted files on an encrypted Mac — i.e. most real Macs | **BUILT + committed 2026-08-06** (`e608d10`…`9ed61d7`). Snapshot mount-and-diff: mounts a local APFS snapshot read-only (`mount_apfs -o ro,nobrowse -s`) off-target and diffs each snapshot path against the live tree via per-path `CheckLiveness`, so an incomplete walk under-reports and never fabricates. Real-host no-fabrication run passed. **Requires external `--output` media.** RAW-tier blockers B1/B2 remain — see GATEWAY-TRACKER.md Part D | ✅ Done |
| ✅ Folder → device resolve | Lets `--target /some/folder` work for deleted-file recovery on macOS | **BUILT 2026-08-06.** `MacDeletedCollector.ResolveTargetAsync` resolves a directory target via `stat -f %Sd` → `diskutil info` → container ref + validated mount point. The `stat` route is required: walking up to the nearest diskutil-recognised ancestor lands on `/` (System volume) while `/Users` is physically on the Data volume via firmlink | ✅ Done |
| 🔴 QuickLook thumbnails | Shows a picture of a file the suspect deleted, even when the file itself is gone forever | Parse the per-user QuickLook thumbnail cache (`index.sqlite` + `thumbnails.data` under the darwin user cache dir) and flag entries whose source path no longer exists. **The highest-yield deleted-file evidence on a Mac with no snapshots** — needs no snapshot, no mount, no target-state mutation. Spec drafted 2026-08-05 as a Gateway #11 feature (`deleted-file-recovery-quicklook-thumbnails.md`), NOT its own gateway | 🔥 Critical |
| 🔴 UsnJrnl + HFS+ | Two more sources of deleted-file evidence | Windows `$UsnJrnl` parser and HFS+ tier | 🟡 Medium |
| 🟡 Multi-level B-tree | Recovers deleted files on large Mac volumes, not just small ones | Full multi-level APFS B-tree descent. Single-leaf trees resolve today; large volumes under-report (disclosed) | 🟠 High |
| 🟡 Parser hardening | Survives a deliberately corrupted disk structure | Out-of-bounds hardening in the MFT / ext4-inode parsers. Contained today by the per-collector catch plus footprint disclosure | 🟡 Medium |

## Gateway #12 — Unallocated-Space Carving

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🟡 Fragmented file carve | Recovers a deleted file that isn't stored in one piece | **BUILT 2026-08-07 for CRC-bearing formats (PNG).** Bifragment gap carving anchored on the end marker; a join is emitted ONLY when the format's own CRC-32 confirms it. Formats with no such checksum (JPEG, GIF, PDF, ZIP, TIFF, SQLite, WAV) are deliberately NOT stitched — a plausible-looking join would be fabricated evidence. Three-plus fragments still unsupported | 🟠 High |
| ✅ Free-space-only scan | Carves far faster by skipping space still in use | **BUILT 2026-08-07** — `AllocationMap` reads FAT16/FAT32/exFAT maps (bare or MBR-partitioned) and the carver scans only those extents, behind opt-in `--carve-free-space-only`. FAILS OPEN to a full-surface scan + disclosure on any map it cannot read. GPT/NTFS/ext4/APFS maps still deferred | 🟠 High |
| ✅ Streaming device carve | Carves a whole disk without loading it into memory | **BUILT 2026-08-07** — `SignatureCarver.Carve` takes a `Stream`; sliding window + targeted forward footer search, chunked copy-while-hashing on extraction. The 2 GB in-memory cap is gone | 🟠 High |
| 🔴 PhotoRec signatures | Recognises far more file types when carving | Expand to a PhotoRec-scale signature set, and add structure walkers (today only PNG + JPEG have one; the rest still rely on footer search + a length sanity check) | 🟡 Medium |
| 🟡 Over-carve tightening | Stops headerless formats grabbing far too much data | Signatures with no footer/length carve to the max window, bounded by the 5 GB / max-files caps and disclosed | 🔵 Low |

## Gateway #13 — Filter Search

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| ⚫ Filter in the desktop app | Lets the investigator filter results live during a scan, not only in the report | **SKIPPED by user decision 2026-08-07 (A4).** The matching engine (`FactFilter`/`SmartMatch`) is built, shared and ready, and already used by the report. STALE CLAIM CORRECTED: Gateway #17's live facts grid (2026-07-31) was deliberately REMOVED by Gateway #18 (2026-08-01) — binding ~40k facts froze the scan window — and replaced with an aggregate module/sub-artifact count readout with no per-row surface. Report already covers the need; not worth rebuilding a removed grid for it. See `CAPABILITY-GAPS.md` A4 note | 🟠 High |
| 🟡 Thesaurus recall | Makes smart search understand more words | Extend `thesaurus.json` (~24 DFIR concept groups). Data-only — no code change. Deliberately curated, not an embedding model | 🔵 Low |
| 🟡 CLI filter limits | Stops a broad query flooding the terminal | Add `--limit` / `--json` to the `filter` verb | 🔵 Low |

## Gateway #14 — Encrypted-Content Sweep

> **Not yet built — gateway drafted, awaiting your approval.** The only outstanding gateway.

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Sweep any folder | Finds encrypted files wherever you point the tool | Today's triage rides the **catalog-driven** file-category walk, so it only looks in known high-value dirs and removable volumes. Verified: encrypted files in `/tmp` were invisible. Needs arbitrary-`--target` / whole-filesystem reach | 🟠 High |
| 🔴 Small encrypted files | Catches an encrypted document, not just an encrypted disk image | Archive-bit and entropy body-reads are gated to files **≥ 5 MB**, so a 200 KB encrypted ZIP, a GPG'd document or an encrypted Office/PDF slips through | 🟠 High |

## Gateway #15 — OS Filesystem & System Artifacts

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🟡 **macOS firmlink path bug** | Makes already-built macOS artifact readers actually find their data instead of silently finding nothing | **FSEvents half FIXED + committed 2026-08-06** — `FsEventsCollector` no longer hardcodes `/.fseventsd` (which exists on no current Mac: the store is on the Data volume and, unlike `/Users`, is NOT firmlinked to `/`); it now resolves the Data volume rather than assuming a root-level path. **STILL OPEN: the audit of every OTHER hardcoded root-level macOS path** — `.Spotlight-V100` and `.DocumentRevisions-V100` were both confirmed MISSING at `/` and present on Data, and have not been swept. Note the collector's empty result was a *legitimate* outcome, so nothing failed for a week — this is the Real-Host Verification Gate's founding case | 🔥 Critical |
| 🔴 **FSEvents parser yields ZERO on modern macOS** | Makes the existing FSEvents collector actually produce records instead of nothing | **MEASURED 2026-08-06 on the real host: 174 log files read, `0` facts produced.** Path bug fixed (it now reads `/System/Volumes/Data/.fseventsd`), but `FsEventsParser` accepts only `1SLD` (DLS1) / `2SLD` (DLS2) and the **first page signature of every real file is unrecognized** — `FsEventsParser.cs:115` already anticipated "a future DLS3+ format". Not a single record parses. **Everything FSEvents-related is blocked on this**, including the approved-in-principle Live tier below. Needs the real page format identified, then parser support | 🔥 Critical |
| 🔴 FSEvents as deleted-file evidence | Answers "what was deleted" on a Mac with NO snapshots — the common case | `FsEventsParser` already decodes `Removed` (0x02) / `Renamed` (0x08), i.e. macOS's own log of deletions **with paths, needing no snapshot**. But it runs only in `MacArtifactsLabModule` (Lab-gated, never on-scene) and emits `event_flags_raw: 0x00000002` into a generic artifact list rather than surfacing as deleted-file evidence. Mostly re-wiring, not new parsing. Blocked on the firmlink fix above — the collector currently reads nothing | 🟠 High |
| 🔴 Windows event logs | Reads the Windows security/system event log — a core DFIR source | EVTX parser. Deferred because no offline-mirrorable library exists and hand-rolling binary-XML was judged too risky to do implicitly. **Likely wants its own gateway** | 🟠 High |
| 🔴 Spotlight metadata | Recovers what a Mac indexed about every file | Spotlight store parser. No official spec — only a fragile reverse-engineered format | 🟡 Medium |
| 🔴 macOS unified logs | Reads modern macOS system logs | Chunked, compressed, cross-referenced format — a bigger lift than Spotlight | 🟡 Medium |
| 🟡 Compressed journald | Reads the compressed parts of Linux system logs | XZ/LZ4/ZSTD decoders. No offline codec available, so compressed objects are disclosed and skipped, never guessed at | 🟡 Medium |

## Report & Desktop GUI (cross-cutting)

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🟡 Secret-key masking | Masks `pin`, `token`, `credential`, `ssh_keys` in exports, not just password-shaped keys | Widen `SENSITIVE_KEY_PATTERN`. On-screen masks nothing by locked product policy — this affects CSV/JSON export only | 🟠 High |
| 🟡 Partial-run disclosure | Makes it obvious when some modules failed rather than looking like a narrow scan | `ModulesRun` lists only successful collectors. Needs a distinct FootprintKind or summary flag | 🟡 Medium |
| 🟡 Large-report performance | Keeps the report smooth at tens of thousands of facts | Lazy-build detail-row DOM (currently eager at ~18k+ facts) | 🟡 Medium |
| 🟡 Date-filter timezone | Stops untimed rows being silently dropped by a date filter | Local-vs-UTC midnight skew in the report date filter | 🟡 Medium |
| 🔵 Malformed-hash guard | Stops a bad URL fragment blanking the report | `try/catch` around `router.js`'s `decodeURIComponent` | 🔵 Low |

## Provisioning & Packaging (§17)

| Feature | What it does | Technical requirement | Priority |
|---|---|---|---|
| 🔴 Ship the databases | Makes keyword, hash and YARA matching useful out of the box | Actually bundle NSRL known-good, abuse.ch known-bad, default keyword lists, curated YARA rules, OUI table and the per-OS `yara` binary. Loaders are built and tested against **synthetic fixtures only** — no real data is embedded. Licence review (NSRL public-domain, abuse.ch terms, per-rule source) is part of this | 🔥 Critical |
| 🔴 NativeAOT verification | Proves the shipped binary leaves nothing on the target | Verify the single-file NativeAOT publish extracts no native libraries to the target's temp | 🟠 High |

---

## Summary by priority

| Priority | Count | The short version |
|---|---|---|
| ✅ Done | 6 | #7's two acquirer rows (2026-08-05) · #8 release guard · #11 FileVault mount-and-diff + folder→device resolve · #16's A1 severity-chart fix (2026-08-06) |
| 🔥 Critical | 5 | Real signing keys (signing-station task, now **enforced** by the release guard) · ship the databases (provisioning task) · QuickLook thumbnails · **FSEvents parses 0 records on any modern Mac** · the remaining macOS firmlink path audit. Only the last three are coding work |
| 🟠 High | 24 | Genuine capability gaps against tier-1 tools — browser secrets, deleted history, NSRL-scale hashsets, fragmented carving, EVTX, encrypted-content reach |
| 🟡 Medium | 26 | Depth, hardening and native-read work |
| 🔵 Low | 19 | Polish and defensive-only items |
| ➖ Boundary | 4 | Permanent — do not build |
| **Total** | **79** | 69 queued, 6 done, 4 permanently out of scope |

**Suggested order:** every 🔥 first (they are the "the feature does not actually work yet"
clusters), then Gateway #14 since its review is already drafted and waiting, then the 🟠 rows
grouped by gateway so one round touches one subsystem.

> ⚠️ **This ledger drifts, in both directions.** Two of the six 🔥 rows were found already-built on
> 2026-08-05. A further sweep on 2026-08-06 (every corrected row re-read in source) closed four more
> and found the opposite failure too: FSEvents was ticked as *built* while parsing 0 records on any
> real Mac. **Verify a row against current code before planning work against it**, and update all
> three ledgers together — this file, `DEFERRED-FEATURES.md`, and `GATEWAY-TRACKER.md` are one ledger
> in three views and only diverge when one is edited alone. The 🟠 tier is still only spot-checked.

> **Note on the two remaining non-code criticals.** *Real signing keys* cannot be completed in this
> repo by design — the Ed25519 private half must be generated on an offline signing station and never
> enter version control; what belongs here is the **Release guard** that makes shipping the dev key
> impossible — **that guard is now built** (2026-08-06), so *Real signing keys* is reduced to a pure
> signing-station checklist item. *Ship the databases* needs real NSRL / abuse.ch / YARA / OUI
> downloads plus a licence review — a provisioning session, not a coding one. The critical tier now
> closes with **FileVault recovery**, with the other two tracked as packaging checklist items.
