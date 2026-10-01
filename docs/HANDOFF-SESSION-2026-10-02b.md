# Handoff — 2026-10-02 (b): Linux done, RAM speed next, then Windows verification + Lab

Read `docs/HANDOFF-SESSION-2026-10-02.md` first for the method, the access recipes and the Windows
Live results. This document picks up where that one stopped.

**Operator's working rule for this programme:** make ALL the changes first, then ONE final
verification run per OS. Don't re-run scans after every small change.

## 1. Order of work for the next session

1. **RAM capture speed (Windows first, then Linux).** §3. Do this BEFORE any Windows verification run.
2. **Windows Live verification**, with and without `--capture-ram`. §4.
3. **Windows Lab verification**, including the new parallel noise classifier. §4.
4. **The operator opens the GUI** and checks the §5 list.
5. Lab work on Linux (and macOS if wanted), using the same method.

The T7 (`exFAT`, `E:` on Windows) currently has fresh builds of THIS session's code in
`ForenSight\dev-x64` (CLI) and `ForenSight\dev-gui` (GUI); `dev-t7.forensight` is beside both.
`ForenSight\dev-osx` holds a macOS CLI. Rebuild and recopy after the RAM changes.

## 2. What this session did

### Results so far

| OS | Live (no RAM) | With RAM | Notes |
|---|---|---|---|
| Windows (laptop, on AC) | 41–43 s (was 133 s) | ~3.5 min — RAM 142 s for 10.76 GiB | previous session |
| Linux (VM, 2 cores, 3.3 GiB RAM) | **26.4 s** (was 30.5 s) | **50.8 s** — RAM 34.8 s for 3.45 GiB | this session |
| macOS (operator's Mac) | **14.6 s** | n/a — Apple Silicon has no physical RAM image | already fast; operator: leave it |

Linux fact parity, checked sub-artifact by sub-artifact (`perf-live-01` → `perf-live-03` on the VM):
- **Auth / Logons (journald):** 6,971 → 8,206. All but 3 of the old rows are still present unchanged. Of those 3, two are the old run's own sudo launch (live churn) and one is the same sudo row now merged with 5 records instead of 3. The 1,238 new rows are what the 500k cap used to cut off.
- **ext4 Journal (Deleted):** −6. The journal ring moved between the two runs.
- **Connected Devices (ARP):** +1, live churn.

### Code changes (all committed with this handoff)

| Change | Where | Measured |
|---|---|---|
| ext4 jbd2 walk reads the journal in 1 MiB contiguous runs (not a seek + 4 KiB read per block) | `LinuxDeletedCollector.JournalWindow` | Deleted Files 23.8 → 8.2 s, together with the next three rows |
| Dirent name accepted or rejected on raw bytes before any UTF-8 decode (exactly equivalent; it was decoding at nearly every offset of every block) | `LinuxDeletedCollector.AcceptNameBytes` | (included above) |
| Live-tree directory cross-reference: parallel level walk, early stop once every wanted inode is found | `ResolveDirectoriesAgainstLiveTree` | (included above) |
| journald: `journalctl`-style field match. Only entries carrying a matching `_COMM` / `SYSLOG_IDENTIFIER` / `_SYSTEMD_UNIT` are built, and uncompressed DATA objects are decoded only when such an entry uses them | `JournaldParser.JournalMatch`, `JournaldCollector.ReadEntries(match)`, `LinuxAuthCollector.JournaldAuthMatch` | Auth 13.8 → 3.8 s, and no more 500k-cap truncation |
| journald files parsed in parallel batches (one file per core), merged in file order | `JournaldCollector.ReadEntries` | |
| File hashing in parallel (up to 4 cores, 64-file batches), emitted in candidate order | `FileHashProvider.ComputeHashFacts` | Shared by Windows, macOS and Linux. Live System on macOS spent 8.5 s hashing serially |
| Linux Wi-Fi (`nmcli`) and firewall (`ufw`) spawns overlap with the other reads, started only AFTER the process/socket snapshot | `LinuxLiveIocCollector` | |
| **Noise classifier in parallel** (pure verdict per fact, tallied in fact order) | `NoiseClassifier.Decide` | **NOT measured.** The Windows Lab run had a ~220 s silent gap ending at the "Noise classification … 799,539 facts" line |
| RAM ring shows GiB through the odometer | `LiveScanViewModel.StepRamRing` | committed earlier in `147b266` |
| Deleted Files picker: each user's Desktop/Documents/Downloads/Pictures pre-ticked | `ModuleSelectionViewModel.SetScanRoots` | committed earlier in `147b266` |

Checked and NOT a problem on Linux: repeated reads of the same file across modules. Only `dpkg.log` (two modules, a few KB) and the raw device's three superblock probes repeat. Linux has no equivalent of Windows' SYSTEM hive ×4 or 1 MiB-per-MFT-record problems.

### Report changes (built into `Resources/template.html`, NOT yet looked at in a browser)

- **RAM Capture Manifest:**
  - The mechanism is one `Label: value` per line, rendered as a key/value list (`ram-manifest.js` `mechanismRow`).
  - Testing and verification details are removed from both the mechanism and the footprint text.
  - The footprint disclosure is a short professional summary.
  - "Cleanup" is used deliberately instead of the operator's suggested "Zero-footprint": loading a driver leaves recoverable traces, and the report must not claim otherwise.
- **Scan Integrity footprint log:**
  - Cells clip with "…" (Module column has a tooltip) instead of spilling into Detail.
  - Columns are resizable by dragging (`makeColumnsResizable`).
  - An entry-count pill sits beside the title.
  - A search box with "Showing X of N entries".
- **"About this artifact" box under every sub-module title:**
  - Native `<details>`, open by default.
  - Contents: a one-line summary, "What you will see" bullets and "Why it matters".
  - Text is in `src/report-template/src/modules/sub-artifact-briefs.json`, keyed by exact SubArtifact name: 159 entries across all three OSes, Live and Lab.
  - **A new sub-artifact needs an entry here**; with no entry the box simply does not render.

## 3. RAM capture speed — DO THIS FIRST

Operator: Linux captured 3.45 GiB in 35 s, Windows 10.76 GiB in 142 s. Windows has 2× the RAM but
is 4× slower per GiB. Find out why, research how the tier-1 tools do it, make it faster, and only
THEN run the Windows Live verification.

### How it works today (read before changing anything)

**Windows** (`native/winram`, loader `loader/forenram.cpp` `dump` around line 470–560; driver `driver/forenram.c`):
- One thread does everything strictly in series: `DeviceIoControl(IOCTL_FORENRAM_READ)` copies 1 MiB with `MmCopyMemory`, then `SetFilePointerEx` + a synchronous `WriteFile` of that 1 MiB, then the next chunk. **Reading and writing never overlap.**
- The chunk size is `FORENRAM_MAX_READ = 1 MiB` (`include/forenram_ioctl.h:36`), which the driver also enforces.
- The output is opened with `FILE_FLAG_SEQUENTIAL_SCAN` (a read hint, meaningless for writing) and is buffered, so 10 GiB passes through the system file cache on an 8 GiB machine.
- The loader prints its own `wrote … in X s (Y MiB/s)` line to stdout, **which the C# runner throws away**. We therefore have no read-vs-write split for the Windows capture.
- **After** the loader exits, C# re-reads the whole image from the T7 to hash it: `MemoryAcquirerRunner` → `ImageHasher.HashFileAsync`, about line 366. The previous session measured 70 s write + 42 s hash for 10.76 GiB.

**Linux:** AVML (vendored binary) writes the image, then the same C# hash runs over the persisted file afterwards.

### Leads, in order of expected gain

1. **Hash while the image is being written, not afterwards** (both OSes). Today the hash is a second full pass over the image after capture.
   - **Option A — tail-hash (recommended):** C# follows the growing file and hashes behind the writer. The pages are still in cache and the read overlaps the write. This keeps the CURRENT forensic statement, "hashed over the PERSISTED file", which matters in court. There must be a final pass to EOF after the acquirer exits.
   - **Option B — hash inside the loader:** hash the bytes in its buffer (DumpIt and WinPmem compute the hash during acquisition). Faster still, but it hashes what was SENT to disk, not what is ON disk. That is a wording and forensic-claim change, so **ask the operator** before choosing it.
   - Expected gain: most of the 42 s on Windows.
2. **Overlap the read and the write in the loader:** a double buffer, with one thread doing `MmCopyMemory` reads and another doing writes, or overlapped `WriteFile`.
3. **Larger chunks** (4–16 MiB) to cut IOCTL and syscall count. This needs a driver change + rebuild + re-sign (`native/winram/build.cmd`, test-signing cert; see `native/winram/TODO.md` for the toolchain notes). Keep the "request lies wholly inside one range" check.
4. **Write without the file cache:** `FILE_FLAG_NO_BUFFERING` + `FILE_FLAG_WRITE_THROUGH` with sector-aligned buffers (`VirtualAlloc`), so a 10 GiB stream does not evict the target's own cache. That also matters forensically, since we are disturbing less of RAM while capturing it.
5. **Capture the loader's own throughput line into the footprint** (stdout → footprint) so every run states its read and write MiB/s. Do this first; it is the measurement that tells you which of leads 2–4 matter.
6. Check the T7's real sequential write speed on the laptop, to know the ceiling. exFAT on a USB 3 SSD should manage several hundred MB/s; the current 157 MB/s average looks well below that.

### Constraints that must survive the change

- The image is still written ONLY to external media, and FAT destinations are still refused.
- The hash in the manifest is still SHA-256 + MD5 of the complete image. If Option A, assert the final hashed length equals the file length.
- The driver change is a security-sensitive change: it is our own signed kernel driver (Gateway #7 / §8). Rebuild, re-sign and re-verify on the real laptop: capture → `sc query forenram` shows no service left behind → recorded SHA-256 reproduces against the file → no Defender detection.
- Order of volatility: RAM still runs first and alone.

## 4. Windows verification (after §3)

The operator moves the T7 to the Windows laptop. **It must be on AC power**: `powershell (Get-CimInstance Win32_Battery).BatteryStatus` must be 2.

1. **Live without RAM, Live with RAM.** Compare against `windows_live_optimize_test` and `perf-08`/`perf-09`:
   - Per-module and per-tier timings.
   - The RAM write-vs-hash split.
   - Fact counts per (ModuleId, SubArtifact).
   - **Do not pass `--all-filesystem-records`.** The operator's last GUI run had it on: Deleted Files walked the whole volume, hit the 200k cap and slowed every other module.
2. **Full Lab.** Compare against `windows_lab_test_01` (37 min):
   - Before: 1,537 s of collection, 611 s analysis, 78 s report write.
   - Check the per-analyzer `finished in` lines. The noise classifier now runs in parallel, and Keyword Hits had last session's parallel + dedupe fixes, which `windows_lab_test_01` predates.
   - Then go through handoff 10-02 §5.2 in order: Document Text OCR (measure the `OMP_THREAD_LIMIT` fix; the recall rule is the operator's, so ask before loosening it), Carving, Browser Lab recovery, report write.
3. Timing script: copy the `timing.py` idea from this session. Parse `footprint.json`, pair each `Collector 'X' started` / `finished` line, and print the `tier —` and `Analyzer … finished in` lines. Facts are JSON Lines; compare the `(ModuleId, SubArtifact)` counters.

## 5. GUI checklist for the operator (Windows)

Double-click `E:\ForenSight\dev-gui\ForenSight.Gui.exe` and pick `dev-t7.forensight` in Licensing. Check:
- The scope step defaults to C: and the T7 is labelled "ForenSight drive".
- **Module screen:**
  - Folder pickers are grouped by drive.
  - **Deleted Files** has the user folders pre-ticked, and its header reads "N of M folders", changing as boxes are ticked.
- **Live scan screen:**
  - "Verifying licence" appears, and the licence step no longer adds ~5 s.
  - Every count rolls (odometer).
  - The running sub-module line is shown.
  - **The RAM ring's GiB value rolls** during "MEMORY WRITTEN" and then "MEMORY HASHED".
- **Report:**
  - The RAM card's mechanism list, with no testing text.
  - The footprint log's count, search, resizing and clipped Module column.
  - The "About this artifact" box on several sub-modules.

## 6. Access

Same as handoff 10-02 §6. Plus:
- **Linux VM:** `ssh priyanshu@172.16.247.129` (2 cores, aarch64, passwordless sudo). This session's builds are in `~/perf-cli` (old baseline) and `~/perf-cli2` (new). Licence `~/vm-dev-lab.forensight`, sidecar `~/sidecar`. Runs are `~/perf-live-01` (baseline), `-02` and `-03` (with RAM).
- **Mac:** the run is `/Volumes/exFAT/ForenSight/cases/mac-live-perf-01`. Needs `sudo` (no passwordless sudo, so the operator runs it).

## 7. Paste-ready briefs

**Brief R — RAM capture speed (do first).**
> Read docs/HANDOFF-SESSION-2026-10-02b.md §3. Windows RAM capture takes 142 s for 10.76 GiB; Linux 35 s
> for 3.45 GiB. First make the loader's own throughput line (read/write MiB/s) reach the footprint so the
> split is measured. Then implement hash-while-writing as a tail-hash over the persisted file in
> MemoryAcquirerRunner (Option A — keep the "hashed over the persisted file" claim; ask the operator
> before considering in-loader hashing), and overlap read/write in native/winram/loader with a double
> buffer and unbuffered aligned writes. Larger driver chunks only if the measurement says the IOCTL count
> matters — that is a driver rebuild + re-sign + real-host re-verification (no service left, hash
> reproduces, no Defender hit). Research DumpIt/WinPmem/Magnet RAM Capture/AVML for how they pipeline.
> Unit-test the tail-hash (synthetic growing file); real-host numbers come from the single verification
> run in Brief W.

**Brief W — Windows verification (after R).**
> Read docs/HANDOFF-SESSION-2026-10-02b.md §4–5. Operator has the T7 on the Windows laptop on AC. Publish
> the CLI and GUI (Debug -p:Optimize=true win-x64, whole folder) to E:\ForenSight\dev-x64 / dev-gui. Run
> Live without RAM, Live with RAM, then a full Lab. Report per-module/tier/analyzer timings and fact
> parity against windows_live_optimize_test and windows_lab_test_01, then walk the operator through the
> GUI checklist. Then attack the remaining Lab costs per handoff 10-02 §5.2.
