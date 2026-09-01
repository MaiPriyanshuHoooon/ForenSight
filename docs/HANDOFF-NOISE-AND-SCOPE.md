# Handoff — forensic noise, collection scope, and the report bottleneck

**Opened:** 2026-09-01 · **Base commit:** `274aeca` · **Target:** Windows 11 ARM64 VM,
`Priyanshu@172.16.247.128`, `C:\forensight\` (triage.exe, vm.lic FULL, sidecar, seeded).

Read `CLAUDE.md` first, especially the **Real-Host Verification Gate** — three findings below were
invisible to a green test suite and only appeared in real output.

---

## 1. The governing decision (already made — do not re-litigate)

Gateway #19 (`docs/gateways/triage-noise-reduction.md`) originally locked **Q1: never exclude at
collection; `facts.json` is always complete.** That is **REVERSED**, recorded as **§6** of that file:

- Collection is now **targeted artifact collection**.
- **Forensic noise is dismissed at collection and never written to `facts.json`.**
- The report cap stays **5,000 facts per sub-artifact**; facts over the cap still go to `facts.json`,
  which now means *the complete record of the targeted collection*, not *everything walked*.

**Any dismissal rule must meet all four constraints (§6.3)** — these are binding, not advice:
1. Keys on what an artifact **provably is**, never where it sits (the KFF/NSRL posture §1 endorsed).
2. Counted and disclosed per sub-artifact in the footprint log; silence means nothing was dismissed.
3. Reversible from the CLI, so no artifact is permanently unreachable.
4. Never outranks a severity floor.

---

## 2. What is already built

| Commit | What |
|---|---|
| `8cb839b` | Scan-pipeline perf **and** `ServicingArtifactFilter` |
| `99ca607` | Gateway #24 — collection scope (PROPOSED, awaiting decision) |
| `05b3bcd` | Gateway #19 §6 — the Q1 reversal above |
| `274aeca` | `Lznt1.cs` — NTFS decompression, **decoder + tests only, NOT wired** |

`ServicingArtifactFilter` (`Modules/Common/`) dismisses Windows component-store artifacts
(`.cat`/`.manifest`/`.mum`/`.mui`/`.cdf-ms`, vendor identities like `~31bf3856ad364e35~arm64~~10.0.…`)
and this tool's own `forensight-content-scratch-*`. Wired into all three whole-volume NTFS walks, on by
default in **CLI and GUI** (one `ScanRunner`), opt-out `--keep-servicing-artifacts`.

**Test suite: 1830/1830 green at `8cb839b`; +7 LZNT1 tests at `274aeca`.**

---

## 3. Measured noise (2026-09-01 sweep, 683,569 facts, `/Volumes/exFAT/windows-test-2026-09-01/facts.json`)

| Sub-artifact | Facts | Servicing churn | Note |
|---|---:|---|---|
| File Activity Timeline | 310,672 | 62.4% | |
| **NTFS `$MFT` (Deleted)** | 200,000 | **99.99%** | **correctness bug** — see below |
| NTFS `$UsnJrnl` | 165,837 | 54.2% (+13.8% `.tmp`) | |
| Event Record | 3,493 | 58.6% one channel | see §4 — different root cause |

The deleted-files finding is not volume, it is **correctness**: the module exists to recover deleted
*user* content, and its 200,000 cap was fully consumed by WinSxS servicing deletions before the walk
reached a single user document.

---

## 4. NEXT TASK — finish the event-log fix (in this order, the order matters)

**Do not filter Event Records first.** The footprint proves the collector is reading the wrong half:

- **180** `*.evtx` refused by the raw reader — `$DATA is Compressed`
  (`WindowsRawVolumeReader.cs:383` refuses `Compressed` outright).
- **135** of those then failed the API fallback — *"being used by another process"* (EventLog service).
- Among them **`Security.evtx`, `System.evtx`, `Application.evtx`** — where every high-value event ID
  lives. All 3,493 records collected came from the ~45 channels that were neither compressed nor locked.

Filtering first would dismiss the diagnostic channels, read nothing from the good ones, and report a
clean **empty** result — the exact indistinguishable-failure mode the Verification Gate exists to catch.

### 4a. Wire `Lznt1` into `WindowsRawVolumeReader` (decoder is done and unit-tested)

Refusal sites: **line ~262** (unnamed `$DATA`) and **line ~383** (named streams, `Disallowed`).
Keep refusing `Encrypted`; allow `Compressed` through a decompressing path.

NTFS layout: the VCN space is divided into **compression units** of `2^CompressionUnitSize` clusters
(**16 clusters / 64 KB with 4 K clusters — universal on shipping NTFS**). Per unit, from
`AccumulateRuns` output (`(LengthClusters, StartLcn)`, `StartLcn == -1` means sparse):
- fully allocated → copy raw;
- partially allocated (allocated clusters first, sparse padding to 16) → read the allocated clusters,
  `Lznt1.Decompress(bytes, cuClusters * clusterSize)`;
- fully sparse → zeros.

⚠️ **EZ's MFT library does not expose `CompressionUnitSize`** (confirmed: no such getter in
`MFT.dll` 2026.5.1). Either hand-parse it from the non-resident attribute header or assume 16 clusters
**and disclose the assumption**. Do not silently guess.

**Real-host verification (mandatory, and there is a perfect oracle):** the ~45 compressed-but-*unlocked*
`.evtx` can be read BOTH ways. Read each via raw+decompress and via the file API and assert
**byte-identical**. Then confirm `Security.evtx` yields records at all.

### 4b. Then the Event Record target list

Only after 4a, or you will be tuning a collector that cannot see its own evidence.
Codified high-value set: **4624, 4625, 4634, 4647, 4648, 4672, 4688, 4698, 4702, 4720, 4728, 4732,
4768, 4776, 5140, 5145, 1102, 4104**, plus Sysmon, plus `7045`/`7034`/`7036` in System.
Live tier already curates 8 channels (`EventLogChannels.Live`) — leave it alone. The Lab tier takes
every `*.evtx`; that is where the target list goes, under the §6.3 constraints.

---

## 5. Then — the other heavy-module work

- **`$MFT` timeline and deleted walks emit NO PATH.** Fields are `file_name` + `parent_record_number`
  only. Two consequences: an examiner **cannot locate any file** the timeline reports, and
  **the entire Gateway #19 noise classifier is inert on 98.96% of facts** — every rule in
  `noise-rules.json` matches on `path`/`file_path`/… which these modules never emit, so not one rule
  fired on the real sweep. Resolving the `$MFT` parent chain to a full path fixes both, and is probably
  the highest-value item left. (The reader already resolves paths: its own footprint says
  "311,272 allocated FILE records, **399,322 path-resolvable files**".)
- **Gateway #24 decision needed** (`docs/gateways/triage-collection-scope.md`): CSV vs NDJSON for the
  sidecar, Lab-Mode default on/opt-in, and whether to adopt AXIOM's Quick/Full/Sector-level/Custom
  naming. Note #24 was argued while Q1 still held, so it carries a superseded-in-part banner.

---

## 6. Then — the front-end rendering bottleneck (was "phase 2")

⚠️ **Its premise needs re-measuring before you start.** The "report is 23.3 MB of injected JSON" figure
came from the pre-`b7be6f6` run, which is invalid (see §8). The servicing filter should also cut ~63%
of facts on its own, so measure the report AFTER §4 and §5 land.

The structural finding from Gateway #24 §2.2, which this work should inherit: **AXIOM never renders a
full case in a browser.** Processing output is a database (`case.mfdb`); review is a native virtualized
client; the report is an analyst-curated **export** scoped to tagged/filtered items (All evidence /
Items in current view / Tagged / Selected). FTK, EnCase, X-Ways and Autopsy have the same shape. A
single static HTML file — which `Planning.md` §12 and `UI.md` lock in for good offline-evidence reasons
— **can never be the review surface for a full-volume dataset**, at any size or render budget. Keep the
exhibit to findings; that is what makes the locked format viable.

---

## 7. Deferred — phase 1 scan-pipeline perf (`docs/HANDOFF-SCAN-PIPELINE-PERF.md`)

Code is complete and green but **NOT real-host verified**. Items 1, 2 and 4 are done (batched inserts,
async-state-machine-field retention fix, streaming `facts.json`, noise-classifier glob fast path). Item
3 is **blocked**: `ForenSightJsonContext` sets `WriteIndented = true`, so the stored `fields_json`
(indented at depth 0) cannot pass through byte-identically into `facts.json` (depth 2). Unblocking it
means un-indenting `facts.json` — a deliberate format/hash change, the user's call. Item 5 not started.

Sampled peak on the pre-phase-1 build: **4,167 MB on a 4,091 MB machine** (paging), with OCR excluded.
The A/B was deliberately stopped: §4 and §5 change the workload, so re-measure after they land.

---

## 8. Environment traps (all cost hours already)

- **The 1507 s / 683,569-fact / 620 MB / 23.3 MB-report baseline is INVALID.** Those artefacts were
  written 04:18; `b7be6f6` (*"`-t C:` walked the tool's working directory, not the volume"*) landed at
  04:39. Content extraction contributed **zero facts** to that run. Do not compare against it.
- **PowerShell over ssh must be base64 UTF-16LE `-EncodedCommand`.** `powershell -File` fails —
  execution policy blocks scripts, and `-Command -` from stdin silently runs nothing and exits 0.
- **A stalled scan looks ALIVE.** Sample `Win32_Process` Read/WriteOperationCount; 0 ops over 15 s is
  stalled. Private bytes plateau and CPU crawls while the process stays up.
- **CLI output goes to `<output>\<CASE-NUMBER>\`**, not `<output>\` — a harness sizing
  `<output>\facts.json` finds nothing.
- **`dotnet publish -r win-arm64` leaves a Windows binary in `bin/Debug/net8.0/win-arm64/`**, which the
  CLI integrity fixtures then execute on macOS (58 failures, `libhostpolicy.dylib`, exit 131).
  Delete that directory after publishing.
- **Windows Update (`TiWorker`/`TrustedInstaller`) and Defender (`MsMpEng`, ~800 MB) skew every timing
  run** on a 4 GB box. Gate on quiescence and record what was still resident.
- **`Get-Content | ConvertFrom-Json` cannot complete on a 620 MB `facts.json`** — pull it to the Mac.
- The VM lives on external SSD `/Volumes/APFS`; results on `/Volumes/exFAT`. If ssh dies, check
  `diskutil list` before assuming a crash.
- **VM seed:** `C:\Users\evidence2`'s duplicated seed data was deleted 2026-09-01 (27 files, 13.62 MB);
  profile skeleton, `AppData` and `NTUSER.DAT` kept. `C:\Users\Priyanshu` is the seeded user.

---

## 9. Session log — 2026-09-02

### Landed and real-host verified

| Task | Result |
|---|---|
| §4a LZNT1 wired into `WindowsRawVolumeReader` | 180/180 `*.evtx` readable; 36 byte-identical both routes, 144 raw-only (locked). Zero mismatches. |
| §4b Event Record target list | `windows.eventlogs.lab` 72,239 → 9,822 facts (−86%); Logon Events 7,829 → 7,953, all finding buckets intact |
| §5 `$MFT` parent chain → full paths | Timeline **100%** resolved (96,907/96,907). Noise rules went from **0** fires to **54,495 of 99,861 (54.6%)**. |
| Gateway #24 | DECIDED by operator — see `triage-collection-scope.md` §7 |

Event-log collection before the fix was 3,493 records, none from a channel an investigator reads.
Security now yields 11,377, Windows PowerShell 4,938, PowerShell/Operational 2,174, System 1,477.

**New standing tool: `triage verify-raw-dev --dir <dir> [--pattern] [--footprint]`.** Reads every file
by BOTH the raw-volume and file-API routes, compares SHA-256, re-reads the API on both sides so a live
write cannot be mistaken for a bad decode, and prints the cluster-run layout for any mismatch. This is
the Real-Host Verification Gate's oracle for anything the raw reader serves — use it, not the test
suite, to accept a change to that reader.

Four bugs it caught that 1,844 green tests could not — all four looked like success:

1. **`InitializedSize` was ignored.** Allocated-but-never-written clusters were served as file content,
   i.e. a previous file's data spliced into an unrelated artifact (measured: ARM64 machine code inside
   an `.evtx` where the OS returns zeros). Evidence contamination, and it affected EVERY raw read.
2. A partially allocated compression unit was treated as stored, putting an LZNT1 chunk header into
   the body as content.
3. Decompression asked for the file's remaining bytes; NTFS compresses the whole 64 KiB window.
4. `ActualSize` was read from the last `$DATA` fragment; NTFS records it only on the VCN-0 one.

### §6 front-end rendering — QUEUED TECHNIQUES (operator, via Gemini, 2026-09-02)

Apply these when the front-end phase starts, for instant tab / module / sub-module switching:

- **Virtual scrolling** (render only visible rows)
- **Pre-chunk the index data on the backend** so the front-end never slices a large blob at runtime
- **Offload heavy work to Web Workers** (asynchronous processing off the main thread)
- **Pagination or chunked incremental rendering**
- **Pre-render module HTML / keep rendered state** so a revisited tab is not rebuilt

Still true, and still governs the phase: **re-measure first.** The "23.3 MB injected JSON" premise came
from the invalid pre-`b7be6f6` run (§8). After the servicing filter, the event target list and Gateway
#24's targeted collection, the real number is much smaller and must be measured before any of the above
is justified. Gateway #24 §7.4 is the constraint these techniques serve: the exhibit carries findings
from a targeted collection, which the locked single-file HTML format can actually render.

### Next, in order

1. **Report cap is being exceeded** (operator-reported): `Regex Hit` and `PII Hit` show more than 5,000
   facts per sub-artifact in the report. Gateway #19 fixed the cap at 5,000. This is a cap DEFECT, not
   a noise problem, and it is the most urgent item.
2. **Linux Lab Mode noise filtering** — its own paths and sources, same §6.3 constraints.
3. **Linux `containers.lab` and Linux live** — sub-artifacts over the cap / carrying clutter.
4. **Gateway #24 §7 implementation** — make the three bulk walks targeted rather than whole-volume, and
   enumerate the walked roots in the report (§7.2's condition).
5. Front-end rendering, per the queue above.
