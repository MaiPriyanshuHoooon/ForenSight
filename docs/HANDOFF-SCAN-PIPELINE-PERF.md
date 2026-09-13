# Handoff — scan pipeline extraction performance

**Opened:** 2026-09-01 · **Base commit:** see `git log` for the `perf(scan)` starting point ·
**Measured on:** Windows 11 Pro ARM64 10.0.26100, 4 vCPU, **4 GB RAM**, VMware Fusion, `Priyanshu@172.16.247.128`

This is **phase 1 of three**, agreed with the user, to be done in order and **one at a time**:

1. **Backend extraction / scan pipeline** ← THIS DOCUMENT
2. Front-end report rendering bottleneck (report is 23.3 MB of injected JSON) — NOT YET STARTED
3. Scope decision: O(files) fact counts on TB disks — explicitly deferred to LAST, and it is a
   **scope** decision, not a performance one. Do not pre-empt it here.

**Finish phase 1, report back, and stop.** The user wants to review before phase 2 begins.

---

## 1. The measurement this is all based on

A full `-m all --lab` sweep on the VM above (case `2026-WIN-0001`, all local opt-ins plus
`--export-index`): **exit 0, 1507 s, 683,569 facts, ~4.8 GB peak private bytes, 620 MB `facts.json`,
23.8 MB `report.html`.** Artefacts kept at `vm-results/windows/` and on the external SSD at
`/Volumes/exFAT/windows-test-2026-09-01/`.

Where the facts come from — this shapes everything:

| module | sub-artifact | facts |
|---|---|---:|
| `windows.artifacts.lab` | File Activity Timeline (`$MFT`) | 310,672 |
| `crossplatform.deletedfiles` | NTFS `$MFT` (Deleted) | 200,000 ← a **cap**, truncated |
| `windows.artifacts.lab` | NTFS `$UsnJrnl` | 165,837 |
| | **three filesystem enumerations** | **676,509 = 98.96%** |
| `windows.eventlogs.lab` | Event Record | 3,493 |
| everything an investigator actually reads (Prefetch, Amcache, Shimcache, PII, IoC…) | | **~7,000 = ~1%** |

Cost is driven by **file count, not disk size**. This VM holds ~25 GB.

---

## 2. The current data path, and what is wasteful about it

Read `src/ForenSight.Core/ScanRunner.cs` (~lines 245–415) and
`src/ForenSight.Core/EphemeralFactStore.cs` before changing anything.

1. **`ScanRunner` line ~250:** `var facts = await module.CollectAsync(context, ct);` — `ICollectorModule`
   returns `IReadOnlyList<Fact>`, so a collector builds its **entire** output in memory before one
   fact is stored. The `$MFT` collector holds 310,672 facts at once.
2. **`ScanRunner` line ~251:** `foreach (var fact in facts) factStore.Add(fact);`
3. **`EphemeralFactStore.Add`:** per fact — a new `CreateCommand()`, the same INSERT SQL re-parsed,
   parameters bound, `lock (_gate)` taken, and the fields dictionary **JSON-serialized** into a TEXT
   column. **No wrapping transaction**, so SQLite commits each row in its own implicit transaction.
   × 683,569.
4. **`ScanRunner` line ~339:** `var allFacts = factStore.All().ToList();` — one `SELECT`, then every
   row is rebuilt into a `Fact`, **JSON-deserializing all 683,569 field dictionaries back out**.
5. Three further whole-list passes, each allocating a fresh list: `ThumbnailStage.Attach`,
   `noiseClassifier(...).ToList()`, `ContentSignalStage.Apply(...).ToList()`.
6. `facts.json` written (now streamed — see §3).
7. `ReportBudget.Apply(allFacts, cap)` → another list → serialized to JSON a third time into the
   report payload.

**Net:** each fact's fields are JSON-encoded on insert, decoded on read, encoded for `facts.json`,
and encoded again for the report — plus four full-list copies. That is the ~7.4 KB of RAM per fact
(4.8 GB / 683k) against 908 bytes/fact serialized.

---

## 3. Already done — do not redo

`facts.json` was written as `File.WriteAllTextAsync(path, JsonSerializer.Serialize(...))`, which
builds the whole 620 MB output as a **string** first (~1.24 GB of UTF-16, plus the UTF-8 buffer to
write it — ~1.9 GB of transient peak). It now streams via `JsonSerializer.SerializeAsync` into a
`FileStream`. **411/411 targeted tests pass.** Peak no longer scales with output size.

---

## 4. The work, in payoff order

Each item is independently shippable. Measure after each — do not batch them and guess.

1. **Batch the inserts.** One reused prepared `SqliteCommand` inside **one explicit transaction**
   per collector batch, instead of a fresh command and an implicit commit per row. Bulk SQLite
   inserts typically gain an order of magnitude. No behaviour change. Biggest, safest win.
2. **Stream the output instead of materialising it.** Replace `factStore.All().ToList()` on the
   write path with a cursor: write `facts.json` row by row, and run a separate small per-sub-artifact
   `LIMIT cap` query for the report set. Peak memory becomes one row rather than the whole scan.
   **This is the change that lifts the 4 GB ceiling.**
3. **Stop the JSON round-trip.** Streaming from the reader straight to the file lets the stored
   `fields_json` text be copied through as-is — no decode-then-re-encode. Removes ~2 of the 4 JSON
   passes per fact.
4. **Collapse the three post-passes into one.** Thumbnails / noise / content-signal each walk
   everything and allocate a new list; applied per-fact as it streams, they cost one pass, no copies.
5. **Let collectors yield.** `CollectAsync` → `IAsyncEnumerable<Fact>` so facts flow to the store as
   produced and a collector's own peak stays flat. Largest diff; do it last, and only if 1–4 leave
   the collector-side peak as the binding constraint.

---

## 5. Constraints that must not be broken

- **`EphemeralFactStore` is read WHILE a scan writes to it.** Gateway #17 (the GUI live facts grid)
  polls `All()`/`Filter()`/`GroupCounts()` on a DispatcherTimer thread every ~300–500 ms while
  ScanRunner calls `Add()`. A single ADO.NET connection is not thread-safe and a `:memory:` database
  cannot be reached from a second connection — which is why every statement is serialized on one
  lock. **A long-held write transaction must not starve the GUI poll.** Commit per collector batch,
  not once for the whole scan, and keep `GroupCounts()` (a cheap SQL aggregate, deliberately never
  touching `fields_json`) responsive.
- **Ephemeral only.** `Data Source=:memory:`, wiped on `Dispose`. Never spill facts to the target
  disk; only `--output` is writable.
- **`facts.json` is THE RECORD and is always complete** — written before `ReportBudget` trims
  anything, and hashed after the write from the bytes actually on disk. Its SHA-256 goes into the
  report metadata. Any streaming change must preserve byte-for-byte equivalent JSON and keep the
  hash-after-write ordering.
- **Order matters and is load-bearing:** content-index export runs BEFORE `ThumbnailStage` (the
  index would otherwise swallow megabytes of base64 as searchable text); thumbnails run AFTER every
  analyzer (severity is final) and BEFORE serialization. Read the comments at those call sites.
- NativeAOT: STJ source-gen only emits a non-nullable `DictionaryStringString` typeinfo; both `Add`
  and `All` bridge nullable-valued dictionaries via `(object)`. Keep that.
- Collector/analyzer split, read-only, no timestamp mutation, no new dependencies — `CLAUDE.md`.

---

## 6. How to verify — a green test suite is NOT sufficient

Per `CLAUDE.md`'s Real-Host Verification Gate. Reproduce the §1 measurement and compare like for like.

```bash
# Build on the Mac (win-arm64 for this VM; win-x64 also builds).
# ⚠️ DOTNET_SYSTEM_NET_DISABLEIPV6=1 — without it an uncached RID stalls NuGet ~15 min on IPv6.
DOTNET_SYSTEM_NET_DISABLEIPV6=1 dotnet publish src/ForenSight.Cli -c Debug -r win-arm64 \
  --self-contained /p:PublishSingleFile=true -o out/win-arm64
scp out/win-arm64/forensight.exe Priyanshu@172.16.247.128:'C:/forensight/forensight.exe'
```

On the VM (already provisioned: `C:\forensight\forensight.exe`, `vm.lic` FULL tier, `sidecar\`, seeded):

```
forensight.exe scan -m all -t C: -o C:\out\perf --lab --sidecar C:\forensight\sidecar ^
  --license C:\forensight\vm.lic --case-number PERF-01 ^
  --content-extraction --hash-all --encryption-file-triage --export-index --index-passphrase x
```

**Record: elapsed seconds, peak `PrivateMemorySize64`, fact count, `facts.json` size.** Compare
against 1507 s / ~4.8 GB / 683,569 / 620 MB. The fact count **must not change** — this phase is
purely about making the same facts cheaper.

**Also assert `facts.json` is unchanged in content**, not merely present: same fact count, and spot
-check that a known fact still round-trips.

---

## 7. Environment traps that will cost hours if unknown

All measured on this host — see `docs/WINDOWS-VM-PROGRESS.md` for the full list.

- **Send PowerShell as base64/UTF-16LE `-EncodedCommand`.** Nothing else survives the ssh + cmd +
  PowerShell quoting layers. `powershell -Command -` reading a script from ssh stdin **silently runs
  nothing and exits 0** — indistinguishable from a scan that produced no facts.
- **A stalled scan looks ALIVE.** When it thrashes, private bytes plateau and CPU crawls, but the
  process is up. **Sample process I/O** (`Win32_Process` `ReadOperationCount`/`WriteOperationCount`):
  0 ops over 15 s = stalled. A liveness probe alone reports "ALIVE" forever.
- **When killing a run, kill the PowerShell host too**, not just `forensight.exe`/`tesseract` — it holds
  the buffered stdout and sat on **2.6 GB of the VM's 4 GB**, which then made the *next* run fail as
  a licence error.
- **`LICENCE REFUSED [SerialUnreadable]` is usually load, not hardware.** `SerialReaderWindows`
  spawns `powershell.exe` with a 30 s budget; on a loaded 4 GB box that spawn exceeds it. Fails
  closed, correctly. Free memory and retry.
- **`Get-Content | ConvertFrom-Json` on the 620 MB `facts.json` cannot complete on this VM.** Pull it
  to the Mac and analyse there.
- The VM lives on the **external SSD** (`/Volumes/APFS`), and results go to `/Volumes/exFAT`. The
  drive dropped off the bus once mid-run and took the VM down with it. If SSH dies and
  `vmrun list` shows 0, check `diskutil list` for the external disk before assuming a crash.

---

## 8. Not in scope for this phase

- The report's 23.3 MB injected JSON blob and its render cost — **phase 2**.
- Reducing the number of facts (timeline scope on TB disks) — **phase 3**, a scope decision.
- `--carve-unallocated` and `--capture-ram` have never been run on this host; unrelated here.
