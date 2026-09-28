# Chapter 9 — Performance engineering: measure first, then fix the critical path

On 27 September 2026 a Live Triage of the Windows 11 test VM took **3 minutes 3 seconds**. About 90 of
those seconds went to one module, `crossplatform.osmetrics`, whose job is to open three or four registry
hives. Nobody had guessed that. The number came from a footprint log whose timestamps had a 90-second
hole in them. Two days later the same quick-triage template finished in **63 seconds**. The change that
got most of the attention, running collectors in parallel, delivered the smallest share of that. Most of
the time came back from fixing how bytes were read off the disk and from not doing the same work twice.
This chapter teaches the discipline behind that result: measure before changing anything, find the
critical path, understand the I/O you are doing, and only then add parallelism. It also covers the
regression the campaign introduced and how a hash tally on the real VM caught it.

---

## Learning goals

After this chapter you can:

- Explain why you **measure first**, and use ForenSight's own tools (footprint timestamp gaps,
  `gaps.py`/`prof.ps1`, the stopwatch "split" disclosure lines) to find where a scan's time goes.
- Apply **Amdahl's law**, **Gustafson's law** and the **critical-path** idea to predict what
  parallelism can and cannot buy, before you write the scheduler.
- Explain why read size dominates raw-disk throughput (latency plus bandwidth, queue depth, Little's
  law), and read the VM's 1 KiB / 64 KiB / 1 MiB / 8 MiB table like an engineer.
- Describe the **alignment rules for raw/unbuffered I/O on Windows**, and explain why an unaligned
  *tail* read failed on the raw device.
- Describe how `BufferedStream` works, and how a wrapped stream that returns short reads silently
  defeats it.
- Use `Parallel.For` correctly: split pure work (parse) from stateful work (apply), keep output order
  deterministic, and know when TPL overhead eats the gain.
- Walk through the whole 2026-09-27/28 campaign in order, with its real numbers, and say why each fix
  came before the next.
- Decline an optimisation on evidence, as the `getattrlistbulk` decision did.

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): collectors → store → analyzers → report, and `ScanRunner`.
- [Chapter 3 — Windows internals](03-windows-internals-ntfs-registry.md): `$MFT`, FILE records, data runs,
  `$I30` directory indexes, fixups, raw volume reads.
- Recommended alongside: [Chapter 10 — Concurrency & correctness](10-concurrency-and-correctness.md),
  which covers how the parallel scheduler stays correct. This chapter covers why it is fast, or isn't.

---

## 1. Theory, from zero

### 1.1 What "fast" means, and why guessing fails

A performance problem is always a claim of the form *"this takes T seconds, and it should take less"*.
There are three separate quantities in that sentence, and each needs its own measurement:

- **Latency**: how long one operation takes, such as one disk read or one scan.
- **Throughput**: how many operations or bytes finish per second.
- **Wall-clock time**: what the investigator standing next to the machine actually waits for.

Engineers usually get performance wrong the same way: they optimise what they *think* is slow. The
v0.9.4 plan assumed ForenSight was slow because it collected one module at a time, which it did. The
measurements showed that three other causes were bigger:

1. The same 2.33 GB file was hashed twice.
2. A 118 GB volume's whole `$MFT` was parsed just to open four files.
3. The `$MFT` was being read at ~5 MB/s from a disk that can deliver ~394 MB/s.

Parallelism would have hidden a little of each and fixed none of them. That is the first lesson:
**profile, then fix the biggest measured cost, then profile again.** Brendan Gregg calls the opposite
approach the "streetlight anti-method": looking where the light is instead of where you dropped your keys.

### 1.2 Where the time goes: the timeline view

Picture a scan as a set of bars on a time axis:

```
time →   0s        30s        60s        90s       120s      150s      180s
osmetrics |███████████████████████████████████████████████|            (90 s)
artifacts                                                  |██████████████████| (45 s)
deleted                                                                        |████████| (29 s)
```

When the modules run one after another, wall time is the **sum** of the bars. When they run
concurrently, it is roughly the **longest chain of work that must happen in order**. That chain is the
**critical path**, a term from project scheduling (the Critical Path Method of the late 1950s). Two facts
follow, and the campaign proved both:

- **Shortening a bar that is not on the critical path saves nothing.** This is why `getattrlistbulk` was
  declined (§5.9).
- **Adding parallelism when one bar dominates saves little.** The dominant bar still has to run end to end.

### 1.3 Amdahl's law

Gene Amdahl (1967) framed this precisely. If a fraction `p` of a job can be spread over `N` workers and
the rest (`1 − p`) cannot, the best possible speedup is

```
                   1
S(N) = ─────────────────────
        (1 − p)  +  p / N
```

As `N → ∞`, `S → 1 / (1 − p)`. If 50% of a scan is one indivisible `$MFT` parse, no number of cores can
make the scan more than **2×** faster.

Check it against a real number. The design plan (`docs/PLAN-PARALLEL-SCAN.md` §0) predicted that on the
Windows VM, parallel collection would take a ~170 s sequential sum down to only ~120 s. The reason: a
single ~93 s full-`$MFT` build sat on the critical path, and parallelism can't split it. That prediction
is why the `$MFT` work was done *before* the scheduler was trusted to help.

### 1.4 Gustafson's law, the other half

John Gustafson (1988) pointed out that Amdahl assumes a **fixed** problem size. In practice, when you get
more workers you usually give them *more work*: a bigger disk, a full Lab sweep. The serial part stays
roughly constant while the parallel part grows, so the speedup achievable on a scaled problem is

```
S_scaled(N) = N − (1 − p)·(N − 1)
```

In ForenSight terms, a seized developer workstation with millions of files has a far larger parallel
share (per-record parsing, per-file hashing) than the 269k-record test VM. That is why per-record
parallel parsing (§5.5) pays off more on real evidence than on the VM, and why the CI runner, whose C:
holds the full SDK image, exposed the slow `$MFT` read before the VM did (commit `045b6ae`).

### 1.5 The USE method: a checklist for "which resource is the bottleneck?"

Gregg's **USE method** says: *for every resource, check Utilization, Saturation and Errors.*

| Resource | Utilization | Saturation | Errors |
|---|---|---|---|
| Disk | % time busy | requests queued (queue depth) | failed reads |
| CPU | % busy per core | runnable threads waiting | — |
| Memory | bytes used | paging/swapping | OOM |

The deleted-file walk in round 2 is a good example. Once reads were fixed, the disk was idle and one
core was pegged: **CPU utilisation, not disk**, had become the limit. The footprint "split" line (§4.3)
exists so that change shows up without anyone attaching a profiler. The **Errors** column matters too:
the alignment regression (§5.6) was a disk resource returning *errors* that the code's
catch-and-degrade turned into silence.

### 1.6 Why read size dominates: latency + bandwidth

Every device read costs a fixed overhead (system call, driver, virtual-disk hop, device command) plus a
transfer time proportional to size:

```
time(read of B bytes)  ≈  L  +  B / BW
throughput(B)          =  B / (L + B/BW)
```

With small `B`, the fixed `L` dominates and throughput collapses. Here is the table the campaign measured
on the Windows 11 ARM VM, reading `\\.\C:` sequentially (recorded in
`src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:38-45`):

| Read size | Throughput | Implied time per read |
|---|---|---|
| 1 KiB | 12.4 MB/s | ≈ 83 µs |
| 64 KiB | 193.7 MB/s | ≈ 338 µs |
| 1 MiB | 394.3 MB/s | ≈ 2.7 ms |
| 8 MiB | 308.1 MB/s | ≈ 27 ms |

Read the first row carefully. A 1 KiB read takes ~83 µs, and nearly all of that is overhead, because
transferring 1 KiB at ~400 MB/s takes only ~2.6 µs. That is roughly **30× overhead**. A `$MFT` walk that
reads one 1 KiB FILE record per device call is therefore capped near 12 MB/s *even when reading
sequentially*. Add a seek per record and a stream layer that fragments reads (§5.4), and you get the
~5 MB/s actually measured.

Row four is the interesting one: **8 MiB is slower than 1 MiB**. The model above predicts the curve
flattens, not that it falls. We did not investigate the cause. Plausible explanations are the virtual
disk splitting large requests, host-side caching behaviour, or memory-copy costs for the larger buffer.
The engineering response is the right one either way: pick the knee of the curve, not the maximum.
ForenSight uses **4 MiB** chunks, inside the fast plateau with bounded memory.

### 1.7 Queue depth and Little's law

**Queue depth** is how many I/O requests are outstanding at a device at once. **Little's law** from
queueing theory says `L = λ·W`: the average number in the system equals arrival rate times time in the
system. For storage this means:

```
throughput (IOPS)  ≈  queue depth / latency
```

An NVMe SSD has many hardware queues and no moving parts, so several readers at once raise queue depth
and throughput together. A spinning HDD has one head. Two readers force it to seek back and forth, each
seek costs milliseconds, and the combined throughput can fall *below* that of one reader. This is why the
parallel scheduler asks **"is the target disk rotational?"** before deciding how many modules may run
(§5.8), and why it never overlaps two whole-volume walks (`VolumeScan`) even on SSD.

### 1.8 Buffering: what `BufferedStream` actually does

.NET's `BufferedStream` wraps another stream. When you ask for 1 KiB, it asks the inner stream for a
whole buffer (ForenSight uses 1 MiB), hands you 1 KiB, and serves the next ~1,000 small reads from
memory. **It only works if the inner stream fills the buffer.** `Stream.Read` is allowed to return
*fewer* bytes than requested. That short read is legal, and `BufferedStream` accepts it. If the inner
stream routinely returns tiny reads, the buffer never fills, and every logical read turns back into a
device read. Nothing errors. It is just slow. This is exactly the `RunStream` bug in §5.4.

### 1.9 Direct and unbuffered I/O, and alignment

A normal file read goes through the OS page cache. Reading a **raw volume** (`\\.\C:`) or a file opened
with `FILE_FLAG_NO_BUFFERING` goes straight to the device, and the device works in **sectors** (512 or
4,096 bytes). Microsoft's *File Buffering* documentation states the rule: with no buffering, **file access
sizes must be an integer multiple of the volume sector size**, and offsets must also be sector-aligned.
512, 1,024 or 1,536 bytes are fine. 335 or 981 are not. Buffer addresses should be aligned too, although
depending on the disk this may not be enforced.

The trap is that aligned code often works *by accident*. If every file you test happens to be a multiple
of 512 bytes, or your reads are served through a larger internal buffer, the bug stays hidden until a real
volume hands you a file of 80,787 bytes. ForenSight's own code records that on the real host, even the
plain `FileStream` over the volume handle failed once a single read exceeded its internal buffer (the
read then goes to the device with the caller's unaligned length). §5.6 tells that story.

### 1.10 Data parallelism with the TPL, and its overhead

`Parallel.For(0, n, i => …)` from the Task Parallel Library (TPL) splits a loop across thread-pool
threads. It is only correct when iterations are **independent**: no shared mutable state, no dependence
on order. It is only *fast* when each iteration is big enough to amortise scheduling (partitioning,
delegate invocation, work stealing, joining). Microsoft's *Potential Pitfalls in Data and Task
Parallelism* is blunt about it: parallel loops with few iterations and fast delegates are unlikely to
speed up much.

The standard pattern, and the one ForenSight uses, is:

```
chunk of N records
   ├─ PARSE   (pure, per record, independent)  → Parallel.For → parsed[i]
   └─ APPLY   (stateful, order matters)        → sequential for-loop over parsed[0..N)
```

Writing into `parsed[i]` by index gives you parallel speed with deterministic order for free.

### 1.11 Advanced: the "degree of parallelism" choice

How many workers? The answer depends on the resource:

- **CPU-bound** work (parsing): about the core count. `Parallel.For`'s default is fine.
- **I/O-bound** work on one device: a small fixed number that keeps the queue fed without thrashing.
  ForenSight hashes deleted-file content with **degree 4** and caps concurrent collectors at **4**.
- **Spawned processes** (`vmmap`): bounded by an existing target limit (5), since each child has its own
  CPU and memory cost.

Each worker that does I/O needs **its own handle**. A `FileStream` has one position, so two threads
seeking and reading the same stream corrupt each other's reads. §5.6 shows the per-worker stream pool.

---

## 2. In ForenSight: the practical story

### 2.1 The baseline that started it (v0.9.4, 2026-09-27)

From `docs/HANDOFF-SESSION-2026-09-27.md` §2 and `docs/CROSS-OS-PARITY-CHECKLIST.md`:

| Host | Total | Where it went |
|---|---|---|
| macOS (operator, NVMe 230 GB) | **155 s** | collection ~63 s; **analyzers ~90 s**, of which the 2.33 GB NSRL index was SHA-256'd **twice = 77 s**; RAM 19 s (serial `vmmap` per pid) |
| Windows 11 ARM VM (118 GB) | **183 s** | **osmetrics ~90 s = full `$MFT` index (66.5 s read at ~5 MB/s + 26.4 s parse)** to open 3-4 locked hives; windows.artifacts 45 s; deletedfiles 29 s |
| Ubuntu ARM VM (86 GB) | **65 s** incl. 3.7 GB RAM image | RAM 38 s (bounded by output-drive write speed), deletedfiles 12 s, artifacts 6 s |

The handoff named three root causes: duplicate work, **strictly sequential collectors** (the
`foreach … await module.CollectAsync` loop), and Windows building a whole-volume index for single-file
reads while reading the `$MFT` slowly where the whole table was genuinely needed.

A further oddity was noted and left open: a one-file Document Text run took 66 s on the VM, 61 s of it
in the same index, because home-directory discovery reads `NTUSER.DAT` hives.

### 2.2 The order of the fixes, and why

The operator approved this order on 2026-09-27:

1. **Step 1: stop duplicate work** (sidecar hashes once).
2. **Step 2: stop building the whole index for single paths** (`$I30` walk), and read the `$MFT` fast where
   it *is* needed (bulk reads, parallel parse, aligned parallel hashing).
3. **Step 3: parallel collectors** (the scheduler).
4. **Step 4: parallel `vmmap`** on macOS.

This order follows from the theory. Steps 1 and 2 shorten the critical path. Step 3 only pays once the
critical path is no longer one giant bar. Doing step 3 first would have produced a complex scheduler and a
disappointing ~170 s → ~120 s result on Windows, as the plan itself predicted.

### 2.3 Final results

`docs/CROSS-OS-PARITY-CHECKLIST.md`, "Real-host results, 2026-09-28". Per-module (Windows VM unless
noted):

| Module | v0.9.4 | 0.9.5 | What changed |
|---|---|---|---|
| crossplatform.osmetrics | 97 s | ~20 s | `$I30` directory walk instead of full `$MFT` index |
| one-file Document Text (Lab) | 66 s | 12 s | same |
| crossplatform.deletedfiles | 49 s | ~9-13 s | 4 MiB `$MFT` reads (3 s for 908 MB), parallel parse, cluster-aligned parallel hashing (18.4 s → 3.7 s); hashes identical (5,270 read back) |
| windows.artifacts.lab | 306 s | 173 s | `RunStream` no longer stops reads at run boundaries |
| windows.artifacts | 74 s | ~45 s | `PageHibernationFilesCollector` no longer forces the full `$MFT` index |
| macOS RAM module (`vmmap` ×5) | 19 s | 2.5 s | `vmmap` spawns in parallel |

(The deletedfiles "49 s" is the per-module baseline in the checklist. The Live Triage run in the handoff
recorded 29 s. They are different runs, so quote whichever matches your comparison.)

Whole quick-triage template, sequential (`--parallel-modules 1`) versus parallel (cap 4):

| Host | Cap 1 | Cap 4 | Auto-detected cap |
|---|---|---|---|
| macOS (NVMe) | 20 s | 15 s | 4 — `diskutil … SolidState = True` |
| Windows 11 ARM VM | 80 s | 63 s | 4 — `PhysicalDrive0: IncursSeekPenalty = False` |
| Ubuntu ARM VM | 30 s | 22 s | 4 — `/sys/block/nvme0n1/queue/rotational = 0` |

Look at the ratios: parallelism gave **1.3×** on macOS, **1.27×** on Windows and **1.36×** on Ubuntu. The
per-module fixes gave 4.9× (osmetrics), 5.5× (Document Text) and 7.6× (`vmmap`). **Parallelism was the
smallest win**, and on Windows it helped at all only because the critical path had been cut first. That
is Amdahl in practice.

Fact counts were identical across caps except for rows that are live by nature: Prefetch/BAM entries
created by our own runs, one deleted `$MFT` record, and journald auth `+2` per run from our own `sudo`.
That comparison is the Real-Host Verification Gate for a scheduling change (see
[Chapter 12](12-testing-and-verification.md)).

---

## 3. The measurement tools we actually used

### 3.1 The footprint log as a free profiler

Every ForenSight run writes `footprint.json`, a chronological list of everything the tool did to the host
(see [Chapter 11](11-forensic-integrity-and-security.md)). Each entry carries a `TimestampUtc`. That makes
it a free, always-on trace: **a long gap between two consecutive entries is a long silent operation right
after the first one.** No profiler, no special build. It works on a customer's evidence run as well as on
a test VM.

`tools/vm-seed/gui-probe/gaps.py` prints every gap over 2 s:

```python
for x in e:
    t = dt.datetime.fromisoformat(g(x, 'timestamputc').replace('Z', '+00:00'))
    if prev and (t - prev[0]).total_seconds() > 2:
        print(f"{(t - prev[0]).total_seconds():6.1f}s after: {prev[1][:220]}")
    prev = (t, g(x, 'detail'))
```

(`tools/vm-seed/gui-probe/gaps.py:12-16`.) The output reads like *"66.5s after: opened RAW volume handle
…"*. That single line localised the osmetrics problem. The step-2 pass criterion in the handoff was
written in exactly these terms: *"no ~60–90 s gap after 'opened RAW volume handle'"*.

`tools/vm-seed/gui-probe/prof.ps1` is the Windows-side twin. It times a whole CLI scan with
`Measure-Command`, then walks the footprint the same way (`prof.ps1:8-23`). It also seeds a tiny file
containing a test card number. That is deliberate: noise classification drops no-signal documents, so a
test target must carry a real hit or it disappears from `facts.json` (handoff §6).

### 3.2 Why gaps beat totals

A total tells you *that* something is slow. A gap tells you *which operation* is slow, because the entry
before it names what started. The limitation is equally important: **a gap only appears if the slow code
writes nothing to the footprint while it runs.** Work that logs constantly shows up as dense entries, not
as a gap. That limitation is why the next tool exists.

### 3.3 Stopwatch "split" disclosure lines

Round 2 of the `$MFT` work hit a wall. Reads had been fixed, yet the VM still showed a **29 s gap** in
deletedfiles, when 908 MB at 394 MB/s should take 2-3 s. *Something* other than I/O was slow, and a gap
cannot say what. The fix was to make the code measure its own phases permanently. `MftWalkStats`
(`MftDeletedCollector.cs:57-77`) accumulates read, parse, filter and hash times, and the collector writes
them as one footprint line:

```csharp
private static string DescribeWalkStats(MftWalkStats stats) =>
    $"{Sub}: bulk-read walk stats — {stats.RecordsScanned:N0} record slot(s) scanned, " +
    $"{stats.BytesRead:N0} byte(s) read across {stats.ChunkReadCount:N0} chunk read(s). " +
    $"Wall time split: read {stats.ReadElapsed.TotalSeconds:N2}s / parse (parallel) " +
    $"{stats.ParseElapsed.TotalSeconds:N2}s / filter+fact-build (sequential) " +
    $"{stats.FilterElapsed.TotalSeconds:N2}s / content-hash {stats.HashElapsed.TotalSeconds:N2}s " +
    $"(walk total {stats.TotalElapsed.TotalSeconds:N2}s). If read is small relative to the total, the " +
    "walk is CPU-bound, not I/O-bound — re-chunking the read further will not help.";
```

(`MftDeletedCollector.cs:561-567`.) Note three design choices:

- **`Stopwatch.GetTimestamp()` differences**, not `Start`/`Stop` on shared stopwatches. They are cheap
  and allocation-free, safe to call per chunk.
- **The last sentence tells the reader how to interpret the numbers.** A footprint line is read by an
  investigator or a future engineer, not by the person who wrote it.
- **It ships in production.** The next regression shows up in the evidence log of whatever run hits it.

That line is how the campaign learned that content hashing was **18.43 s of a 23.26 s walk (80%)**
(commit `4daa144`), which led to the fix in §5.6.

### 3.4 The benchmark harness

`tests/ForenSight.Tests/Functional/MftBulkReadBenchmarkTests.cs` drives the real `ReadMft` against a
synthetic NTFS volume. `MFT_BENCH_RECORDS` scales it to real-host size (~887k records), and it reads the
same `MftWalkStats` object, so a local run gives the read/parse/hash split with no VM. This is not a
substitute for the VM (see §6.4 on page cache). It is a fast inner loop.

### 3.5 Rules the campaign relearned

- **Warm caches lie.** *"A warm page cache makes an old build look as fast as a new one — compare cold or
  not at all"* (handoff §6). The sidecar-hash win's cold-cache speed-up was explicitly recorded as *not
  yet measured*, because a warm rerun hides it.
- **Compare like with like.** Same template, same host, same flags. Only the thing under test changes.
- **A stalled process looks alive.** On the 4 GB VM a thrashing scan keeps its PID, so check I/O counters,
  not liveness (`docs/HANDOFF-SCAN-PIPELINE-PERF.md` §7).

---

## 4. The campaign, fix by fix

### 4.1 Fix 1 — sidecar reference sets are hashed once, in the background

**Measured:** on the operator's Mac, two analyzers each SHA-256'd the 2.33 GB NSRL index from the USB
stick. That was 77 s of a 155 s Live Triage. The hash is not optional: it is an integrity record of *this
run's inputs* and goes into the report.

**Fix** (`f7ea496`): compute each sidecar digest once per scan, start it when the scan starts, and share
it.

```csharp
public sealed class SidecarDigests
{
    private readonly ConcurrentDictionary<string, Lazy<Task<string>>> _byPath = new(StringComparer.Ordinal);

    public static SidecarDigests StartFor(string sidecarBaseDirectory)
    {
        var digests = new SidecarDigests();
        var hashsets = Path.Combine(sidecarBaseDirectory, "hashsets");
        ...
                foreach (var file in Directory.EnumerateFiles(hashsets, "*", SearchOption.AllDirectories))
                    if (!Path.GetFileName(file).StartsWith("._", StringComparison.Ordinal))
                        _ = digests.Get(file);
        ...
    }

    public Task<string> Get(string path) =>
        _byPath.GetOrAdd(Path.GetFullPath(path), p => new Lazy<Task<string>>(() => Task.Run(() => Compute(p)))).Value;
```

(`src/ForenSight.Core/SidecarDigests.cs:13-38`, called at `ScanRunner.cs:265`.)

Line by line:

- `ConcurrentDictionary<string, Lazy<Task<string>>>`: one entry per file. **`Lazy` inside
  `ConcurrentDictionary` is the canonical "compute once" idiom.** `GetOrAdd`'s factory can run twice under
  a race, but only one `Lazy` is stored, and only the stored one's `.Value` is ever evaluated. So the
  expensive work runs exactly once. [Chapter 10](10-concurrency-and-correctness.md) covers this in depth.
- `Task.Run(() => Compute(p))`: hashing starts on a thread-pool thread immediately. The analyzers later
  `await` the same task.
- Hashing starts **at scan start**, so it overlaps collection. Collection reads the *target* disk and the
  sidecar lives on the *USB stick*, which are different devices. Overlapping work on different resources
  is the cheapest parallelism there is.
- The `._` filter skips macOS AppleDouble twins on exFAT sticks.
- It is **per scan, not per process.** A GUI session runs several scans, and each must record its own
  input digests.

**Lesson:** the biggest single win on macOS involved no clever algorithm. It came from noticing
duplicate work in a trace.

### 4.2 Fix 2 — resolve single paths by walking `$I30`, not by indexing the whole volume

**Measured:** osmetrics needed 3-4 registry hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`). These are locked
while Windows runs, so they are read raw off the volume. To find a file's FILE record, the raw reader
built a **path index of every record on the volume**: 66.5 s reading `$MFT` at ~5 MB/s plus 26.4 s
parsing. That is 93 s to answer four lookups.

**Fix** (`980a6d4`, then review fixes `26ca6b8` and `2f76e12`): do what `dir` does. Start at the root
directory (MFT record 5), read its `$I30` B+-tree index (`$INDEX_ROOT` plus `$INDEX_ALLOCATION` INDX
blocks), find the next path component, descend, and repeat. Four path lookups touch perhaps a few dozen
records instead of 353k.

The design rule that made it safe: **it is strictly a speed change. Any structural doubt falls back to the
old full index**:

```csharp
private FileRecord? ResolveRecord(string moduleId, CollectionContext context, string windowsAbsolutePath, out bool indexUnavailable)
{
    if (_indexAttempted || (_shareIndexAcrossScan && context.ScanMemo.TryGetValue(ScanMemoIndexKeyPrefix + _volumePath, out var memo) && memo.IsValueCreated))
        return LookupInPathIndex(moduleId, context, windowsAbsolutePath, out indexUnavailable);

    DirectoryWalkResult walk;
    try
    {
        walk = TryWalkDirectoryIndex(windowsAbsolutePath);
    }
    catch (OperationCanceledException) { throw; }
    catch (Exception ex)
    {
        walk = new DirectoryWalkResult(DirectoryWalkOutcome.StructuralFailure, null,
            $"the walk raised {ex.GetType().Name}: {ex.Message}");
    }

    if (walk.Outcome != DirectoryWalkOutcome.StructuralFailure)
    {
        ...
        indexUnavailable = false;
        return walk.Record; // Resolved -> the record; NotFound -> null, no index build needed
    }
    ...
    return LookupInPathIndex(moduleId, context, windowsAbsolutePath, out indexUnavailable);
}
```

(`src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:1279-1326`.)

- If a full index **already exists** for this scan, reuse it. A dictionary lookup beats a walk.
- The walk has **three outcomes**, not two: `Resolved`, `NotFound` (a clean, trustworthy miss) and
  `StructuralFailure` (a shape we don't parse, which falls back). Collapsing the last two into `null` was a
  real bug the CI caught (`2f76e12`, below).
- Hostile or corrupt volume data can make the walk throw. It degrades to the fallback and never escapes
  (see [Chapter 11](11-forensic-integrity-and-security.md)).
- Cancellation is re-thrown, never swallowed.
- Both paths are **disclosed** in the footprint, once per reader.

**Result** (Windows VM, `26ca6b8`): osmetrics **97 s → 22 s**, one-file Document Text **66 s → 12 s**,
identical facts, no fallback.

**Correctness proof:** a real-host equivalence test, `RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex`,
requires that the walk and the full index name the same MFT entry for SOFTWARE, SYSTEM, `explorer.exe` and
NTUSER.DAT. It runs on the Windows CI runners (x64 and arm64). That test caught `2f76e12`: on a busy
runner, `System32`'s index attributes spilled into extension records via an `$ATTRIBUTE_LIST`, which a
fresh VM never produced. The walk safely fell back, but the debug hook reported the fallback as "not
found", so the test could not tell a safe fallback from a wrong answer. The fix returns the full outcome
and follows the attribute list.

### 4.3 Fix 3 — one `$MFT` index per scan, not one per module (the prequel, `0d7bfb9`)

Slightly earlier (2026-09-26), the CI runner revealed that **seven Windows modules each rebuilt the full
index** to open one hive each. The fix memoised it on `CollectionContext.ScanMemo`, keyed by volume and
wrapped in a `Lazy` so concurrent modules share one build:

```csharp
var memo = context.ScanMemo.GetOrAdd(ScanMemoIndexKeyPrefix + _volumePath,
    _ => new Lazy<object>(() => { builtHere = true; return BuildIndexes(moduleId, context); }));
built = (MftIndexes)memo.Value;
```

(`WindowsRawVolumeReader.cs:1967-1969`.) The scope is again **per scan**. An index kept across scans
could name clusters a file has since moved off, which would mean reading the wrong bytes. That is a
correctness bug disguised as a cache.

### 4.4 Fix 4 — `RunStream` stopped defeating the 1 MiB `BufferedStream`

Where the whole table *is* needed (Lab timelines, deleted-file recovery), the `$MFT` is read through
`OpenMftStream`, which wraps a run-mapping stream in a 1 MiB `BufferedStream`
(`WindowsRawVolumeReader.cs:236-255`, added in `045b6ae` after the CI hang). The buffer was correct. The
stream *under* it was not:

```csharp
// FIX (2026-09-27, wip/mft-bulk-read): this used to return after the FIRST run boundary,
// capping every call to min(count, runBytes-intra) — harmless for a single contiguous run
// ..., but on a FRAGMENTED $MFT it
// silently defeated OpenMftStream's outer BufferedStream(1 MiB): BufferedStream asks this
// stream for a 1 MiB fill, gets back only one run's worth (as little as one cluster), and has
// to come back for the NEXT run on the NEXT logical read — one raw-device Seek+Read PER RUN
// instead of per ~1 MiB window. Root cause of the ~5 MB/s $MFT read measured on the real
// Windows 11 ARM VM ...
public override int Read(byte[] buffer, int offset, int count)
{
    ...
    int total = 0;
    while (total < count)
    {
        ... find run i containing _position ...
        int want = (int)Math.Min(count - total, _runByteLength[i] - intra);
        ...
            n = ReadSectorAligned(_runVolumeOffset[i] + intra, buffer, offset + total, want);
        ...
        _position += n;
        total += n;
```

(`WindowsRawVolumeReader.cs:2766-2832`.)

This is §1.8 in real life. A **short read is legal**, so nothing failed. The `$MFT` of a real volume is
fragmented into many runs, so every `BufferedStream` fill got one run's worth, sometimes a single cluster.
The fix loops across runs inside one `Read` call until the request is satisfied.

How it was found matters too: *"confirmed by instrumenting a counting Stream in place of the volume
handle — a single-run synthetic `$MFT` already got clean 1 MiB reads."* A test fixture with a contiguous
`$MFT` could never show the bug. Only the real, fragmented table did.

**Result:** `windows.artifacts.lab` **306 s → 173 s**.

Note the inner `ReadSectorAligned` (`WindowsRawVolumeReader.cs:2846-2869`): it widens every request to
sector bounds and copies out the wanted slice. That is the correct way to honour §1.9, and the one the
hashing code forgot in §4.6.

### 4.5 Fix 5 — the deleted-file walk: bulk chunks, no per-record allocation, parallel parse

`MftDeletedCollector` walks every FILE record looking for deleted ones. Round 1 (`7f78a49`) replaced
*one seek plus one 1 KiB `ReadAt` per record* (29 s on a 353k-record host) with 4 MiB chunked reads:

```csharp
/// ... Measured 2026-09-27 on a real Windows 11 ARM VM (118 GB volume, 353k records, 1 KiB records, 4 KiB
/// clusters): raw sequential reads at 1 KiB hit 12.4 MB/s, at 64 KiB 194 MB/s, at 1 MiB 394 MB/s —
/// the old per-record `RawVolume.ReadAt(..., recordSize)` loop cost one seek+read PER 1 KiB record
/// (29s for deletedfiles). 4 MiB lands in the fast tier while keeping memory bounded regardless of
/// $MFT size.</summary>
internal const int ChunkReadBytes = 4 * 1024 * 1024;
```

(`MftDeletedCollector.cs:38-45`.) The chunk loop, `ScanRunChunked` (`:435-523`), slices records out of
each buffer and carries a record that straddles a chunk boundary into the next chunk. In production that
never happens, since 1,024 and 4,096 both divide 4 MiB, but the general path is what ships, so a test forces
an odd chunk size to exercise it.

**Round 2** (`2215418`): the VM now read **908 MB of `$MFT` in ~3 s**, yet the walk still showed a 29 s
gap. The split line (§3.3) showed the walk had become **CPU-bound**. Two changes followed:

1. **No per-record allocation.** `ParseRecord` used to take a fresh `byte[]` copy of every slot, which is
   887k allocations on the real host. It now takes a `Span<byte>` sliced from the chunk buffer
   (`slotBuffers.Add(chunk)` plus an offset, `:505`).
2. **Parallel parse, sequential apply**, the pattern from §1.10:

```csharp
private static void ApplyChunkSlots(List<byte[]> buffers, List<int> offsets, List<long> numbers,
    int recordSize, MftWalkStats? stats, Action<MftRecord, long> applyRecord)
{
    var count = buffers.Count;
    if (count == 0)
        return;
    var parsed = new MftRecord?[count];
    var parseStart = Stopwatch.GetTimestamp();
    if (count == 1)
    {
        parsed[0] = ParseRecord(buffers[0].AsSpan(offsets[0], recordSize), numbers[0]);
    }
    else
    {
        Parallel.For(0, count, i => parsed[i] = ParseRecord(buffers[i].AsSpan(offsets[i], recordSize), numbers[i]));
    }
    if (stats is not null)
        stats.ParseElapsed += Stopwatch.GetElapsedTime(parseStart);

    for (var i = 0; i < count; i++)
        if (parsed[i] is { } rec)
            applyRecord(rec, numbers[i]);
}
```

(`MftDeletedCollector.cs:529-551`.)

- `ParseRecord` is **pure**: bytes in, record out. That is why it is safe in `Parallel.For`.
- `parsed[i] = …` writes each result to its **own slot**. No lock is needed, and order is preserved.
- `applyRecord` touches the directory dictionary and the fact list, which are shared, order-sensitive
  state, so it runs sequentially afterwards.
- `count == 1` skips `Parallel.For` entirely, because scheduling one work item costs more than parsing one
  record. **This is the TPL overhead ceiling** in code form. Parallelism is per 4 MiB chunk (4,096
  one-KiB slots), which amortises the per-loop overhead. Per-record `Parallel.For` calls would not.
- Determinism is tested: three repeated runs over a 6,000-record multi-chunk volume produce identical,
  identically ordered facts, matching a single-threaded reference oracle.

A `ponytail:` note in the doc comment (`:423-430`) records a deliberate trade: `FactCap` (a 200,000-fact
backstop against hostile input) is checked once per chunk, not per record, so a chunk can overshoot the
cap by at most its own kept records. The note states the ceiling and the upgrade path. That is the right
way to cut a corner.

### 4.6 Fix 6 — content hashing: aligned 4 MiB reads, bounded-parallel(4), and a regression

The split line then showed **content hashing at 18.43 s of a 23.26 s walk** (`4daa144`). Hashing a
deleted file's body (so it can be matched against NSRL or known-bad sets; see
[Chapter 6](06-analyzers-pii-hashes-yara.md)) called `RawVolume.ReadAt` **once per 4 KiB cluster**: a
fresh seek and a fresh array every time. That is the same pathology as the record walk, recurring one
level down.

The fix had three parts:

1. **`RawVolume.ReadInto`** reads into a caller-supplied `Span<byte>` instead of allocating
   (`src/ForenSight.Modules/common/RawVolume.cs:40-56`).
2. **Large reads:** each cluster run is read in chunks of up to 4 MiB.
3. **Bounded parallelism with per-worker streams:** during the sequential walk, non-resident content is
   *classified* and queued. After the walk, the queue is hashed in parallel:

```csharp
void RunPendingHashes()
{
    ...
    var results = new (string Sha256, string Md5, long Bytes)?[pendingHashes.Count];
    const int MaxHashDegree = 4;
    var degree = openHashWorkerStream is not null ? Math.Min(MaxHashDegree, pendingHashes.Count) : 1;
    using (var pool = new ThreadLocal<Stream>(() => openHashWorkerStream?.Invoke() ?? vol, trackAllValues: true))
    {
        try
        {
            Parallel.For(0, pendingHashes.Count,
                new ParallelOptions { MaxDegreeOfParallelism = degree, CancellationToken = ct },
                i => results[i] = HashNonResident(pool.Value!, bytesPerCluster, pendingHashes[i].Record));
        }
        finally
        {
            if (openHashWorkerStream is not null)
                foreach (var s in pool.Values)
                    s.Dispose();
        }
    }
    ...
```

(`MftDeletedCollector.cs:308-334`.)

- `ThreadLocal<Stream>` gives **each worker thread its own read-only `FileStream`** on the volume
  (the factory is at `:125`). A `FileStream` has one position, so sharing it across threads would
  interleave seeks and reads and hash the wrong bytes.
- `trackAllValues: true` lets the `finally` dispose every stream the pool opened.
- `MaxDegreeOfParallelism = 4` keeps disk queue depth modest (§1.7).
- `CancellationToken = ct`: the loop stops scheduling new iterations when the scan is cancelled.
- `results[i]` is applied back to each record's **original fact by index**, so output order never depends
  on which hash finished first.

On the VM: **hashing 18.4 s → 3.7 s**.

#### The regression

The first real-VM run of `4daa144` changed the hash tally from *"5,270 read back off the platter, 0
failed"* to **"2,622 read back, 2,648 failed"**. The unit tests had all passed.

The cause (`141ee16`): the read length was `min(chunk cap, bytes remaining)`. For any file whose size
isn't a multiple of 512, the **tail read** asked for an unaligned length, such as the last part of
`appsglobals.txt` (80,787 bytes). The raw device rejected it (§1.9). `RawVolume.ReadInto`'s
catch-and-degrade (`catch … { return 0; }`, `RawVolume.cs:55`) turned the error into "0 bytes read", and
the file got **no hash**. The old per-cluster code had been aligned by accident, because it always read
whole clusters.

The fix reads **whole clusters at cluster-aligned offsets**, and treats a read as complete once it
covers the bytes the *file* needs:

```csharp
var neededClusters = (size + clusterSize - 1) / clusterSize; // ceil
var maxChunkClusters = Math.Max(1L, Math.Min(HashReadChunkBytes / clusterSize, neededClusters));
var buffer = new byte[maxChunkClusters * clusterSize];

foreach (var run in rec.DataRuns)
{
    if (remaining <= 0) break;
    var runOffset = run.StartLcn * bytesPerCluster; // cluster-aligned: LCN * cluster size

    for (long doneClusters = 0; doneClusters < run.LengthClusters && remaining > 0;)
    {
        var chunkClusters = Math.Min(maxChunkClusters, run.LengthClusters - doneClusters);
        var readLen = (int)(chunkClusters * clusterSize); // whole clusters -> sector-aligned length
        var readOffset = runOffset + doneClusters * clusterSize; // whole clusters -> sector-aligned offset

        var got = RawVolume.ReadInto(vol, readOffset, buffer.AsSpan(0, readLen));

        var neededHere = (int)Math.Min(readLen, remaining);
        if (got < neededHere)
            return null; // short of what the FILE needs — a genuine failure, caller counts ReadFailed

        sha.AppendData(buffer, 0, neededHere);
        md5.AppendData(buffer, 0, neededHere);
        remaining -= neededHere;
        doneClusters += chunkClusters;
    }
}
```

(`MftDeletedCollector.cs:1014-1042`.)

- A cluster is a whole number of sectors, so whole-cluster reads at `LCN × clusterSize` are always
  sector-aligned.
- `neededHere` hashes only the file's real bytes. The slack past the file's end inside its last cluster is
  **never hashed**, so the digest is unchanged.
- A read counts as complete once `got ≥ neededHere`. The volume's very last cluster may legitimately
  return short.
- Returning `null` instead of a partial hash matters: a partial digest matches nothing, and a wrong hash is
  worse than none.

The regression test is the important part. `SectorAlignmentEnforcingStream`
(`tests/ForenSight.Tests/Functional/MftBulkReadBenchmarkTests.cs:406-430`) wraps a test volume and
**throws `IOException` on any unaligned offset or length**, the way a real raw handle does. The commit
records that the fix was reverted locally to confirm the new odd-size tests fail with exactly the
real-host symptom, then restored. **A test double that enforces the real device's contract** turns a
class of bug that only a VM could see into one the unit suite catches.

After the fix, the hashes were identical: 5,270 read back.

### 4.7 Fix 7 — `PageHibernationFilesCollector` stopped forcing the full index

With osmetrics fast, `windows.artifacts` became the Windows critical path. A footprint gap pointed at its
last tier. `PageHibernationFilesCollector` called `raw.EntryIndex(...)` **up front, just to check index
health**, before looking up 2-4 known root-level files (`pagefile.sys`, `hiberfil.sys`,
`swapfile.sys`). `EntryIndex` always builds the full index, bypassing the walk-first route. That was
~30 s of `$MFT` parse on every run (`f429ca5`).

The fix asks the walk-first `TryResolveMetadata(..., out bool indexUnavailable)` per candidate
(`src/ForenSight.Modules/windows/PageHibernationFilesCollector.cs:286`), so the index is built only if
the walk genuinely can't answer. **Result:** windows.artifacts **74 s → ~45 s**, and quick-triage Windows
at cap 4 went **110 s → 63 s**. The lesson: one stray call to the expensive API, made "just to check",
can undo a whole optimisation. Once you have a cheap route, grep for every caller of the expensive one.

### 4.8 Fix 8 — the parallel collector scheduler

Only now does parallelism have something to hide behind. The design is `docs/PLAN-PARALLEL-SCAN.md`,
Option A, approved 2026-09-27. Its essentials:

- **Resource classes** that each module declares for this run (`ICollectorModule.LoadFor`,
  `src/ForenSight.Core/ICollectorModule.cs:50-74`):
  - `VolumeScan`: whole-volume walk (deletedfiles, carving, content extraction, the Lab tiers, and File
    Types in Lab Mode). **Two never overlap**, because of memory and HDD seeks.
  - `BulkOutput`: writes gigabytes to `--output` (RAM image, `carved/`). **Two never overlap**, so the
    output stick is never contended and two free-space checks can't race.
  - `VolatileFirst`: physical RAM capture. **Runs first and alone, at every cap**, which is order of
    volatility (see [Chapter 1](01-the-problem-digital-forensics-triage.md)).
- **Cap 4 by default**, `--parallel-modules N` to override, and **1 = the legacy loop exactly**.
- **Rotational-media auto-detection** sets cap 1 on an HDD target.

```csharp
public ModuleLoad LoadFor(CollectionContext context) =>
    context.CaptureRamOptIn && context.HostOs != HostOs.MacOS ? ModuleLoad.VolatileFirst | ModuleLoad.BulkOutput : ModuleLoad.None;
```

(`src/ForenSight.Modules/crossplatform/RamAcquisitionModule.cs:35-36`.) macOS RAM is logical only (no
physical image), so it declares nothing.

The greedy dispatcher (`src/ForenSight.Core/ScanRunner.cs:708-740`):

```csharp
foreach (var index in pending.Where(i => loads[i].HasFlag(ModuleLoad.VolatileFirst)).ToList())
{
    pending.Remove(index);
    if (!Entitled(modules[index]))
        continue;
    Start(index);
    await AwaitOneAsync();
}

while (pending.Count > 0 || running.Count > 0)
{
    var held = running.Values.Aggregate(ModuleLoad.None, (acc, i) => acc | (loads[i] & exclusive));
    for (var p = 0; p < pending.Count && running.Count < Math.Max(1, cap);)
    {
        var index = pending[p];
        if ((loads[index] & exclusive & held) != 0)
        {
            p++;
            continue;
        }
        pending.RemoveAt(p);
        if (!Entitled(modules[index]))
            continue;
        Start(index);
        held |= loads[index] & exclusive;
    }
    if (running.Count > 0)
        await AwaitOneAsync();
}
```

- Wave 0 starts and **awaits** each `VolatileFirst` module alone.
- `held` is the union of exclusive resources currently in use. A candidate that needs one of them is
  skipped (`p++`) and a later, compatible module is tried. That is greedy list scheduling in registry
  order.
- `AwaitOneAsync` uses `Task.WhenAny`, so as soon as *any* module finishes, the loop refills the free slot.
- The licence is re-verified for every module on this single dispatcher thread (a security property; see
  [Chapter 13](13-licensing-and-cryptography.md)).

#### Rotational-media auto-detection

`src/ForenSight.Modules/common/StorageMediaProbe.cs` answers "is the disk behind the target spinning?"
read-only, offline, and gated by the runtime OS:

- **Linux:** `/proc/self/mountinfo` → `/sys/dev/block/MAJ:MIN` → parent disk → `queue/rotational`
  (`StorageMediaProbe.cs:34-76`).
- **Windows:** `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on `\\.\C:` → `IOCTL_STORAGE_QUERY_PROPERTY`
  (`StorageDeviceSeekPenaltyProperty`) on `\\.\PhysicalDriveN`, with handles opened with **no read
  access** (`:87-120`).
- **macOS:** `stat -f %Sd` → `diskutil info -plist` → `SolidState` (argument arrays, footprint-logged).

The policy is in `ScanRunner.ResolveParallelCapAsync` (`ScanRunner.cs:601-631`): an explicit flag wins;
rotational means 1; non-rotational *or undetectable* means 4; and a probe that throws means
"undetectable", **never** a failed scan. The cap and its reason are written to the footprint and to
`ScanSettings`, so a reviewer can see *why* a run was sequential.

#### Why the scheduler's win was modest

The final numbers again: macOS 20 → 15 s, Linux 30 → 22 s, Windows 80 → 63 s. On Linux the physical RAM
capture (when requested) is ~38 s, runs alone by design, and is bounded by the output drive's write speed.
No scheduler can shorten that. On Windows, before `f429ca5`, windows.artifacts was still one long bar. The
scheduler moves the finish line to the end of the longest bar, and only fixing the bar itself moves it
further.

### 4.9 Fix 9 — parallel `vmmap` in the macOS RAM module

macOS's volatile-state collector runs `vmmap --summary <pid>` on the top 5 processes by resident memory
(`MaxVmmapTargets`, `src/ForenSight.Modules/macos/MacOsVolatileStateCollector.cs:34`). Each takes 3-5 s,
and they ran one after another. Each spawn is independent (its own child process and its own footprint
line), so `9bb3dee` runs them concurrently:

```csharp
var slots = new Fact?[pids.Count];
await Task.WhenAll(pids.Select((pid, i) => MapOneAsync(moduleId, context, pid, runner, slots, i, ct)));
return slots.Where(f => f is not null).Select(f => f!).ToList();
```

(`MacOsVolatileStateCollector.cs:210-212`.) This is the same slot-by-index trick again: output stays in
RSS-descending order whatever finishes first. It is already bounded (5), so no semaphore is needed.
**Result: 19 s → 2.5 s.** Here **concurrency is the fix**, because the work is five independent waits on
five processes: latency-bound, not resource-bound. Contrast §4.8, where the modules share one disk.

### 4.10 Declined — `getattrlistbulk`

The plan considered replacing the macOS folder walk with `getattrlistbulk(2)`, the batched
directory-attribute syscall. It was **declined** (`PLAN-PARALLEL-SCAN.md` §8). The walk measured
**~3 s**, and under the parallel scheduler it hides behind a 14-19 s critical path, so the wall-clock
gain would be zero. The costs were real: P/Invoke under NativeAOT, a *second* enumeration path to keep
correct against hostile file names and the macOS firmlink split (see
[Chapter 4](04-macos-linux-internals.md)), and a new verification burden. The decision records its own
revisit condition: *"only if a walk becomes the critical path, measured first."*

A declined optimisation with measured reasons is as much a result as a shipped one.

---

## 5. In the code: a map

| Concern | File:line |
|---|---|
| Sidecar digests, once per scan | `src/ForenSight.Core/SidecarDigests.cs:13-38`; started at `src/ForenSight.Core/ScanRunner.cs:265` |
| Parallel cap resolution | `src/ForenSight.Core/ScanRunner.cs:595-631` |
| Scheduler | `src/ForenSight.Core/ScanRunner.cs:648-752` |
| Resource classes | `src/ForenSight.Core/ICollectorModule.cs:50-74` |
| Media probe | `src/ForenSight.Modules/common/StorageMediaProbe.cs:17-120` |
| `$I30` walk-first resolution | `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:1253-1326` |
| Per-scan index memo | `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:1955-1985` |
| `BufferedStream` over the `$MFT` | `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:236-255` |
| `RunStream.Read` across runs | `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:2761-2840` |
| Sector-aligned widening | `src/ForenSight.Modules/windows/WindowsRawVolumeReader.cs:2842-2869` |
| Chunk size and throughput table | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:38-45` |
| Walk stats and split line | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:47-77, 554-567` |
| Chunked walk | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:435-523` |
| Parallel parse | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:529-551` |
| Bounded-parallel hashing | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:302-334` |
| Aligned hashing | `src/ForenSight.Modules/crossplatform/MftDeletedCollector.cs:977-1043` |
| `ReadInto` (no allocation) | `src/ForenSight.Modules/common/RawVolume.cs:34-56` |
| Alignment-enforcing test stream | `tests/ForenSight.Tests/Functional/MftBulkReadBenchmarkTests.cs:406-430` |
| Parallel `vmmap` | `src/ForenSight.Modules/macos/MacOsVolatileStateCollector.cs:205-213` |
| Footprint gap tools | `tools/vm-seed/gui-probe/gaps.py`, `tools/vm-seed/gui-probe/prof.ps1` |

One more detail rewards a close read: `ScanRunner.CollectOneAsync` sets `facts = null;` right after
storing a collector's output (`ScanRunner.cs:801-806`). The comment explains why. In an `async` method,
locals that live across an `await` become **fields of the compiler-generated state machine**, and the GC
does not track field liveness the way it tracks locals. Without the explicit null, a 310k-fact (~760 MB)
`$MFT` timeline would stay reachable while the next module ran. Memory is a performance resource too: a 4
GB VM that starts paging is a slow VM.

---

## 6. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Latency | Time for one operation | ~83 µs per 1 KiB raw read on the VM |
| Throughput | Work (bytes, records) finished per second | 12.4 → 394.3 MB/s by read size |
| Wall-clock time | Time the operator actually waits | 183 s → 63 s Windows quick triage |
| Critical path | The longest chain of work that must happen in order; sets the minimum finish time | `$MFT` index, then windows.artifacts |
| Amdahl's law | Speedup is capped by the serial fraction: `1/((1−p)+p/N)` | Why cap 4 gave only 1.27× on Windows |
| Gustafson's law | With a growing problem, the parallel part grows and speedup scales | Per-record parse pays more on big real disks |
| USE method | For each resource, check Utilization, Saturation, Errors | Disk vs CPU in the round-2 walk; the alignment errors |
| Queue depth | Number of I/O requests outstanding at a device | Cap 4 on SSD, 1 on HDD |
| Little's law | Items in system = arrival rate × time in system | Why more outstanding requests raise SSD throughput |
| Seek penalty | Extra time an HDD spends moving its head | `IncursSeekPenalty` in the Windows probe |
| Raw volume | The whole partition read as bytes (`\\.\C:`), bypassing the file system | `WindowsRawVolumeReader` |
| Unbuffered / direct I/O | Reads that bypass the OS page cache and go to the device | Raw volume reads; the alignment rule |
| Sector alignment | Offset and length must be multiples of the sector size (512/4096) | `ReadSectorAligned`; the hashing regression |
| Cluster | NTFS allocation unit (here 4 KiB), a whole number of sectors | Whole-cluster hash reads |
| `BufferedStream` | Wrapper that reads a big block from an inner stream and serves small reads from memory | 1 MiB over the `$MFT` run stream |
| Short read | `Stream.Read` returning fewer bytes than asked; legal | The `RunStream` bug |
| Data run | A contiguous extent of clusters belonging to an attribute | `$MFT` fragmentation |
| `$I30` | NTFS directory index (B+-tree of file names) | Single-path walk |
| TPL | Task Parallel Library: `Task`, `Parallel.For` and friends | Parse and hash |
| Degree of parallelism | How many workers run at once | 4 for hashing and collectors |
| Memoisation | Caching a computed result so it is computed once | `ScanMemo`, `SidecarDigests` |
| Footprint gap | A long silence between two footprint timestamps | `gaps.py`, `prof.ps1` |
| Split line | Permanent footprint line with per-phase timings | `DescribeWalkStats` |
| Warm vs cold cache | Whether data is already in RAM from a previous run | "Compare cold or not at all" |
| Resource class | What shared resource a module holds (`VolumeScan`, `BulkOutput`, `VolatileFirst`) | `ModuleLoad` |

---

## 7. What we could have done differently

**Measured earlier, planned less.** The v0.9.4 plan's instinct was "run collectors in parallel". A
single `gaps.py` run on each host on day one would have reordered the work immediately. Next time,
profile before writing a design document, and make the profile the design document's first section. The
parallel-scan plan did this well once written: its TL;DR table predicted the per-OS gains from measured
numbers.

**A permanent phase profile everywhere, not just in the `$MFT` walk.** `MftWalkStats` was added after a
second round went blind. A cheap, standard "phase timer" helper used by every heavy collector would make
the footprint a complete profile. We haven't built it: YAGNI until another module goes blind.

**Build the alignment-enforcing stream first.** Any code that reads raw volumes should be tested against
a stream that enforces the device's contract. That double existed only *after* the regression. It
belongs in the shared test helpers for every raw reader.

**`FILE_FLAG_NO_BUFFERING` and overlapped I/O.** Industrial `$MFT` readers (Everything, WizTree,
MFTECmd's live mode) read the table in large sequential chunks, and some use asynchronous overlapped
reads to keep several requests in flight. ForenSight uses a synchronous `FileStream` and relies on big
chunks. It reached 3 s for 908 MB, which is good enough that more complexity isn't justified. If a
multi-million-record server volume puts the read back on the critical path, overlapped reads with a queue
depth of 2-4 are the next step.

**Reuse the `$MFT` bytes across modules.** Today deletedfiles and the Lab timeline each read the full
`$MFT` (and never at the same time, by `VolumeScan`). A shared "one pass, many consumers" reader, which is
how KAPE-style collection plus EZ-tools parsing effectively works (copy `$MFT` once, parse many times),
would read it once. It is more coupling between modules. Worth it only if Lab sweeps become a priority.

**Industry comparison.** Magnet OUTRIDER advertises minutes-scale triage by targeting known-valuable
locations rather than walking everything, which is the same philosophy as the `$I30` walk. Velociraptor
parses NTFS directly and runs artifact collections concurrently with per-query resource limits
(CPU/IOPS). ForenSight's `ModuleLoad` classes are a coarser version of the same idea. KAPE favours
**copy then parse**: raw-copy the targets to the output, then run parsers. That moves I/O off the critical
path of analysis, at the cost of writing more to the output drive.

**Cancellable index build.** Skipping a module that triggered the full `$MFT` build still waits for the
build (`BuildIndexes` takes no token; `PLAN-PARALLEL-SCAN.md` §1 #14). With the walk-first route this
rarely happens, but it is a known ceiling.

---

## 8. Common mistakes and how we caught them

| Mistake | How it showed up | How it was caught | Fix |
|---|---|---|---|
| Hashing the NSRL index twice | 77 s of 155 s on macOS | Footprint gaps on the operator's Mac | `SidecarDigests` (`f7ea496`) |
| Full-volume index to open 4 files | osmetrics ~90 s | `gaps.py`: 66.5 s after "opened RAW volume handle" | `$I30` walk (`980a6d4`) |
| One index per module | CI hang at 10 minutes | `--blame-hang` named the test | ScanMemo + `Lazy` (`0d7bfb9`) |
| One device read per 1 KiB record | ~5 MB/s `$MFT` read | Throughput-by-read-size measurement | 1 MiB `BufferedStream` (`045b6ae`), 4 MiB chunks (`7f78a49`) |
| Inner stream's short reads defeating `BufferedStream` | Still slow on fragmented `$MFT` | Counting stream in place of the handle | `RunStream.Read` loops runs (`7f78a49`) |
| CPU-bound walk nobody could see | 29 s gap after reads were fixed | Added the split line | Span slicing + parallel parse (`2215418`) |
| Per-cluster hash reads | Hash = 80% of walk | Split line | 4 MiB reads, degree-4 hashing (`4daa144`) |
| **Unaligned tail reads on a raw device** | 2,648 of 5,270 hashes silently lost | **Hash tally compared on the real VM** | Whole-cluster reads + enforcing test stream (`141ee16`) |
| Walk fallback reported as "not found" | Equivalence test failed on busy CI | Real-host test on CI runners | Full outcome + `$ATTRIBUTE_LIST` (`2f76e12`) |
| One stray "check index health" call | windows.artifacts +30 s | Footprint gap on the new critical path | Walk-first per candidate (`f429ca5`) |

The regression row is the most instructive. Its symptom was **silence**: catch-and-degrade, which is
right for a forensic tool facing hostile media, turned a systematic bug into "some files have no hash".
It was caught only because someone compared a **tally** (5,270 vs 2,622) from the real host against the
previous build. When you change a read path, **compare the output counts, not just the timing.**

---

## 9. Self-check

1. Why did the campaign fix duplicate hashing and the `$I30` walk *before* the parallel scheduler?
   <details><summary>Answer</summary>They were on the critical path. Parallelism only hides work behind the longest bar; while one ~93 s index build dominated, the plan itself predicted ~170 → ~120 s at best.</details>

2. What does a long gap in `footprint.json` tell you, and what can it not tell you?
   <details><summary>Answer</summary>That the operation logged just before the gap took that long, with nothing recorded meanwhile. It can't break down work that logs continuously, or say whether the time was CPU or I/O. The split line fills that gap.</details>

3. Using Amdahl's law, what is the maximum speedup if 60% of a scan is serial?
   <details><summary>Answer</summary>1/(1−p) with p = 0.4, which is 1/0.6 ≈ 1.67×, however many workers you add.</details>

4. From the VM table, estimate the time per 1 KiB read and explain why it's mostly overhead.
   <details><summary>Answer</summary>1024 B / 12.4 MB/s ≈ 83 µs. Transferring 1 KiB at ~400 MB/s takes ~2.6 µs, so ~97% is fixed per-request overhead (syscall, driver, virtual disk).</details>

5. Why is 4 MiB used instead of 8 MiB, which is "bigger"?
   <details><summary>Answer</summary>8 MiB measured slower (308 vs 394 MB/s) on the VM; 4 MiB is inside the fast plateau with bounded memory. Pick the knee, not the extreme.</details>

6. How did `RunStream` defeat a correctly configured `BufferedStream` without any error?
   <details><summary>Answer</summary>It returned at the first data-run boundary. A short read is legal, so `BufferedStream` accepted partial fills and came back per run — one device read per run on a fragmented `$MFT`.</details>

7. Why is `ParseRecord` safe to run in `Parallel.For` but `applyRecord` isn't?
   <details><summary>Answer</summary>Parse is pure (bytes in, record out, own result slot). Apply mutates a shared directory dictionary and an order-sensitive fact list.</details>

8. Why does `ApplyChunkSlots` skip `Parallel.For` when `count == 1`?
   <details><summary>Answer</summary>TPL scheduling overhead exceeds the cost of parsing one record; parallelism only pays when work per loop is large enough.</details>

9. Why does each hashing worker get its own `FileStream`?
   <details><summary>Answer</summary>A stream has one position; concurrent seek+read pairs from several threads would interleave and read wrong bytes. `ThreadLocal<Stream>` gives each worker its own handle.</details>

10. Explain the hashing regression: what failed, why tests missed it, and how it was caught.
    <details><summary>Answer</summary>Tail reads asked for `min(cap, remaining)` bytes, which is unaligned for files not a multiple of 512; the raw device rejected them and catch-and-degrade returned 0, so ~half the hashes vanished. Test streams didn't enforce alignment. Caught by comparing the real-VM hash tally (5,270 → 2,622).</details>

11. What does the rotational-media probe decide, and what happens if it throws?
    <details><summary>Answer</summary>Rotational → cap 1; non-rotational or undetectable → cap 4. A throw is treated as undetectable (cap 4), never a failed scan, and the reason is disclosed.</details>

12. Why did parallel `vmmap` give 7.6× while the collector scheduler gave ~1.3×?
    <details><summary>Answer</summary>The five `vmmap` runs are independent waits on separate processes (latency-bound). Collectors share a disk and are bounded by a long critical path (and RAM-first alone).</details>

13. Why was `getattrlistbulk` declined?
    <details><summary>Answer</summary>The walk took ~3 s and was hidden behind a 14-19 s critical path — zero wall-clock gain — while adding NativeAOT P/Invoke, a second enumeration path to harden, and new verification burden.</details>

14. Why does `CollectOneAsync` set `facts = null` after storing them?
    <details><summary>Answer</summary>Locals living across an `await` become state-machine fields that the GC treats as reachable; nulling releases a possibly ~760 MB list before the next module runs.</details>

---

## 10. Hands-on exercises

Read-only, and never on evidence. Use the VMs or your own machine.

1. **Find the gaps.** Run a quick-triage scan on your Mac with `--parallel-modules 1`, then run
   `python3 tools/vm-seed/gui-probe/gaps.py <output>/<case>/footprint.json`. List the three biggest gaps
   and the module each belongs to. Repeat at the default cap and compare.
2. **Measure read-size throughput yourself.** On the Windows VM (elevated PowerShell), write a small .NET
   or PowerShell loop that opens `\\.\C:` read-only with `FileShare.ReadWrite` and reads 256 MB
   sequentially at 1 KiB, 64 KiB, 1 MiB and 8 MiB (all sector-aligned). Plot MB/s against read size. Do
   you reproduce the knee? Reboot or read a fresh region between runs to avoid cache effects.
3. **Break the alignment on purpose.** In a scratch branch, change `HashNonResident`'s `readLen` back to
   `Math.Min(chunk, remaining)` and run the `MftBulkReadBenchmarkTests`. Confirm the odd-size tests fail
   the way the commit message describes. Revert.
4. **Read the split line.** Run `crossplatform.deletedfiles` on the Windows VM and find the "bulk-read
   walk stats" line in the footprint. Compute what fraction is read, parse, filter and hash. Is the walk
   I/O-bound or CPU-bound on your VM?
5. **Predict, then measure.** Using the per-module times from a `--parallel-modules 1` run and the
   `ModuleLoad` of each module, draw the timeline the scheduler would produce at cap 4. Predict the wall
   time, run it, and explain any difference.
6. **Probe your media.** On Linux, `cat /sys/block/*/queue/rotational`. On Windows, find the footprint line
   that states the parallel cap and its reason. Check it matches your hardware.

---

## 11. Further reading

- [Gene Amdahl, "Validity of the single processor approach…" (AFIPS 1967)](https://dl.acm.org/doi/10.1145/1465482.1465560) — the original three-page argument behind Amdahl's law.
- [John Gustafson, "Reevaluating Amdahl's Law" (CACM 1988)](https://dl.acm.org/doi/10.1145/42411.42415) — the scaled-speedup counterpoint, two pages.
- [Brendan Gregg — The USE Method](https://www.brendangregg.com/usemethod.html) — the resource checklist, with the anti-methods it replaces.
- [Brendan Gregg — Thinking Methodically About Performance (CACM)](https://cacm.acm.org/practice/thinking-methodically-about-performance/) — why guessing fails, and methodologies that don't.
- [Microsoft Learn — File Buffering](https://learn.microsoft.com/en-us/windows/win32/fileio/file-buffering) — the authoritative alignment rules for unbuffered I/O, including Advanced Format 4K sectors.
- [Microsoft Learn — BufferedStream](https://learn.microsoft.com/en-us/dotnet/api/system.io.bufferedstream) — what the buffer does and when it helps.
- [Microsoft Learn — Potential Pitfalls in Data and Task Parallelism](https://learn.microsoft.com/en-us/dotnet/standard/parallel-programming/potential-pitfalls-in-data-and-task-parallelism) — "parallel is not always faster", shared state, over-parallelisation.
- [Microsoft Learn — Lazy Initialization](https://learn.microsoft.com/en-us/dotnet/framework/performance/lazy-initialization) — the thread-safety modes behind `ScanMemo` and `SidecarDigests`.
- [Jim Gray & Catharine van Ingen et al., "Sequential File Programming Patterns and Performance with .NET"](https://arxiv.org/pdf/cs/0502012) — measured read-size and buffering effects on Windows from .NET; the same curve as our table.
- [Wikipedia — Critical path method](https://en.wikipedia.org/wiki/Critical_path_method) — the scheduling origin of "critical path".
- [Wikipedia — Little's law](https://en.wikipedia.org/wiki/Little%27s_law) — the queueing identity behind queue depth and throughput.
- Brendan Gregg, *Systems Performance: Enterprise and the Cloud*, 2nd ed. (Addison-Wesley, 2020) — the book-length treatment of everything in §1.
