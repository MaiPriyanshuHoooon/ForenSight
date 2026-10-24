using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Tasks;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Windows NTFS <c>$MFT</c> deleted-entry recovery — the raw-read tier of Deleted-File Recovery
/// (docs/gateways/deleted-file-recovery.md §4 Option B, the KAPE+MFTECmd triage scope). Reads the
/// raw volume (<c>\\.\C:</c>), parses FILE records whose in-use flag is CLEAR, and emits FACTS:
/// filename, MACB timestamps ($STANDARD_INFORMATION), size, resident $DATA content inline, and the
/// non-resident data-run cluster list (content recoverable while the clusters aren't yet overwritten
/// — the extraction itself is deferred to carving, Gateway #12).
///
/// RUNTIME-GATED (Windows/NTFS only → empty set on any other host, never throws) and
/// ELEVATION-GATED (raw volume access needs admin → discloses + returns empty unprivileged). Raw
/// sector reads are REQUIRED here ($MFT is OS-locked) and conveniently satisfy the no-atime rule.
/// The byte-level record/attribute/data-run parsing is a pure, testable function
/// (<see cref="ParseRecord"/> / <see cref="DecodeDataRuns"/>) with no I/O.
/// </summary>
internal static class MftDeletedCollector
{
    private const string OrphanPathPrefix = "Path unknown (";

    internal static bool IsOrphanPath(string? path) => path is not null && path.StartsWith(OrphanPathPrefix, StringComparison.Ordinal);

    private const string Sub = "NTFS $MFT (Deleted)";
    private const int ResidentInlineCap = 4096;   // inline recover resident $DATA up to this many bytes

    /// <summary>W-FINDING-2 item 1. Largest deleted body this walk will read back off the platter to
    /// hash. The hash has to be of the WHOLE content or it is worthless: a partial digest matches
    /// nothing in any hashset, so a body over this cap gets NO hash rather than a misleading one. The
    /// cap covers documents, scripts, archives and essentially every photograph, which is the material
    /// the finding is about.</summary>
    private const long ContentHashCapBytes = 64L * 1024 * 1024;
    private const long RecordScanCap = 4_000_000; // bound the FILE-record walk (triage, not forensic image)
    private const int FactCap = 200_000;

    /// <summary>wip/mft-bulk-read: bulk-read chunk size for the FILE-record table walk. Measured
    /// 2026-09-27 on a real Windows 11 ARM VM (118 GB volume, 353k records, 1 KiB records, 4 KiB
    /// clusters): raw sequential reads at 1 KiB hit 12.4 MB/s, at 64 KiB 194 MB/s, at 1 MiB 394 MB/s —
    /// the old per-record `RawVolume.ReadAt(..., recordSize)` loop cost one seek+read PER 1 KiB record
    /// (29s for deletedfiles). 4 MiB lands in the fast tier while keeping memory bounded regardless of
    /// $MFT size.</summary>
    internal const int ChunkReadBytes = 4 * 1024 * 1024;

    /// <summary>wip/mft-bulk-read round 2: a real-host VM run (908 MB $MFT, ~887k record slots) still
    /// showed a 29s gap after the chunked read landed, when 908 MB at the measured 394 MB/s tier should
    /// cost ~2-3s — i.e. the walk moved from I/O-bound to CPU-bound and nobody could SEE that split
    /// without re-instrumenting. This is the permanent disclosure: cheap <see cref="Stopwatch"/>
    /// accumulators (GetTimestamp diffs, not Start/Stop toggling) around the phases every scan goes
    /// through — device reads, PARALLEL parse, sequential filter+fact-build, content-hash — plus the
    /// raw counts, so the NEXT regression is visible in the footprint log instead of needing a bespoke
    /// probe again. Also the benchmark's read/write surface (see <c>MftBulkReadBenchmarkTests</c>):
    /// passing the SAME object through <see cref="ReadMft"/> and <see cref="ScanRunChunked"/> makes the
    /// numbers directly readable from a test without parsing footprint text.</summary>
    internal sealed class MftWalkStats
    {
        public long RecordsScanned;
        public long BytesRead;
        public long ChunkReadCount;
        public TimeSpan ReadElapsed;
        /// <summary>Wall time of <see cref="ParseRecord"/> across every chunk's batch — PARALLELIZED
        /// (see <see cref="ScanRunChunked"/>), so this is wall-clock, not summed CPU time; on a
        /// multi-core host it should shrink well below the sum of what a single-threaded parse would
        /// cost, which is the whole point of round 2.</summary>
        public TimeSpan ParseElapsed;
        /// <summary>The SEQUENTIAL, in-order bookkeeping a parsed record still needs — directory-index
        /// insert, the servicing/scratch-directory filters, and <see cref="ToFact"/> — everything in
        /// <see cref="ReadMft"/>'s apply step except the hash. Necessarily sequential: the directory
        /// dictionary and the fact list's order are shared state.</summary>
        public TimeSpan FilterElapsed;
        public TimeSpan HashElapsed;
        public TimeSpan TotalElapsed;
    }

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): NTFS $MFT is Windows-only — empty set cleanly elsewhere, never throw.
        if (context.HostOs != HostOs.Windows)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "NTFS $MFT deleted-entry recovery: skipped — not a Windows host (NTFS raw-read tier is " +
                "Windows-only in v1; ext4/APFS undelete is a later add). Empty result set, no error.");
            return Array.Empty<Fact>();
        }

        // Elevation gate: raw \\.\C: access needs admin. Disclose + skip rather than throw a
        // half-run — a report reader must know the deleted-MFT tier was unavailable, not silently absent.
        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "NTFS $MFT deleted-entry recovery: skipped — raw volume access (\\\\.\\C:) requires elevation " +
                "and this process is unprivileged. Re-run elevated to recover deleted $MFT records. Only the " +
                "trash tier ran. No raw handle was opened.");
            return Array.Empty<Fact>();
        }

        // Ask the OS which volume holds the target; never derive the device from the drive letter. A volume
        // mounted as a DIRECTORY spells 'C:\...' and is a different disk, so the letter route opened a raw
        // handle on the EXAMINER'S OWN boot disk and reported its deleted records as the evidence's (#15-10).
        var volumePath = RawVolume.DevicePath(context.TargetPath);
        if (volumePath is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"NTFS $MFT recovery: could not resolve the volume holding target '{context.TargetPath}' — raw " +
                "access is addressed per-volume, so a target with no local volume (e.g. a UNC path) has no raw " +
                "route. Skipped.");
            return Array.Empty<Fact>();
        }
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"NTFS $MFT recovery: opening RAW volume handle '{volumePath}' (read-only, FileShare.ReadWrite). " +
            "Raw sector reads bypass the file API — they do NOT update any file's atime/mtime/ctime (" +
            "no-timestamp-mutation is satisfied, not merely disclosed). No write is ever issued to the volume.");

        var facts = new List<Fact>();
        try
        {
            // Journal lookup first (own raw handle via the shared reader); null degrades to MFT-only with a disclosed reason.
            // ponytail: TryLoad re-parses the $MFT index to find $J; upgrade path is taking $J's runs from this collector's own walk.
            var journal = UsnJournalLookup.TryLoad(moduleId, context, "NTFS $MFT (Deleted)", ct);
            using var vol = new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            // wip/mft-bulk-read round 3: content-hashing's cluster reads can run in parallel across
            // records — unlike the sequential FILE-record walk, different deleted files' clusters are
            // unrelated reads with no ordering to preserve. Each parallel worker needs its OWN handle
            // (FileStream is not thread-safe); read-only, same share flags as `vol` above.
            ReadMft(moduleId, vol, context, facts, ct,
                openHashWorkerStream: () => new FileStream(volumePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite),
                journal: journal);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"NTFS $MFT recovery: raw volume read failed ({ex.GetType().Name}: {ex.Message}) — partial or " +
                "empty result. The trash tier is unaffected.");
        }
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- raw read: $Boot geometry → $MFT own data runs → walk FILE records ----------------------

    /// <summary>internal (not private), and takes an optional <paramref name="statsOut"/>, so a
    /// benchmark can drive this walk directly against a synthetic volume and read the exact
    /// read/parse/hash split back out — see <see cref="MftWalkStats"/>. <paramref name="openHashWorkerStream"/>
    /// is optional too: when supplied, content hashing (see <see cref="RunPendingHashes"/> inline
    /// below) opens up to context.Workers extra independent handles from it for BOUNDED PARALLEL hashing; when null,
    /// hashing runs fully sequential on <paramref name="vol"/> itself (the safe default — this is what
    /// every existing test and the synthetic-volume equivalence tests use).</summary>
    internal static void ReadMft(string moduleId, Stream vol, CollectionContext context, List<Fact> facts,
        CancellationToken ct, MftWalkStats? statsOut = null, Func<Stream>? openHashWorkerStream = null,
        UsnJournalLookup? journal = null, long recordScanCap = RecordScanCap, int factCap = FactCap)
    {
        var stats = statsOut ?? new MftWalkStats();
        var totalSw = Stopwatch.StartNew();
        var tally = new ServicingArtifactFilter.Tally(context.ScratchNamesCreated);
        var hashTally = new HashTally();
        var filterServicing = !context.KeepServicingArtifactsOptIn;
        // $Boot geometry is shared with WindowsRawVolumeReader — one parse, one set of range checks
        // (NtfsBootSector). This ALSO closes a real gap: the OEM-ID check inside TryParse means a
        // FAT32/exFAT/ReFS volume is now rejected instead of having its BPB misread as an MFT
        // location and walked as garbage FILE records.
        var boot = RawVolume.ReadAt(vol, 0, 512);
        if (boot is null)
        {
            // Distinct from "not NTFS": we never got to look. Conflating the two would put a false
            // filesystem-type claim into the evidence record.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "NTFS $MFT recovery: sector 0 of the raw volume could not be READ (I/O error or the " +
                "handle addresses nothing). The filesystem type is therefore UNKNOWN — this is not a " +
                "finding that the volume is non-NTFS. Empty result set; the trash tier is unaffected.");
            return;
        }
        var geometry = NtfsBootSector.TryParse(boot);
        if (geometry is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "NTFS $MFT recovery: the raw volume's sector 0 is not a valid NTFS $Boot (wrong OEM ID or " +
                "out-of-range geometry) — the volume is not NTFS, or the boot sector is damaged. The raw " +
                "$MFT tier is NTFS-only in v1, so it returned an empty result set rather than parsing " +
                "non-NTFS structures as if they were FILE records. The trash tier is unaffected.");
            return;
        }
        long bytesPerCluster = geometry.BytesPerCluster;
        var mftLcn = geometry.MftLcn;
        int recordSize = geometry.RecordSize;

        var mftStart = mftLcn * bytesPerCluster;

        // Record 0 is $MFT itself; its $DATA data runs tell us where the whole (possibly fragmented)
        // $MFT lives. Fall back to a single contiguous run from mftStart if record 0 won't parse.
        var record0 = RawVolume.ReadAt(vol, mftStart, recordSize);
        var parsed0 = record0 is null ? null : ParseRecord(record0, 0);
        IReadOnlyList<(long LengthClusters, long StartLcn)> runs =
            parsed0?.DataRuns is { Count: > 0 } r ? r : new[] { (long.MaxValue / bytesPerCluster, mftLcn) };

        // Directory entry -> (its own name, its parent's entry), collected DURING the walk for every
        // directory record whether allocated or deleted, so a deleted file's parent chain can be
        // resolved to a full path afterwards. Before this the walk emitted file_name +
        // parent_record and nothing else: an examiner could not locate a single recovered file, and
        // every path-keyed rule in noise-rules.json was inert against these facts.
        //
        // Resolution runs AFTER the walk, not inline: a parent directory's FILE record can sit
        // anywhere in the table, so a chain resolved mid-walk would fail purely on record ordering.
        // Sequence is carried so a child naming this record as its parent can be checked against the
        // record's CURRENT incarnation — see ResolveDirectory.
        var directories = new Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)>();
        var firstFact = facts.Count;
        // wip/mft-bulk-read round 3: a deleted record whose $DATA is NON-RESIDENT needs its clusters
        // read back off the platter to hash — unlike parsing, DIFFERENT records' hash reads are
        // unrelated I/O with no ordering to preserve, so they are deferred here and hashed in a
        // BOUNDED-PARALLEL batch after the sequential walk (see RunPendingHashes), instead of inline.
        // Resident content needs no I/O at all and is still hashed immediately, sequentially, below.
        var pendingHashes = new List<(int FactIndex, MftRecord Record)>();

        // What a deleted record needs done to it ONCE IT IS ALREADY PARSED — factored out so the
        // bulk-chunked walk below and its "record straddled a chunk boundary" completion path share
        // identical logic instead of drifting apart.
        //
        // wip/mft-bulk-read round 2: ParseRecord itself is now called from INSIDE ScanRunChunked,
        // batched and PARALLELIZED per chunk (records are independent to parse) — this function is
        // the STATEFUL remainder applied SEQUENTIALLY, in record order, afterwards: the directory
        // dictionary, the suppression tally and the fact list's order are shared state that a
        // parallel apply would race on or reorder. See MftWalkStats for why the timing split moved.
        void ApplyParsedRecord(MftRecord rec, long recordNumber)
        {
            var filterStart = Stopwatch.GetTimestamp();
            // Directories are indexed BEFORE the in-use filter: a deleted file's parent is
            // usually a live directory, so filtering first would discard exactly the records the
            // parent chain needs.
            if (rec.IsDirectory && rec.FileName is not null)
                directories.TryAdd(rec.RecordNumber,
                    (rec.FileName, rec.ParentRecord, rec.SequenceNumber, rec.ParentSequence, rec.InUse));

            if (rec.InUse || rec.FileName is null)
            {
                stats.FilterElapsed += Stopwatch.GetElapsedTime(filterStart);
                return; // only DELETED records with a name are reported here
            }

            // This module exists to recover deleted USER content. Measured on the 2026-09-01
            // Windows sweep, 199,945 of the 200,000 records it reported were Windows
            // component-store churn (.cat/.manifest/.mum), which consumed the entire FactCap
            // before the walk reached a single user document — so suppressing them here is what
            // makes the cap reach real evidence at all. See ServicingArtifactFilter for why this
            // is a known-good/vendor-artifact judgement rather than the path denylist Gateway #19
            // rejected. Suppressed counts are disclosed below; --keep-servicing-artifacts opts out.
            if (tally.ShouldSuppress(rec.FileName, filterServicing))
            {
                stats.FilterElapsed += Stopwatch.GetElapsedTime(filterStart);
                return;
            }
            // Directory flag and size are only available here, so this walk is the only one that can
            // ask it — an empty machine-made directory has no content to recover and no name to read.
            if (tally.ShouldSuppressScratchDirectory(rec.FileName, rec.IsDirectory, rec.RealSize, filterServicing))
            {
                stats.FilterElapsed += Stopwatch.GetElapsedTime(filterStart);
                return;
            }

            var fact = ToFact(moduleId, rec);
            stats.FilterElapsed += Stopwatch.GetElapsedTime(filterStart);

            // W-FINDING-2 item 1: hash the content while the volume handle is open and the runs
            // are in hand. Without this a deleted record carries NO hash field, so
            // KeywordHashAnalyzer can never match it, nothing can ever promote it, and the
            // "kept unless an analyzer scored it Medium or above" clause its own noise stamp
            // promises is unconditionally empty for this artifact — the row is removed whatever
            // it contained. This is what makes that clause reachable.
            //
            // Resident content needs no I/O — hash it immediately, in place. Non-resident content
            // is DEFERRED to the bounded-parallel batch below (RunPendingHashes): unlike parsing or
            // the sequential bookkeeping above, one record's hash read has nothing to do with
            // another's, so there is no ordering reason to force it inline here.
            switch (ClassifyHash(rec))
            {
                case HashPlan.Resident:
                {
                    var hashStart = Stopwatch.GetTimestamp();
                    var digest = HashResident(rec.ResidentContent!);
                    stats.HashElapsed += Stopwatch.GetElapsedTime(hashStart);
                    hashTally.Resident++;
                    fact = WithHash(fact, digest, "resident $DATA inside the MFT record");
                    facts.Add(fact);
                    break;
                }
                case HashPlan.NonResidentPending:
                    facts.Add(fact);
                    pendingHashes.Add((facts.Count - 1, rec));
                    break;
                case HashPlan.NoContent:
                    hashTally.NoContent++;
                    facts.Add(fact);
                    break;
                case HashPlan.Sparse:
                    hashTally.Sparse++;
                    facts.Add(fact);
                    break;
                case HashPlan.OverCap:
                    hashTally.OverCap++;
                    facts.Add(fact);
                    break;
            }
        }

        // Hash every deferred non-resident record's content in a BOUNDED-PARALLEL batch (degree context.Workers when
        // openHashWorkerStream is available, otherwise fully sequential on `vol` — see the class-level
        // doc), then apply each result back onto its ORIGINAL fact by index, so `facts`' order never
        // changes and stays deterministic regardless of hashing order. Called from BOTH exits below —
        // including the cap-hit early return — so a record already added to `facts` before the cap
        // tripped still gets its hash, exactly as the old fully-inline walk always gave it one.
        void RunPendingHashes()
        {
            if (pendingHashes.Count == 0)
                return;
            var hashStart = Stopwatch.GetTimestamp();
            var results = new (string Sha256, string Md5, long Bytes)?[pendingHashes.Count];
            var zeroed = new bool[pendingHashes.Count];
            var partial = new bool[pendingHashes.Count];
            var degree = openHashWorkerStream is not null ? Math.Min(context.Workers, pendingHashes.Count) : 1;
            using (var pool = new ThreadLocal<Stream>(() => openHashWorkerStream?.Invoke() ?? vol, trackAllValues: true))
            {
                try
                {
                    Parallel.For(0, pendingHashes.Count,
                        new ParallelOptions { MaxDegreeOfParallelism = degree, CancellationToken = ct },
                        i => results[i] = HashNonResident(pool.Value!, bytesPerCluster, pendingHashes[i].Record, out zeroed[i], out partial[i]));
                }
                finally
                {
                    // Every value came from openHashWorkerStream when it is non-null (the `?? vol`
                    // fallback only ever fires when it's null, in which case there is nothing extra to
                    // close — `vol` belongs to the caller). Dispose only what THIS pass opened.
                    if (openHashWorkerStream is not null)
                        foreach (var s in pool.Values)
                            s.Dispose();
                }
            }
            stats.HashElapsed += Stopwatch.GetElapsedTime(hashStart);

            for (var k = 0; k < pendingHashes.Count; k++)
            {
                var (factIndex, _) = pendingHashes[k];
                var result = results[k];
                if (result is not null && zeroed[k])
                {
                    // An all-zero body (TRIM or wipe) has a digest that matches nothing and collides across files.
                    hashTally.Zeroed++;
                    var f = new Dictionary<string, string?>(facts[factIndex].Fields) { [ZeroedMarker] = "true" };
                    facts[factIndex] = facts[factIndex] with { Fields = f };
                }
                else if (result is { } digest)
                {
                    hashTally.NonResident++;
                    facts[factIndex] = WithHash(facts[factIndex], digest, "read back through the record's cluster runs");
                    if (partial[k])
                    {
                        // Hash is kept; the marker only relabels Content State.
                        hashTally.PartiallyZeroed++;
                        var pf = new Dictionary<string, string?>(facts[factIndex].Fields) { [ZeroedMarker] = "partial" };
                        facts[factIndex] = facts[factIndex] with { Fields = pf };
                    }
                }
                else
                {
                    hashTally.ReadFailed++;
                }
            }
            pendingHashes.Clear();
        }

        long scanned = 0;
        var capTripped = false;
        foreach (var (lengthClusters, startLcn) in runs)
        {
            if (startLcn < 0) // sparse hole in $MFT — no records there
                continue;
            var runByteStart = startLcn * bytesPerCluster;
            var runByteLen = lengthClusters * bytesPerCluster;
            if (!ScanRunChunked(vol, runByteStart, runByteLen, recordSize, ChunkReadBytes, ct,
                    ref scanned, facts, ApplyParsedRecord, stats, recordScanCap, factCap, context.WorkerCap ?? -1))
            {
                capTripped = true;
                break; // cap reached: still hash, resolve paths and strip transient markers below
            }
        }
        RunPendingHashes();
        stats.RecordsScanned = scanned;
        stats.TotalElapsed = totalSw.Elapsed;
        context.Footprint.Record(FootprintKind.Other, moduleId, DescribeWalkStats(stats));
        if (capTripped)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the walk STOPPED EARLY at a hostile-input backstop — {scanned:N0} FILE-record slot(s) were scanned and {facts.Count - firstFact:N0} fact(s) held " +
                $"when it tripped (record cap {recordScanCap:N0}, fact cap {factCap:N0}). Every $MFT record after that point was NOT scanned, so deleted files " +
                "recorded later in the table are absent from this result; this is incomplete coverage, not a finding that nothing else was deleted. " +
                "The records already read were still hashed, resolved to paths and given a Content State (Gateway #24 §7.3 Q6).");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: content HASHING — {hashTally.Resident:N0} record(s) hashed from $DATA resident inside " +
            $"the MFT record itself (no extra read), {hashTally.NonResident:N0} read back off the platter " +
            $"through their cluster runs ({hashTally.PartiallyZeroed:N0} of those hold at least one whole all-zero cluster, " +
            $"labelled 'partially zeroed (TRIM likely)' with the hash KEPT — the Content State line below gives the reason and the ceiling). " +
            $"{hashTally.Zeroed:N0} more were read back as all zero bytes (TRIM or wiped) " +
            $"and deliberately given NO hash. NOT hashed: {hashTally.NoContent:N0} with no recoverable content " +
            $"(zero-length, or a directory), {hashTally.Sparse:N0} whose runs include a SPARSE hole (the body " +
            $"cannot be reconstructed, so any digest would be of something that never existed on disk), " +
            $"{hashTally.OverCap:N0} larger than the {ContentHashCapBytes / (1024 * 1024)}MB cap, and " +
            $"{hashTally.ReadFailed:N0} whose clusters could not be read. A hash is emitted ONLY for the " +
            "COMPLETE body: a partial digest matches nothing in any hashset and would read as a failed " +
            "lookup rather than as the absent measurement it is. These digests are what let the known-bad " +
            "hashset and the Medium+ survival clause reach this artifact at all — before them, a deleted " +
            "record had nothing any analyzer could match on.");

        // ponytail: the FactCap above is spent on PRE-scope records — a parent chain cannot be resolved
        // until the directory index is complete, so the scope can only be applied here, after the walk.
        // Gateway #24 §7.3 Q6 accepts that ("the caps stay as hostile-input backstops ... any run that
        // does reach one must name what it dropped"). Upgrade path if a real volume ever hits it: index
        // directories in a first pass, then walk and filter inline in a second.
        // Gateway #24 §7: the walk still scans every FILE-record slot — a deleted record's parent
        // chain needs the directory index the scan itself builds — but only records resolving INSIDE
        // the declared scope survive into the fact set.
        var scope = NtfsCollectionScope.For(context, RawVolume.DriveLetter(context.TargetPath) is { } d ? d + ":\\" : null);
        // One $Bitmap read per volume, for the Content State overwrite test.
        AllocationMap.FreeSpace? allocation = null;
        if (geometry.TotalSectors > 0)
        {
            try { allocation = AllocationMap.Read(vol, geometry.TotalSectors * geometry.BytesPerSector + geometry.BytesPerSector); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            { allocation = AllocationMap.FreeSpace.Unrecognised($"{ex.GetType().Name} reading $Bitmap"); }
        }
        ResolvePaths(moduleId, context, facts, firstFact, directories, scope, tally, filterServicing,
            userDeletionsOnly: !context.IncludeSystemDeletionsOptIn, allocation, bytesPerCluster, journal);

        var disclosure = tally.Describe(Sub, facts.Count);
        if (disclosure is not null)
            context.Footprint.Record(FootprintKind.Other, moduleId, disclosure);
    }

    /// <summary>Walk one $MFT data run in <paramref name="chunkBytes"/>-sized sequential reads instead
    /// of one seek+read per <paramref name="recordSize"/>-byte record. Each chunk's complete record
    /// slots are PARSED IN PARALLEL (<see cref="ParseRecord"/> is a pure function over independent
    /// bytes — nothing about one record's parse depends on another's), then <paramref name="applyRecord"/>
    /// is invoked SEQUENTIALLY, in the SAME global record-number order the old per-record loop used, on
    /// every non-null result — <paramref name="scanned"/> is the shared counter across every run in the
    /// $MFT, exactly as before. wip/mft-bulk-read round 2: a real-host VM (908 MB $MFT, ~887k records)
    /// showed the read fix alone wasn't enough — the walk was CPU-bound on <c>ParseRecord</c>, called
    /// once per record slot regardless of in-use status. Parsing is the one part of this walk with NO
    /// shared state (the directory dictionary, suppression tally and fact list are all touched only by
    /// the sequential apply step), so it is the only part safe to parallelize without changing output
    /// order or determinism — <c>MftBulkReadTests</c> proves the parallel path yields byte-identical,
    /// order-identical facts to both the single-threaded reference walk and to itself run twice.
    ///
    /// A record whose bytes straddle a chunk boundary is completed from the head of the next chunk.
    /// Returns false the moment <c>RecordScanCap</c>/<c>FactCap</c> is hit (caller must stop the whole
    /// walk, matching the old loop's bare <c>return</c>), true once the run is exhausted normally.
    /// ponytail: <c>RecordScanCap</c> is still checked exactly per-slot (unchanged). <c>FactCap</c> is
    /// now checked against the count as of the START of the current chunk's batch, not after every
    /// individual record within it (batching the apply step is the whole point) — so a single chunk
    /// can overshoot FactCap by, at most, however many of ITS OWN records turn out to be kept. Bounded
    /// by <see cref="ChunkReadBytes"/>/<paramref name="recordSize"/> (≤4096 slots), and FactCap is a
    /// hostile-input backstop already, not a promise callers rely on being exact — upgrade path if that
    /// ever matters: re-check facts.Count inside the apply loop and stop applying mid-chunk too.
    /// <paramref name="chunkBytes"/> is a parameter, not the constant, so a test can force a chunk size
    /// that does NOT divide <paramref name="recordSize"/> evenly and exercise the straddle path — in
    /// production every real NTFS record size (1024/4096) divides <see cref="ChunkReadBytes"/> exactly,
    /// so straddling never actually happens there, but the general path is what ships and is what gets
    /// tested.</summary>
    internal static bool ScanRunChunked(Stream vol, long runByteStart, long runByteLen, int recordSize,
        long chunkBytes, CancellationToken ct, ref long scanned, List<Fact> facts,
        Action<MftRecord, long> applyRecord, MftWalkStats? stats = null,
        long recordScanCap = RecordScanCap, int factCap = FactCap, int parseDegree = -1) // -1 = TPL default; an operator --workers caps it
    {
        chunkBytes = Math.Max(chunkBytes, recordSize); // a chunk must fit at least one record
        byte[]? carry = null; // a record's leading bytes read in the PREVIOUS chunk, completed by this one
        // Reused per chunk to avoid a fresh List/array allocation on every one of potentially
        // thousands of chunks — the point of this whole round is fewer allocations, not more.
        var slotBuffers = new List<byte[]>();
        var slotOffsets = new List<int>();
        var slotNumbers = new List<long>();

        for (long chunkStart = 0; chunkStart < runByteLen; chunkStart += chunkBytes)
        {
            ct.ThrowIfCancellationRequested();
            var wantLen = (int)Math.Min(chunkBytes, runByteLen - chunkStart);
            var readStart = Stopwatch.GetTimestamp();
            var chunk = RawVolume.ReadAt(vol, runByteStart + chunkStart, wantLen);
            if (stats is not null)
            {
                stats.ReadElapsed += Stopwatch.GetElapsedTime(readStart);
                stats.ChunkReadCount++;
                if (chunk is not null)
                    stats.BytesRead += chunk.Length;
            }
            if (chunk is null)
                return true; // read past end of volume for this run — same as the old per-record break

            slotBuffers.Clear();
            slotOffsets.Clear();
            slotNumbers.Clear();
            var capHit = false;

            int pos = 0;
            if (carry is { Length: > 0 })
            {
                var need = recordSize - carry.Length;
                if (chunk.Length >= need)
                {
                    // Still needs an actual copy: the record's bytes are split across two SEPARATE
                    // physical buffers (the previous chunk, now gone, and this one), so there is no
                    // buffer to slice a Span from. Rare in production — see the class doc — so this
                    // allocation is not the one wip/mft-bulk-read round 2 is chasing.
                    var whole = new byte[recordSize];
                    carry.CopyTo(whole, 0);
                    Array.Copy(chunk, 0, whole, carry.Length, need);
                    if (scanned++ >= recordScanCap || facts.Count >= factCap)
                        capHit = true;
                    else
                    {
                        slotBuffers.Add(whole);
                        slotOffsets.Add(0);
                        slotNumbers.Add(scanned - 1);
                    }
                    pos = need;
                }
                // else: the run ended mid-record (shorter than one more record past the carry) — drop
                // it, matching the old loop's own tail rule that a partial trailing record was never
                // scanned at all.
                carry = null;
            }

            while (!capHit && pos + recordSize <= chunk.Length)
            {
                ct.ThrowIfCancellationRequested();
                if (scanned++ >= recordScanCap || facts.Count >= factCap)
                {
                    capHit = true;
                    break;
                }
                slotBuffers.Add(chunk); // sliced from `chunk` in place at parse time — no per-record copy
                slotOffsets.Add(pos);
                slotNumbers.Add(scanned - 1);
                pos += recordSize;
            }

            ApplyChunkSlots(slotBuffers, slotOffsets, slotNumbers, recordSize, stats, applyRecord, parseDegree);
            if (capHit)
                return false;

            // Leftover bytes at the tail of this chunk that aren't a whole record: carry them into the
            // next chunk UNLESS this was the run's last chunk, in which case they're a genuinely short
            // trailing tail — never scanned, exactly like the old `off + recordSize <= runByteLen` guard.
            if (chunk.Length - pos > 0 && chunkStart + chunkBytes < runByteLen)
                carry = chunk.AsSpan(pos, chunk.Length - pos).ToArray();
        }
        return true;
    }

    /// <summary>Parse this chunk's queued record slots in PARALLEL, then apply every non-null result
    /// SEQUENTIALLY in slot order — see <see cref="ScanRunChunked"/>'s doc for why the split is safe.
    /// A single slot skips <see cref="Parallel.For(int,int,Action{int})"/> entirely (the straddle
    /// completion case, and any tiny test chunk): the synchronization overhead would outweigh parsing
    /// one record.</summary>
    private static void ApplyChunkSlots(List<byte[]> buffers, List<int> offsets, List<long> numbers,
        int recordSize, MftWalkStats? stats, Action<MftRecord, long> applyRecord, int parseDegree)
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
            Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = parseDegree }, i => parsed[i] = ParseRecord(buffers[i].AsSpan(offsets[i], recordSize), numbers[i]));
        }
        if (stats is not null)
            stats.ParseElapsed += Stopwatch.GetElapsedTime(parseStart);

        for (var i = 0; i < count; i++)
            if (parsed[i] is { } rec)
                applyRecord(rec, numbers[i]);
    }

    /// <summary>The permanent disclosure wip/mft-bulk-read round 2 asked for: records scanned, bytes
    /// read, and the wall-time split across read / PARALLEL parse / sequential filter+fact-build /
    /// content-hash, so a future regression (or a real-host run that is still slow after a read-shape
    /// fix) is visible without a bespoke probe. Read and parse time come from
    /// <see cref="ScanRunChunked"/>; filter and hash come from <see cref="ReadMft"/>'s sequential apply
    /// step — the four should roughly sum to <see cref="MftWalkStats.TotalElapsed"/>, with the
    /// remainder being loop/dictionary overhead the per-phase timers don't individually charge for.
    /// </summary>
    private static string DescribeWalkStats(MftWalkStats stats) =>
        $"{Sub}: bulk-read walk stats — {stats.RecordsScanned:N0} record slot(s) scanned, " +
        $"{stats.BytesRead:N0} byte(s) read across {stats.ChunkReadCount:N0} chunk read(s). " +
        $"Wall time split: read {stats.ReadElapsed.TotalSeconds:N2}s / parse (parallel) " +
        $"{stats.ParseElapsed.TotalSeconds:N2}s / filter+fact-build (sequential) " +
        $"{stats.FilterElapsed.TotalSeconds:N2}s / content-hash {stats.HashElapsed.TotalSeconds:N2}s " +
        $"(walk total {stats.TotalElapsed.TotalSeconds:N2}s). If read is small relative to the total, the " +
        "walk is CPU-bound, not I/O-bound — re-chunking the read further will not help.";

    /// <summary>Fill each recovered record's <c>path</c> from the directory index built during the
    /// walk. Rewrites only the facts this walk added (<paramref name="firstFact"/> onward), never the
    /// trash tier's.</summary>
    internal static void ResolvePaths(string moduleId, CollectionContext context, List<Fact> facts,
        int firstFact, Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> directories,
        NtfsCollectionScope scope,
        ServicingArtifactFilter.Tally tally, bool filterServicing, bool userDeletionsOnly,
        AllocationMap.FreeSpace? allocation = null, long clusterBytes = 0, UsnJournalLookup? journal = null)
    {
        var resolvedViaMft = 0;
        var resolvedViaJournal = 0;
        var deletedTimesFilled = 0;
        var systemDeletions = 0;
        var licenceNotices = 0;      // third-party licence text dropped as machinery (§1a)
        var licenceUnlocated = 0;
        var hashesSuppressed = 0;    // overwritten bodies whose digest described another file's bytes
        var stateCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var namesStored = 0;         // names kept for the footprint listing, capped at DroppedNameListCap
        // D-DELETED-DISCLOSURE item 1: Hide and Drop-but-addressable were counted together as
        // "hiddenSystem" — both get the SAME stamp-as-noise treatment, but they are different
        // verdicts and the next sweep needs to see which one is eating a record.
        var hideCount = 0;
        var dropAddressableCount = 0;
        // D-DELETED-DISCLOSURE item 3: an unlocated (no resolved path) record with verdict Drop used
        // to be silently discarded (`continue`) — the Linux R1 pattern (5f786b7) replaces that with
        // ONE summary row per (parent_record, extension class), naming every dropped file so 100% of
        // the record survives at a fraction of the row count.
        var unlocatedDrops = new Dictionary<(long ParentRecord, string ExtClass), UnlocatedDropGroup>();
        var memo = new Dictionary<(long, ushort?), (string? Path, bool ViaJournal)> { [(RootDirectoryEntry, null)] = (string.Empty, false) };
        // The two causes are counted apart because they mean different things, and because a walk that
        // simply MISSED directory records would otherwise look identical to a volume whose deleted
        // files genuinely have no surviving parent — the indistinguishable-failure shape this
        // codebase's verification gate exists to catch.
        var parentGone = 0;     // the parent's record is not in the directory index
        var ancestryBroken = 0; // the parent is indexed but rejected (reused) or ITS chain does not reach the root

        var total = facts.Count - firstFact;
        var kept = new List<Fact>(total);
        for (var i = firstFact; i < facts.Count; i++)
        {
            var fields = new Dictionary<string, string?>(facts[i].Fields);
            string? path = null;
            var hasParent = long.TryParse(fields.GetValueOrDefault("parent_record"), out var parent);
            var parentSeq = ushort.TryParse(fields.GetValueOrDefault("parent_sequence"), out var ps) ? ps : (ushort?)null;
            var usedJournal = false;
            if (hasParent && ResolveDirectory(parent, directories, memo, parentSeq, journal) is { } parentPath
                && fields.GetValueOrDefault("file_name") is { Length: > 0 } name)
            {
                path = parentPath.Length == 0 ? name : parentPath + "\\" + name;
                usedJournal = parentPath.Length > 0 && memo[(parent, parentSeq)].ViaJournal;
            }
            // Deletion time from the journal: transient sequence was bumped on free, so the delete record matches seq-1 first.
            var deletedFromJournal = false;
            if (fields.GetValueOrDefault(SequenceMarker) is { } seqText && journal is not null
                && long.TryParse(fields.GetValueOrDefault("record_number"), out var recNo) && ushort.TryParse(seqText, out var recSeq)
                && journal.DeleteTime(recNo, recSeq, fields.GetValueOrDefault("file_name")) is { } deleteFt && FileTimeIso(deleteFt) is { } deleteIso)
            {
                fields["deleted_utc"] = deleteIso;
                deletedFromJournal = true;
            }

            if (!scope.Contains(path))
                continue;
            // The path-dependent half of the name/extension rules — it can only be asked here, once
            // the parent chain is resolved. An unlocated record has no path and is therefore kept.
            if (tally.ShouldSuppressAsset(fields.GetValueOrDefault("file_name"), path, filterServicing))
                continue;
            // Third-party licence text is machinery; one under a user's own folder is kept (saved on purpose).
            if (IsLicenceNotice(fields.GetValueOrDefault("file_name")) && (path is null || IsVendorTreePath(path)))
            {
                licenceNotices++;
                if (path is null) licenceUnlocated++;
                continue;
            }
            // The user-deleted-only posture (operator decision 2026-09-05): report what a PERSON
            // deleted, not what the OS deleted while maintaining itself. Off with
            // --include-system-deletions; the dropped count is disclosed below either way.
            if (userDeletionsOnly)
            {
                var verdict = UserDeletionScope.Classify(fields.GetValueOrDefault("file_name"), path);
                // ROUTE, DON'T DROP. A record whose bytes are still addressable — resident in the MFT
                // record, or reachable through its cluster runs — is NEVER destroyed by a noise
                // decision, whatever the verdict says. The malware pipeline (carving -> KFF -> YARA)
                // is a SEPARATE pipeline with its own exclusion list, and a row deleted here is a row
                // it can never examine. Hiding costs one toggle click; dropping is unrecoverable.
                var isAddressable = fields.GetValueOrDefault("resident_content_base64") is { Length: > 0 }
                    || fields.GetValueOrDefault("content_clusters") is { Length: > 0 };
                if (verdict is UserDeletionScope.Verdict.Hide || (verdict is UserDeletionScope.Verdict.Drop && isAddressable))
                {
                    fields[NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise;
                    // W-FINDING-2 item 3: this text used to say the row was "only hidden from the
                    // human-activity view". That described the pre-§2a world. Since 2026-09-13 a
                    // stamped row is REMOVED from facts.json and report.html unless an analyzer scored
                    // it Medium or above — so "hidden" was simply false, and it was the sentence an
                    // examiner would have relied on. It now says what actually happens, and names the
                    // one thing that brings the row back.
                    fields[NoiseClassifier.NoiseReasonField] =
                        "the operating system deleted this while maintaining itself, not a person. Its " +
                        "content is still addressable — resident in the MFT record, or reachable through " +
                        "its cluster runs — and this walk hashes it, so the known-bad hashset and YARA " +
                        "reach it. BE CLEAR ABOUT WHAT HAPPENS NEXT: under CLAUDE.md §2a a stamped row is " +
                        "REMOVED from both facts.json and report.html, not hidden behind a toggle. It " +
                        "survives only if an analyzer scores a finding at Medium or above against its path " +
                        "OR its content hash. An unallocated executable with no resolved path cannot be " +
                        "told apart from a planted one by name alone — a hash match, an Authenticode or an " +
                        "execution-artifact signal is what promotes it back.";
                    if (verdict is UserDeletionScope.Verdict.Hide) hideCount++; else dropAddressableCount++;
                }
                else if (verdict is UserDeletionScope.Verdict.Drop)
                {
                    systemDeletions++;
                    if (path is null)
                    {
                        // Unlocated: the record's own $FILE_NAME still names a parent record number
                        // even though the directory chain to it did not resolve — group on that
                        // rather than discarding the only correlating key this record carries.
                        var key = (parent, ExtensionClass(fields.GetValueOrDefault("file_name")));
                        if (!unlocatedDrops.TryGetValue(key, out var group))
                            unlocatedDrops[key] = group = new UnlocatedDropGroup();
                        var storeName = namesStored < DroppedNameListCap;
                        if (storeName) namesStored++;
                        group.Add(fields.GetValueOrDefault("file_name"),
                            fields.GetValueOrDefault("deleted_utc") ?? fields.GetValueOrDefault("si_mft_changed_utc"), storeName);
                    }
                    continue;
                }
            }
            fields["user_account"] = UserDeletionScope.AccountFromPath(path);
            if (path is not null)
            {
                fields["path_source"] = usedJournal ? "MFT + $UsnJrnl" : "MFT";
                if (usedJournal) resolvedViaJournal++; else resolvedViaMft++;
            }

            if (path is null)
            {
                if (hasParent && directories.ContainsKey(parent))
                    ancestryBroken++;
                else
                    parentGone++;
            }
            // Tier-one shape for an orphan (Autopsy $OrphanFiles, X-Ways "Path unknown"): name the lost parent.
            fields["path"] = path ?? $"{OrphanPathPrefix}{(hasParent ? $"parent record {parent}" : "no parent record")})\\{fields.GetValueOrDefault("file_name")}";
            var state = ContentState(fields, allocation, clusterBytes, out var overwritten);
            fields["content_state"] = state;
            fields.Remove(ZeroedMarker);
            if (state is not null) stateCounts[state] = stateCounts.GetValueOrDefault(state) + 1;
            if (overwritten && fields.Remove("sha256"))
            {
                // The digest is of whoever owns those clusters now — it must not match a hashset against this name.
                fields.Remove("md5"); fields.Remove("hashed_bytes"); fields.Remove("hash_source");
                hashesSuppressed++;
            }
            if (deletedFromJournal) deletedTimesFilled++;
            kept.Add(facts[i] with { Fields = fields });
        }
        PairRecycleBinRecords(kept);
        // Orphans sort after resolved rows, grouped by lost parent record (stable, so record order holds within).
        var ordered = kept.Where(f => !IsOrphanPath(f.Fields.GetValueOrDefault("path")))
            .Concat(kept.Where(f => IsOrphanPath(f.Fields.GetValueOrDefault("path")))
                .OrderBy(f => long.TryParse(f.Fields.GetValueOrDefault("parent_record"), out var pr) ? pr : long.MaxValue))
            .ToList();
        kept = ordered;

        facts.RemoveRange(firstFact, facts.Count - firstFact);
        facts.AddRange(kept);

        if (systemDeletions > 0)
        {
            var unlocatedCount = unlocatedDrops.Values.Sum(g => g.Count);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {systemDeletions:N0} deleted record(s) were NOT reported as individual rows because " +
                "they are the operating system deleting its own files — records resolving under \\Windows, " +
                "\\Program Files, \\Program Files (x86), \\ProgramData or \\System Volume Information, " +
                $"plus {unlocatedCount:N0} unlocated record(s) whose name is not a user document, script or " +
                "archive type. This walk is running in USER-DELETED-ONLY mode, which reports what a PERSON " +
                "deleted and not what Windows Update, the component store or an application removed while " +
                "maintaining itself. The trade is stated plainly: a payload an intruder staged and deleted " +
                "inside a system tree is NOT reported in this mode. Every folder a person created is still in " +
                "scope, including one at the volume root such as \\Work or \\cases — the mode drops the " +
                "five named vendor trees, it does not keep only a blessed list. Re-run with " +
                "--include-system-deletions to report every deleted record regardless of who deleted it. " +
                $"The {unlocatedCount:N0} unlocated record(s) among these are NOT silently gone — they are " +
                "counted and named in the dropped-record disclosure that follows, not emitted as rows.");
        }

        if (hideCount + dropAddressableCount > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: a further {hideCount + dropAddressableCount:N0} record(s) were stamped as system " +
                $"noise — {hideCount:N0} verdict=Hide (an unallocated executable/image/script with no " +
                "resolved path, which cannot be told apart from a planted one by name alone) and " +
                $"{dropAddressableCount:N0} verdict=Drop-but-addressable (an OS self-maintenance record whose " +
                "content is still recoverable — resident in the MFT record, or reachable through its cluster " +
                "runs). Both get the SAME treatment: they are still COLLECTED rather than discarded at " +
                "collection, so they reach the analyzers at all. WHAT THE ANALYZERS CAN ACTUALLY DO WITH " +
                "THEM IS NARROWER THAN 'COLLECTED' SUGGESTS, AND THE DIFFERENCE IS STATED HERE RATHER THAN " +
                "LEFT TO BE ASSUMED: this collector hashes the content it can still reach (resident in the MFT " +
                "record, or read back through unallocated cluster runs), so known-bad hash matching and YARA " +
                "candidacy can select a stamped row that has a hash AND a resolved path. A hash is absent when " +
                "the body was overwritten, all zero (TRIM or wiped), sparse, too large or unreadable, and a " +
                "verdict=Hide row has no resolved path, so YARA candidacy cannot select it. Keyword, regex and " +
                "PII matching over the text fields (a file NAME) always reaches them. What happens to a stamped " +
                "row AFTER that is the report stage's call, and under the current policy (CLAUDE.md §2a) it is " +
                "REMOVED from both facts.json and report.html unless a finding scored Medium or above names " +
                "the same path; that rescue is keyed on path, so for verdict=Hide rows (no path) removal is " +
                "unconditional in practice. The exact number " +
                "removed, per sub-artifact, is disclosed separately by the 'System-noise drop' entry — read " +
                "the two together, because this count is what was stamped, not what survived.");

        if (unlocatedDrops.Count > 0)
        {
            var byExtClass = unlocatedDrops
                .GroupBy(kv => kv.Key.ExtClass)
                .Select(g => (Ext: g.Key, Count: g.Sum(kv => kv.Value.Count)))
                .OrderByDescending(x => x.Count);
            var totalDropped = unlocatedDrops.Values.Sum(g => g.Count);
            var listed = unlocatedDrops.Values.Sum(g => g.Names.Count);
            var listing = string.Join(" | ", unlocatedDrops.OrderBy(kv => kv.Key.ParentRecord).ThenBy(kv => kv.Key.ExtClass)
                .Where(kv => kv.Value.Names.Count > 0)
                .Select(kv => $"[parent record {kv.Key.ParentRecord}, {kv.Key.ExtClass}, {kv.Value.Count:N0} record(s)] " +
                    string.Join("; ", kv.Value.Names)));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {totalDropped:N0} unlocated deleted record(s) were dropped (parent directory gone, name " +
                "not a user document/script/archive type) and are NOT rows. By extension class: " +
                $"{string.Join(", ", byExtClass.Select(x => $"{x.Ext}={x.Count:N0}"))} " +
                $"(sums to {byExtClass.Sum(x => x.Count):N0}). An unlocated record's extension is the only signal it " +
                $"carries. File names they stood for, grouped by lost parent record — {listed:N0} of {totalDropped:N0} " +
                $"listed (cap {DroppedNameListCap:N0} names in total; the rest are counted above but not named): {listing}");
        }

        if (licenceNotices > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {licenceNotices:N0} deleted third-party licence/notice file(s) were dropped as software " +
                $"machinery ({licenceUnlocated:N0} unlocated, {licenceNotices - licenceUnlocated:N0} under AppData, " +
                "Program Files or ProgramData). A licence file under a user's own Documents, Desktop or Downloads " +
                "is kept — a person may have saved it on purpose.");

        if (stateCounts.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: Content State of the {kept.Count:N0} collected record(s) — " +
                string.Join(", ", stateCounts.Select(kv => $"{kv.Key}={kv.Value:N0}")) + ". " +
                (allocation is { Recognised: true }
                    ? "Allocation read from the raw volume's $Bitmap (on a mounted volume it can lag clusters freed moments earlier). "
                    : "The volume's $Bitmap could not be read, so no record could be tested for overwrite" +
                      (allocation is null ? "" : $" ({allocation.Reason})") + ". ") +
                $"{hashesSuppressed:N0} content hash(es) were REMOVED from overwritten records: the digest was of the " +
                "bytes now occupying those clusters, another file's, and would have matched a hashset against the " +
                $"deleted name. {stateCounts.GetValueOrDefault(ZeroedState):N0} further body(ies) read back as ALL ZERO bytes (SSD TRIM or a wipe) and " +
                "were never given a hash: a zero digest matches nothing useful and would collide across unrelated files. " +
                $"{stateCounts.GetValueOrDefault(PartiallyZeroedState):N0} body(ies) are 'partially zeroed (TRIM likely)': at least one whole cluster read back as zero bytes, so the SSD likely TRIMmed part of the file; " +
                "their hash is KEPT (a deleted executable can legitimately hold a whole zero cluster and known-bad matching must not lose it) " +
                "but a partial-TRIM digest will usually match no hashset, and a genuine file with a whole zero cluster (executables, databases, disk images) also lands here — a disclosed ceiling. " +
                "'hashed from free clusters (unverified)' means the clusters were unallocated when read and the digest " +
                "is of whatever they held then; it is NOT proof the body is the original file.");

        if (kept.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: path resolution of the {kept.Count:N0} collected record(s) — {resolvedViaMft:N0} resolved via the $MFT " +
                $"directory index alone, {resolvedViaJournal:N0} resolved via $UsnJrnl (at least one directory level was named by " +
                $"the change journal because its MFT record had been reused or was gone; path_source = \"MFT + $UsnJrnl\"), and " +
                $"{parentGone + ancestryBroken:N0} still UNLOCATED: {parentGone:N0} because the parent record is not in the $MFT " +
                $"directory index and the journal lookup could not supply a complete chain either (it may name the parent yet not reach the root)" + (journal is null ? " (no journal lookup was available this run)" : "") +
                $", and {ancestryBroken:N0} because the parent is indexed but rejected (its record was reused for another " +
                "folder) or a directory further up the chain could not be reached. A deleted parent at recorded sequence + 1 is " +
                "accepted, since NTFS bumps the sequence when a record is freed; a journal level must match the exact " +
                "(record, sequence) the child recorded. No partial path is ever emitted: naming a surviving ancestor alone would " +
                "place the file somewhere it never was. Unlocated records still report file_name and parent_record. " +
                (journal is not null
                    ? $"{deletedTimesFilled:N0} record(s) received a deleted_utc from a journal FILE_DELETE record, matched on the " +
                      "record number, the sequence it had while alive (current sequence - 1, then the current sequence) AND the file name " +
                      "(case-insensitive); the rest carry no deletion time from the journal, which is absent rather than guessed. " +
                      "Where a Recycle Bin $I record is paired, deleted_utc is the time the file was moved to the bin; otherwise it is the " +
                      "journal FILE_DELETE time, which for a $R body is when the bin was emptied. "
                    : "No deletion time could be filled without the journal. ") +
                $"The directory index built from this walk holds {directories.Count:N0} directories.");

        // §7.2: the roots walked are listed verbatim, always.
        context.Footprint.Record(FootprintKind.Other, moduleId, scope.Describe(Sub, kept.Count));
    }

    /// <summary>Fill each recycled payload record from its metadata twin. Emptying the recycle bin
    /// leaves a pair — <c>$R7X2K9A.txt</c> holding the content and <c>$I7X2K9A.txt</c> holding what it
    /// USED to be — and the payload record's own name says nothing at all. The $I body is 544 bytes,
    /// so it is resident inside the MFT record this walk already read: the original full path, the
    /// original size and the moment of deletion cost no extra I/O.
    ///
    /// The metadata is written onto BOTH rows of the pair, and neither row is removed: the $I record is
    /// itself evidence that a deletion happened, and dropping it to "tidy" the table would discard the
    /// only proof of where the metadata came from.</summary>
    private static void PairRecycleBinRecords(List<Fact> kept)
    {
        var metadata = new Dictionary<string, UserDeletionScope.RecycleMetadata>(StringComparer.OrdinalIgnoreCase);
        foreach (var fact in kept)
        {
            var name = fact.Fields.GetValueOrDefault("file_name");
            if (name is null || name.Length < 3 || (name[1] is not ('I' or 'i'))|| name[0] != '$')
                continue;
            if (UserDeletionScope.RecycleTag(name) is not { Length: > 0 } tag)
                continue;
            if (fact.Fields.GetValueOrDefault("resident_content_base64") is not { Length: > 0 } b64)
                continue;
            try
            {
                if (UserDeletionScope.ParseRecycleMetadata(Convert.FromBase64String(b64)) is { } meta)
                    metadata[tag] = meta;
            }
            catch (FormatException) { /* a malformed body is "no metadata", never a failed walk */ }
        }
        if (metadata.Count == 0)
            return;

        for (var i = 0; i < kept.Count; i++)
        {
            var name = kept[i].Fields.GetValueOrDefault("file_name");
            if (UserDeletionScope.RecycleTag(name) is not { } tag || !metadata.TryGetValue(tag, out var meta))
                continue;
            var fields = new Dictionary<string, string?>(kept[i].Fields)
            {
                ["original_path"] = meta.OriginalPath,
                ["original_size_bytes"] = meta.OriginalSize.ToString(),
            };
            if (meta.DeletedUtc is { } recycled) fields["deleted_utc"] = recycled.ToString("O");
            kept[i] = kept[i] with { Fields = fields };
        }
    }

    /// <summary>D-DELETED-DISCLOSURE item 3: one bucket of unlocated-and-dropped records sharing a
    /// (parent_record, extension class) key — accumulates the names and the deletion-time span so the
    /// summary row that replaces them carries 100% of the record.</summary>
    private sealed class UnlocatedDropGroup
    {
        public int Count { get; private set; }
        public List<string> Names { get; } = new();
        public string? EarliestUtc { get; private set; }
        public string? LatestUtc { get; private set; }

        public void Add(string? name, string? whenUtc, bool storeName)
        {
            Count++;
            if (storeName && name is { Length: > 0 })
                Names.Add(name);
            if (whenUtc is { Length: > 0 })
            {
                if (EarliestUtc is null || string.CompareOrdinal(whenUtc, EarliestUtc) < 0) EarliestUtc = whenUtc;
                if (LatestUtc is null || string.CompareOrdinal(whenUtc, LatestUtc) > 0) LatestUtc = whenUtc;
            }
        }
    }

    /// <summary>The extension class an unlocated record's name carries — the ONLY signal such a
    /// record has, so this is what both the disclosure tally and the summary-row grouping key are
    /// built on.</summary>
    private static string ExtensionClass(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
            return "(no name)";
        var dot = fileName.LastIndexOf('.');
        return dot < 0 ? "(no extension)" : fileName[dot..].ToLowerInvariant();
    }

    private const int DroppedNameListCap = 2000;

    /// <summary>Webpack/vendor licence text: machinery, not a person's document (CLAUDE.md §1a).</summary>
    internal static bool IsLicenceNotice(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName)) return false;
        var n = fileName.ToLowerInvariant();
        var txt = n.EndsWith(".txt", StringComparison.Ordinal);
        return n is "license" or "notice" or "notice.txt" or "copying"
            || n.StartsWith("licence", StringComparison.Ordinal)
            || (txt && (n.Contains(".license") || n.StartsWith("license-", StringComparison.Ordinal)
                || n.EndsWith("_license.txt", StringComparison.Ordinal) || n == "license.txt"
                || n.StartsWith("third party notices", StringComparison.Ordinal)
                || n.StartsWith("thirdpartynotices", StringComparison.Ordinal)));
    }

    /// <summary>A located path under AppData, Program Files or ProgramData (volume-relative, backslash form).</summary>
    private static bool IsVendorTreePath(string path)
    {
        var p = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (p.Length == 0) return false;
        return p[0].Equals("Program Files", StringComparison.OrdinalIgnoreCase)
            || p[0].Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase)
            || p[0].Equals("ProgramData", StringComparison.OrdinalIgnoreCase)
            || (p.Length > 2 && p[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
                && p[2].Equals("AppData", StringComparison.OrdinalIgnoreCase));
    }

    private static readonly System.Text.RegularExpressions.Regex ClusterRun =
        new(@"LCN (\d+) x(\d+)", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>Decoded fact (never a severity) on whether the deleted body can still be trusted. "Overwritten"
    /// wins over "hashed": a hash of clusters another file now owns describes that file, not this one.</summary>
    internal static string? ContentState(IReadOnlyDictionary<string, string?> f, AllocationMap.FreeSpace? allocation,
        long clusterBytes, out bool overwritten)
    {
        overwritten = false;
        if (f.GetValueOrDefault("is_directory") == "true") return null;
        long.TryParse(f.GetValueOrDefault("size_bytes"), out var size);
        if (size == 0) return "empty (zero length)";
        if (f.GetValueOrDefault("resident_data") == "true") return "resident in the MFT record";
        var runs = f.GetValueOrDefault("content_clusters") ?? string.Empty;
        if (allocation is { Recognised: true } && clusterBytes > 0)
            foreach (System.Text.RegularExpressions.Match m in ClusterRun.Matches(runs))
                if (long.TryParse(m.Groups[1].Value, out var lcn) && long.TryParse(m.Groups[2].Value, out var len)
                    && !AllocationMap.RangeIsFree(allocation.Extents, lcn * clusterBytes, len * clusterBytes))
                {
                    overwritten = true;
                    return "overwritten — clusters now allocated to another file";
                }
        if (runs.Contains("sparse", StringComparison.Ordinal)) return "not recoverable (sparse)";
        if (f.GetValueOrDefault(ZeroedMarker) == "true") return ZeroedState;
        if (f.GetValueOrDefault(ZeroedMarker) == "partial") return PartiallyZeroedState;
        if (!string.IsNullOrEmpty(f.GetValueOrDefault("sha256")))
            return allocation is { Recognised: true } ? "hashed from free clusters (unverified)" : "hashed (allocation map unavailable)";
        if (size > ContentHashCapBytes) return $"too large to hash (>{ContentHashCapBytes / (1024 * 1024)} MB)";
        return "not hashed (clusters could not be read)";
    }

    /// <summary>Entry number of the NTFS volume root directory.</summary>
    private const long RootDirectoryEntry = 5;

    // NTFS bumps a record's sequence when it is FREED, so a deleted directory sits at recorded + 1 (wrap skips 0).
    private static bool SequenceMatches(ushort actual, ushort recorded, bool inUse)
    {
        if (actual == recorded) return true;
        var next = (ushort)(recorded + 1);
        if (next == 0) next = 1;
        return !inUse && actual == next;
    }

    /// <summary>A directory level from the MFT index (sequence-checked) or else from the journal (exact identity).</summary>
    private static (string Name, long? Parent, ushort ParentSequence, bool FromJournal)? Level(long record, ushort? sequence,
        Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> directories,
        UsnJournalLookup? journal)
    {
        if (directories.TryGetValue(record, out var d) && (sequence is not { } want || SequenceMatches(d.Sequence, want, d.InUse)))
            return (d.Name, d.Parent, d.ParentSequence, false);
        if (sequence is { } q && journal is not null && journal.TryGetDirectory(record, q, out var j))
            return (j.Name, j.ParentRecord, j.ParentSequence, true);
        return null;
    }

    /// <summary>Walk a directory's parent chain to a full path, memoizing every level. Each level comes from the MFT
    /// index or, when that record is missing or was reused, from the $UsnJrnl lookup; the chain must reach the
    /// root or the result is null, never a partial path. Bounded by a visited set AND a depth cap because the
    /// chain is attacker-controlled data off a seized volume. The memo records, per key, whether the
    /// path needed the journal at any level.</summary>
    internal static string? ResolveDirectory(long entry,
        Dictionary<long, (string Name, long? Parent, ushort Sequence, ushort ParentSequence, bool InUse)> directories,
        Dictionary<(long, ushort?), (string? Path, bool ViaJournal)> memo, ushort? expectedSequence = null,
        UsnJournalLookup? journal = null)
    {
        // The record number alone is not an identity: NTFS bumps the sequence when a record is freed and may then
        // reuse it (387 wrong Windows Update paths on the 2026-09-06 host), so every hop is checked by sequence.
        if (entry == RootDirectoryEntry) return string.Empty;
        var topKey = (entry, expectedSequence);
        if (memo.TryGetValue(topKey, out var cachedTop)) return cachedTop.Path;

        var chain = new List<((long, ushort?) Key, string Name, bool FromJournal)>();
        var seen = new HashSet<(long, ushort?)>();
        string? basePath = null;
        var baseViaJournal = false;
        long cur = entry;
        ushort? curSeq = expectedSequence;
        while (true)
        {
            if (cur == RootDirectoryEntry) { basePath = string.Empty; break; }
            var key = (cur, curSeq);
            if (memo.TryGetValue(key, out var hit)) { basePath = hit.Path; baseViaJournal = hit.ViaJournal; break; }
            if (!seen.Add(key) || chain.Count >= MaxParentDepth) break;
            if (Level(cur, curSeq, directories, journal) is not { } lv) break;
            chain.Add((key, lv.Name, lv.FromJournal));
            if (lv.Parent is not { } next || next == cur) break;
            cur = next;
            curSeq = lv.ParentSequence;
        }

        var journalUsed = baseViaJournal;
        for (var i = chain.Count - 1; i >= 0; i--)
        {
            if (basePath is not null)
            {
                var name = chain[i].Name;
                basePath = string.IsNullOrEmpty(name) ? null : basePath.Length == 0 ? name : basePath + "\\" + name;
                journalUsed |= chain[i].FromJournal;
            }
            memo[chain[i].Key] = (basePath, basePath is not null && journalUsed);
        }
        if (chain.Count == 0)
            memo[topKey] = (basePath, false);
        return memo[topKey].Path;
    }

    /// <summary>Why each deleted record did or did not get a content hash. Every bucket is disclosed:
    /// "not hashed" has five distinct causes and they are not interchangeable to an examiner.</summary>
    private struct HashTally
    {
        public int Resident, NonResident, PartiallyZeroed, Zeroed, NoContent, Sparse, OverCap, ReadFailed;
    }

    /// <summary>Which of the five buckets in <see cref="HashTally"/> a record's content falls into —
    /// pure classification, no I/O, so it is safe to call from the sequential walk BEFORE deciding
    /// whether to hash immediately (resident) or defer to the parallel batch (non-resident). Mirrors
    /// the check order the old single-function <c>TryHashContent</c> used, so classification is
    /// byte-for-byte identical to before.</summary>
    private enum HashPlan { Resident, NonResidentPending, NoContent, Sparse, OverCap }

    private static HashPlan ClassifyHash(MftRecord rec)
    {
        if (rec.IsDirectory) return HashPlan.NoContent;
        if (rec.ResidentContent is { Length: > 0 }) return HashPlan.Resident;

        var size = rec.RealSize ?? 0;
        if (size <= 0 || rec.DataRuns.Count == 0) return HashPlan.NoContent;
        if (size > ContentHashCapBytes) return HashPlan.OverCap;
        // A sparse hole has no bytes on the platter. Substituting zeros would digest a body that never
        // existed, and the result would look exactly like a real hash to everything downstream.
        if (rec.DataRuns.Any(r => r.StartLcn < 0)) return HashPlan.Sparse;
        return HashPlan.NonResidentPending;
    }

    /// <summary>Resident $DATA needs no I/O — hash it in place, immediately, on the sequential walk.</summary>
    private static (string Sha256, string Md5, long Bytes) HashResident(byte[] resident) =>
        (Convert.ToHexString(SHA256.HashData(resident)).ToLowerInvariant(),
         Convert.ToHexString(MD5.HashData(resident)).ToLowerInvariant(),
         resident.Length);

    private static Fact WithHash(Fact fact, (string Sha256, string Md5, long Bytes) digest, string source)
    {
        var withHash = new Dictionary<string, string?>(fact.Fields)
        {
            ["sha256"] = digest.Sha256,
            ["md5"] = digest.Md5,
            ["hashed_bytes"] = digest.Bytes.ToString(),
            ["hash_source"] = source,
        };
        return fact with { Fields = withHash };
    }

    /// <summary>wip/mft-bulk-read round 3: bulk-read chunk size for content hashing's cluster-run walk.
    /// This used to call <c>RawVolume.ReadAt</c> — a fresh Seek + a FRESH ARRAY ALLOCATION — once per
    /// CLUSTER (4 KiB), the exact per-record-table pathology already fixed for the FILE-record walk,
    /// recurring here. Measured on the real Windows 11 ARM VM (908 MB $MFT, 887k records, 578 kept
    /// facts): content-hash was 18.43s of a 23.26s walk (80%) even AFTER the record-table read/parse
    /// fixes landed. Large aligned reads into ONE REUSED buffer fix both problems at once.</summary>
    private const int HashReadChunkBytes = 4 * 1024 * 1024;

    /// <summary>W-FINDING-2 item 1 — the digest of a deleted file's NON-RESIDENT body, read back
    /// through its cluster runs. Returns null when the body cannot be reconstructed IN FULL (a short
    /// read at the true end of the volume, or the runs didn't cover the declared size) — never
    /// partial: see <see cref="ContentHashCapBytes"/>. Pure with respect to shared state — touches only
    /// <paramref name="vol"/> and a buffer it allocates itself — so multiple calls can run
    /// concurrently on DIFFERENT <paramref name="vol"/> instances (see <c>RunPendingHashes</c>,
    /// inline in <see cref="ReadMft"/>): it does not touch <see cref="HashTally"/> or <c>facts</c>
    /// itself, so the caller decides tally bucketing and application order, sequentially, afterwards.
    ///
    /// REGRESSION FIXED (2026-09-28, real-host VM): a raw volume handle (unbuffered device I/O, and
    /// apparently a plain-buffered one too once a single read exceeds its internal buffer — verified
    /// on the real host, not merely in the docs) requires BOTH the offset and the LENGTH of every read
    /// to be a multiple of the sector size. The first cut of this fix requested exactly
    /// `min(chunk cap, bytes remaining)` per read, which is only sector-aligned by ACCIDENT — the tail
    /// read of any file whose size (or whose per-chunk remainder) isn't itself a sector multiple asked
    /// for an unaligned length and failed (`appsglobals.txt` 80,787 B, `settingsglobals.txt` 14,750 B,
    /// among others on the real host — hash tally went from 5,270 hashed/0 failed to 2,622/2,648).
    /// Every read below now requests a WHOLE NUMBER OF CLUSTERS (cluster size is itself a sector
    /// multiple, so this is always sector-aligned) at a cluster-aligned offset (runs are LCN-based,
    /// already cluster-aligned); a read is "complete" once it returns at least the bytes the FILE
    /// actually needs from it, not the full rounded-up length — the file's last cluster, or the
    /// volume's very last cluster, legitimately contains fewer real bytes than a whole cluster.</summary>
    internal static (string Sha256, string Md5, long Bytes)? HashNonResident(
        Stream vol, long bytesPerCluster, MftRecord rec, out bool allZero, out bool partiallyZeroed)
    {
        allZero = true;
        var anyZeroCluster = false;
        partiallyZeroed = false;
        var size = rec.RealSize ?? 0;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var remaining = size;

        var clusterSize = (int)bytesPerCluster;
        // How many whole clusters this record could EVER need, so a small deleted file's buffer stays
        // small instead of always paying for the full 4 MiB cap — but never less than one cluster, and
        // never more than the cap. A fresh call per record (rather than one buffer shared across ALL
        // records) keeps this function free of shared mutable state, which is what makes it safe to
        // run in parallel.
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

                // How many of THESE bytes the file actually needs — the rest is padding inside the
                // final cluster past the file's declared size, which must never be hashed. A read is
                // "complete" once it covers this many bytes, even if `got < readLen`: the file's last
                // cluster (or the volume's very last cluster) can legitimately end there.
                var neededHere = (int)Math.Min(readLen, remaining);
                if (got < neededHere)
                    return null; // short of what the FILE needs — a genuine failure, caller counts ReadFailed

                if (allZero && buffer.AsSpan(0, neededHere).ContainsAnyExcept((byte)0))
                    allZero = false;
                // Whole clusters only: the final partial cluster is excluded.
                if (!anyZeroCluster)
                    for (var c = 0; (c + 1) * clusterSize <= neededHere; c++)
                        if (!buffer.AsSpan(c * clusterSize, clusterSize).ContainsAnyExcept((byte)0)) { anyZeroCluster = true; break; }
                sha.AppendData(buffer, 0, neededHere);
                md5.AppendData(buffer, 0, neededHere);
                remaining -= neededHere;
                doneClusters += chunkClusters;
            }
        }
        if (remaining > 0)
            return null; // runs did not cover the stated size
        partiallyZeroed = anyZeroCluster && !allZero;

        return (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                size);
    }

    /// <summary>Depth bound for the parent-chain walk — a real path is nowhere near this deep, so any
    /// chain that reaches it is malformed or hostile.</summary>
    private const int MaxParentDepth = 256;

    /// <summary>Transient field set when a read-back body was all zero bytes; ResolvePaths consumes and removes it.</summary>
    private const string ZeroedMarker = "_body_zeroed";

    private const string ZeroedState = "zeroed (TRIM or wiped)";

    private const string PartiallyZeroedState = "partially zeroed (TRIM likely)";

    /// <summary>The record's CURRENT sequence: emitted, and read by ResolvePaths for the journal delete-time join.</summary>
    private const string SequenceMarker = "mft_sequence_number";

    /// <summary>internal (not private) so the sparse-run rendering is unit-testable without a live
    /// Windows volume — the same reason <see cref="Windows.MftTimelineCollector.ToFact"/> is.</summary>
    internal static Fact ToFact(string moduleId, MftRecord rec) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["record_number"] = rec.RecordNumber.ToString(),
                [SequenceMarker] = rec.SequenceNumber.ToString(),
                ["file_name"] = rec.FileName,
                // Filled by ResolvePaths after the walk — the directory index is only complete then.
                ["path"] = null,
                ["is_directory"] = rec.IsDirectory ? "true" : "false",
                // All three filled by ResolvePaths once the parent chain is known: the account from the
                // path Windows lays out, and the recycle pair from the paired $I stub's resident body.
                ["user_account"] = null,
                ["original_path"] = null,
                ["original_size_bytes"] = null,
                ["parent_record"] = rec.ParentRecord?.ToString(),
                ["parent_sequence"] = rec.ParentSequence.ToString(),
                ["size_bytes"] = rec.RealSize?.ToString(),
                ["allocated_bytes"] = rec.AllocatedSize?.ToString(),
                ["si_created_utc"] = FileTimeIso(rec.SiCreated),
                ["si_modified_utc"] = FileTimeIso(rec.SiModified),
                ["si_mft_changed_utc"] = FileTimeIso(rec.SiMftChanged),
                ["si_accessed_utc"] = FileTimeIso(rec.SiAccessed),
                ["resident_data"] = rec.ResidentData ? "true" : "false",
                // Inline recovery of small resident $DATA (the file body lived inside the MFT record).
                ["resident_content_base64"] = rec.ResidentContent is { Length: > 0 }
                    ? Convert.ToBase64String(rec.ResidentContent)
                    : null,
                // Non-resident: the cluster list where the body lives — recoverable until overwritten.
                // Extraction (reading these clusters) is deferred to carving, Gateway #12.
                //
                // A SPARSE run is written as "sparse", never as its internal sentinel. DecodeDataRuns
                // marks a hole with StartLcn = -1, and that -1 used to be printed straight into this
                // column: 60 of the 435 rows carrying runs on the measured Windows 11 host read
                // "LCN -1 x208", which states an address no carver can read and implies 208 clusters of
                // recoverable content for a body that was never allocated at all. Same class of defect
                // as the ext4 all-ones sentinel the Linux pass fixed — an internal marker escaping into
                // a column an examiner acts on.
                ["content_clusters"] = rec.ResidentData || rec.DataRuns.Count == 0
                    ? null
                    : string.Join("; ", rec.DataRuns.Select(r =>
                        r.StartLcn < 0 ? $"sparse x{r.LengthClusters}" : $"LCN {r.StartLcn} x{r.LengthClusters}")),
            });

    // ---- pure FILE-record parser (no I/O — the tested core) -------------------------------------

    internal sealed class MftRecord
    {
        public long RecordNumber { get; init; }
        public bool InUse { get; init; }
        public bool IsDirectory { get; init; }
        public string? FileName { get; set; }
        public byte FileNameNamespace { get; set; } = 255; // pick the best name across attributes
        public long? ParentRecord { get; set; }
        public ushort ParentSequence { get; set; }
        public ushort SequenceNumber { get; init; }
        public long SiCreated { get; set; }
        public long SiModified { get; set; }
        public long SiMftChanged { get; set; }
        public long SiAccessed { get; set; }
        public long? RealSize { get; set; }
        public long? AllocatedSize { get; set; }
        public bool ResidentData { get; set; }
        public byte[]? ResidentContent { get; set; }
        public IReadOnlyList<(long LengthClusters, long StartLcn)> DataRuns { get; set; } =
            Array.Empty<(long, long)>();
        /// <summary>True if an $ATTRIBUTE_LIST (type 0x20) attribute was seen — this record's OTHER
        /// attributes may continue in extension records this parser does not follow (AllocationMap.Ntfs.cs
        /// refuses rather than trust a $Bitmap it cannot see the whole of).</summary>
        public bool HasAttributeList { get; set; }
    }

    /// <summary>Parse one FILE record (fixup-corrected in place). Returns null if it isn't a "FILE"
    /// record or the update-sequence fixup fails (corrupt/torn record).
    /// <paramref name="rec"/> is a <see cref="Span{T}"/>, not a <c>byte[]</c> — wip/mft-bulk-read:
    /// the chunked walk used to <c>.ToArray()</c> a fresh 1-4 KiB copy out of the chunk buffer for
    /// EVERY record slot (887k times on the real 908 MB host $MFT) just to hand ParseRecord an array.
    /// A <c>byte[]</c> converts implicitly to <see cref="Span{T}"/>, so every existing caller (tests
    /// included) is unaffected; the chunked walk below now slices the chunk buffer in place instead —
    /// ApplyFixup's in-place mutation still lands on the right bytes either way.</summary>
    internal static MftRecord? ParseRecord(Span<byte> rec, long recordNumber)
    {
        if (rec.Length < 0x30 || rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E')
            return null;

        int usaOffset = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(0x04));
        int usaCount = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(0x06));
        if (!NtfsFixup.Apply(rec, usaOffset, usaCount))
            return null;

        int firstAttr = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(0x14));
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(0x16));
        // NTFS bumps this when the record is FREED (deletion), so a deleted parent sits at child's recorded + 1. Comparing it against
        // the sequence a child's $FILE_NAME recorded for its parent is the filesystem's own way of
        // telling a live parent from a recycled one — see ResolveDirectory.
        ushort sequence = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(0x10));

        var result = new MftRecord
        {
            RecordNumber = recordNumber,
            SequenceNumber = sequence,
            InUse = (flags & 0x01) != 0,
            IsDirectory = (flags & 0x02) != 0,
        };

        int pos = firstAttr;
        while (pos + 8 <= rec.Length)
        {
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(rec.Slice(pos));
            if (type == 0xFFFFFFFF)
                break;
            int attrLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(rec.Slice(pos + 4));
            if (attrLen <= 0 || pos + attrLen > rec.Length)
                break;

            byte nonResident = rec[pos + 8];
            int contentOffset = BinaryPrimitives.ReadUInt16LittleEndian(rec.Slice(pos + 0x14));
            var attr = rec.Slice(pos, attrLen);

            switch (type)
            {
                case 0x10 when nonResident == 0: // $STANDARD_INFORMATION (always resident)
                    if (contentOffset + 32 <= attrLen)
                    {
                        var si = attr[contentOffset..];
                        result.SiCreated = BinaryPrimitives.ReadInt64LittleEndian(si);
                        result.SiModified = BinaryPrimitives.ReadInt64LittleEndian(si[8..]);
                        result.SiMftChanged = BinaryPrimitives.ReadInt64LittleEndian(si[16..]);
                        result.SiAccessed = BinaryPrimitives.ReadInt64LittleEndian(si[24..]);
                    }
                    break;

                case 0x30 when nonResident == 0: // $FILE_NAME (always resident)
                    ReadFileName(attr[contentOffset..], attrLen - contentOffset, result);
                    break;

                case 0x80: // $DATA — only the UNNAMED stream is the file body
                    if (rec[pos + 9] == 0) // name length 0 → unnamed
                        ReadData(attr, nonResident, contentOffset, result);
                    break;

                case 0x20: // $ATTRIBUTE_LIST — this record's attributes may continue elsewhere
                    result.HasAttributeList = true;
                    break;
            }
            pos += attrLen;
        }
        return result;
    }

    private static void ReadFileName(ReadOnlySpan<byte> fn, int avail, MftRecord result)
    {
        if (avail < 66)
            return;
        long rawParentRef = BinaryPrimitives.ReadInt64LittleEndian(fn);
        long parentRef = rawParentRef & 0x0000_FFFF_FFFF_FFFF;          // low 48 bits: the record number
        // The TOP 16 bits are the parent's sequence number at the time this name was written. They
        // were being masked away and thrown out, which is why a deleted file whose parent directory
        // record had since been REUSED still resolved to a full, confident, WRONG path: measured on
        // the 2026-09-06 host, 387 Windows Update files were reported inside 'forensight\bin\zh-Hant'
        // because that directory record had been recycled by this tool's own deployment. Keeping the
        // sequence lets ResolveDirectory reject exactly that case.
        ushort parentSeq = (ushort)((rawParentRef >> 48) & 0xFFFF);
        int nameLenChars = fn[64];
        byte ns = fn[65];
        if (66 + nameLenChars * 2 > avail)
            return;
        var name = System.Text.Encoding.Unicode.GetString(fn.Slice(66, nameLenChars * 2));

        // Prefer a Win32/POSIX long name over the DOS 8.3 short name (namespace 2). Lower namespace
        // number = richer name (0 POSIX, 1 Win32, 3 Win32+DOS, 2 DOS-only).
        if (result.FileName is null || ns < result.FileNameNamespace)
        {
            result.FileName = name;
            result.FileNameNamespace = ns;
            result.ParentRecord = parentRef;
            result.ParentSequence = parentSeq;
        }
        // $FILE_NAME also carries a size, but $DATA's is authoritative; use FN only as a fallback.
        result.RealSize ??= BinaryPrimitives.ReadInt64LittleEndian(fn[48..]);
        result.AllocatedSize ??= BinaryPrimitives.ReadInt64LittleEndian(fn[40..]);
    }

    private static void ReadData(ReadOnlySpan<byte> attr, byte nonResident, int contentOffset, MftRecord result)
    {
        if (nonResident == 0)
        {
            result.ResidentData = true;
            int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(attr[0x10..]);
            result.RealSize = len;
            result.AllocatedSize = len;
            if (len > 0 && contentOffset + len <= attr.Length)
                result.ResidentContent = attr.Slice(contentOffset, Math.Min(len, ResidentInlineCap)).ToArray();
        }
        else
        {
            result.ResidentData = false;
            // Non-resident header: 0x28 allocated size, 0x30 real size, 0x20 data-run offset.
            if (attr.Length >= 0x38)
            {
                result.AllocatedSize = BinaryPrimitives.ReadInt64LittleEndian(attr[0x28..]);
                result.RealSize = BinaryPrimitives.ReadInt64LittleEndian(attr[0x30..]);
            }
            int runOffset = BinaryPrimitives.ReadUInt16LittleEndian(attr[0x20..]);
            if (runOffset > 0 && runOffset < attr.Length)
                result.DataRuns = DecodeDataRuns(attr[runOffset..]);
        }
    }

    /// <summary>Decode an NTFS data-run list into (lengthClusters, startLcn) pairs. Each run: a header
    /// byte (low nibble = #length bytes, high nibble = #offset bytes), then the length (LE unsigned)
    /// and the offset (LE SIGNED delta from the previous LCN). A 0-length offset field = sparse hole
    /// (startLcn returned as -1). Header 0x00 ends the list.</summary>
    internal static IReadOnlyList<(long LengthClusters, long StartLcn)> DecodeDataRuns(ReadOnlySpan<byte> runs)
    {
        var result = new List<(long, long)>();
        long lcn = 0;
        int i = 0;
        while (i < runs.Length)
        {
            byte header = runs[i++];
            if (header == 0)
                break;
            int lenBytes = header & 0x0F;
            int offBytes = (header >> 4) & 0x0F;
            // Both fields are NIBBLES (0-15), but only 0-8 can fit a long. Above 8 the shifts below
            // silently mask their count: `(long)b << (8*8)` wraps to a shift of 0 and corrupts the
            // low byte, and `64 - offBytes*8` goes NEGATIVE (offBytes=15 -> -56, which masks to 8)
            // so the sign-extension produces a wildly wrong delta. That delta feeds a raw-volume
            // seek, which would return unrelated sectors as artifact content. A real run list never
            // exceeds 8; a crafted or corrupt one is rejected here.
            if (lenBytes is 0 or > 8 || offBytes > 8 || i + lenBytes + offBytes > runs.Length)
                break;

            long length = 0;
            for (int b = 0; b < lenBytes; b++)
                length |= (long)runs[i + b] << (b * 8);
            i += lenBytes;

            long startLcn;
            if (offBytes == 0)
            {
                startLcn = -1; // sparse
            }
            else
            {
                long delta = 0;
                for (int b = 0; b < offBytes; b++)
                    delta |= (long)runs[i + b] << (b * 8);
                // sign-extend the signed offset delta
                int shift = 64 - offBytes * 8;
                delta = (delta << shift) >> shift;
                lcn += delta;
                startLcn = lcn;
            }
            i += offBytes;
            result.Add((length, startLcn));
            if (result.Count > 4096) // guard against a corrupt run list
                break;
        }
        return result;
    }

    // ---- small helpers ---------------------------------------------------------------------------

    private static string? FileTimeIso(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
