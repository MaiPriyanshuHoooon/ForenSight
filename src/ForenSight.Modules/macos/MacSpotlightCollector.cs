using ForenSight.Core;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Spotlight store sub-collector for Gateway #22 (docs/gateways/spotlight-store.md): reads the
/// per-volume metadata index at <c>&lt;volume&gt;/.Spotlight-V100/Store-V2/&lt;uuid&gt;/</c> and
/// emits one fact per decoded record that carries at least one property — including
/// <c>_kMDItemFileName</c>, <c>kMDItemWhereFroms</c> (download provenance), and records whose file
/// no longer exists on the volume (the index outlives deletion; see gateway §5).
///
/// Store discovery deliberately mirrors <see cref="FsEventsCollector.CandidateDirectories"/>'s fixed-
/// location approach rather than <c>MacDeletedCollector.ResolveTargetAsync</c>'s <c>stat</c>/<c>
/// diskutil</c> resolution: this module is Gateway #15-family (macOS Lab tier) and is barred from
/// spawning a child process at all (<c>OsArtifactsCliIntegrityTests
/// .No_gateway15_module_spawns_a_child_process</c>), so the boot volume's Data-volume split location
/// is named explicitly rather than resolved.
///
/// The container/table format (header, block walk incl. the real volume store's variable block
/// sizes, LZ4 'bv41' decompression, the attribute and category map tables, and the record's own
/// uint32-length-prefix framing) is proven correct against TWO real stores — see
/// <see cref="SpotlightStoreParser"/>'s class doc for the full byte-level trace. Property-VALUE
/// decode is proven solid on the per-user CoreSpotlight store (thousands of clean, coherent
/// multi-property records) AND on the real volume store: 37,480 of 38,127 records (98.3%) decode a
/// clean _kMDItemFileName, and kMDItemWhereFroms yields real download URLs. An earlier build read
/// 95 of 38,127 because the prefix field before the timestamp was consumed as a fixed 1 byte; it is
/// a varint that happens to be a single 0x00 on the per-user store, so one store "verified" it and
/// the other desynced every property after it. Records that do not decode to exactly their declared
/// length are counted and dropped, never emitted as plausible-looking text.
/// </summary>
internal static class MacSpotlightCollector
{
    private const string Sub = "Spotlight Store";
    private const int MaxVolumes = 64; // defensive cap on the mounted-volumes enumeration, mirrors FsEventsCollector
    private const int MaxStoreDirsPerVolume = 16; // real hosts have exactly one Store-V2/<uuid>; generous headroom only
    private const long MaxStoreFileBytes = 256L * 1024 * 1024; // per-file read cap; only the prefix up to this is parsed, disclosed if hit
    private const int MaxRecordsPerFile = 50_000; // report-size sanity cap, well under SpotlightStoreParser.DefaultMaxRecords
    private static readonly TimeSpan ParseBudget = TimeSpan.FromMinutes(2);

    public static Task<IReadOnlyList<Fact>> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        var facts = new List<Fact>();
        bool anyStoreDirFound = false;

        foreach (var spotlightRoot in CandidateSpotlightRoots(moduleId, context))
        {
            // No Directory.Exists(spotlightRoot) pre-check here either, for the same reason as the
            // storeV2 check below: if spotlightRoot itself is what's inaccessible, resolving storeV2
            // underneath it fails the exact same way and is disclosed correctly either way.
            var storeV2 = Path.Combine(spotlightRoot, "Store-V2");
            IReadOnlyList<string> storeDirs;
            try
            {
                // Deliberately NOT gated behind Directory.Exists(storeV2) first: verified on this real
                // host that Directory.Exists — like File.Exists — swallows EACCES and returns false,
                // indistinguishable from genuine absence. The real volume store sits at
                // '.Spotlight-V100' with mode drwx--x--- (owner root, group _mds_stores only), so an
                // unprivileged run cannot even traverse INTO it to resolve 'Store-V2' — Directory.Exists
                // on that child path silently reports "not present" for what is actually a permission
                // denial. This is the exact fabrication class the FsEventsCollector bug already taught
                // this codebase: only Directory.EnumerateDirectories itself distinguishes
                // DirectoryNotFoundException (genuinely absent) from UnauthorizedAccessException
                // (denied) — so that's the ONLY call allowed to decide which disclosure fires.
                storeDirs = Directory.EnumerateDirectories(storeV2).Take(MaxStoreDirsPerVolume).ToList();
            }
            catch (UnauthorizedAccessException)
            {
                // Gateway §8 ceiling #1: unelevated, the volume store is unreadable. Disclosed as
                // DENIED, never silently folded into "nothing found" — a denial and an empty index
                // are different forensic facts and must not look the same in the report.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{storeV2}' was DENIED (Permission denied) — this run is unelevated. " +
                    "The volume Spotlight store requires elevation to read; this is a denial, not an empty result.");
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{storeV2}' not present — skipped.");
                continue;
            }
            catch (IOException ex)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{storeV2}' failed ({ex.GetType().Name}) — skipped, other volumes unaffected.");
                continue;
            }

            foreach (var storeDir in storeDirs)
            {
                anyStoreDirFound = true;
                CollectOneStoreDir(moduleId, context, spotlightRoot, storeDir, facts);
            }
        }

        if (!anyStoreDirFound)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: no 'Store-V2/<uuid>' directory was found on any candidate volume this run — " +
                "either every candidate volume path was absent/denied (see entries above) or none has " +
                "an active Spotlight index (e.g. 'mdutil -i off', or the index was erased with 'mdutil -E' " +
                "— gateway ceiling #2: the store is a cache, not a durable log).");

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    /// <summary>Every candidate location for <c>.Spotlight-V100</c>: the pre-Catalina/non-split root,
    /// the Catalina+ boot volume's real Data-volume split location (named explicitly — this module
    /// cannot shell out to <c>diskutil</c> to resolve it, see class doc), and every other locally-
    /// mounted fixed volume's own <c>.Spotlight-V100</c>. Mirrors
    /// <see cref="FsEventsCollector.CandidateDirectories"/> exactly (same verified DriveInfo caveats).</summary>
    internal static IReadOnlyList<string> CandidateSpotlightRoots(string moduleId, CollectionContext context)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var dirs = new List<string>();
        void AddCandidate(string dir) { if (seen.Add(dir)) dirs.Add(dir); }

        AddCandidate("/.Spotlight-V100"); // pre-Catalina / non-split hosts
        // Catalina+ System/Data split: verified on a real host (Gateway #22 §1) that the real store
        // lives here and is NOT firmlinked to /. A fixed OS location, not a user path.
        AddCandidate("/System/Volumes/Data/.Spotlight-V100");

        DriveInfo[] drives;
        try
        {
            drives = DriveInfo.GetDrives();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: enumerating mounted volumes failed ({ex.GetType().Name}) — only the two fixed candidates were checked.");
            return dirs;
        }

        foreach (var d in drives.Where(d => d.DriveType == DriveType.Fixed).Take(MaxVolumes))
            AddCandidate(Path.Combine(d.Name, ".Spotlight-V100"));

        return dirs;
    }

    private static void CollectOneStoreDir(
        string moduleId, CollectionContext context, string spotlightRoot, string storeDir, List<Fact> facts)
    {
        IReadOnlyDictionary<long, SpotlightStoreParser.AttributeInfo> attrTable;
        IReadOnlyDictionary<long, string> catTable;
        try
        {
            var attrOffsets = ReadCapped(Path.Combine(storeDir, "dbStr-1.map.offsets"), moduleId, context);
            var attrData = ReadCapped(Path.Combine(storeDir, "dbStr-1.map.data"), moduleId, context);
            var catOffsets = ReadCapped(Path.Combine(storeDir, "dbStr-2.map.offsets"), moduleId, context);
            var catData = ReadCapped(Path.Combine(storeDir, "dbStr-2.map.data"), moduleId, context);
            if (attrOffsets is null || attrData is null || catOffsets is null || catData is null)
                return; // already disclosed by ReadCapped
            attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
            catTable = SpotlightStoreParser.ParseCategoryTable(catOffsets, catData);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading the attribute/category tables under '{storeDir}' failed ({ex.GetType().Name}) — this store directory skipped.");
            return;
        }

        if (attrTable.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{storeDir}' attribute table decoded to zero entries — not a recognizable Spotlight store, skipped.");
            return;
        }

        // Gateway §8 ceiling #4: store.db and .store.db are two generations of the same index; both
        // are read and every fact records which one it came from.
        foreach (var (fileName, generation) in new[] { ("store.db", "store.db"), (".store.db", ".store.db") })
            CollectOneGeneration(moduleId, context, spotlightRoot, storeDir, fileName, generation, attrTable, catTable, facts);
    }

    private static void CollectOneGeneration(
        string moduleId, CollectionContext context, string spotlightRoot, string storeDir, string fileName,
        string generation, IReadOnlyDictionary<long, SpotlightStoreParser.AttributeInfo> attrTable,
        IReadOnlyDictionary<long, string> catTable, List<Fact> facts)
    {
        var path = Path.Combine(storeDir, fileName);
        var bytes = ReadCapped(path, moduleId, context);
        if (bytes is null) return; // already disclosed by ReadCapped (absent/denied/failed)

        SpotlightStoreParser.ParseStats stats;
        IReadOnlyList<SpotlightStoreParser.SpotlightRecord> records;
        try
        {
            records = SpotlightStoreParser.ParseStore(bytes, attrTable, catTable, out stats, MaxRecordsPerFile, ParseBudget);
        }
        catch (Exception ex)
        {
            // Fault isolation (gateway §3): this ONE generation's parse aborted — the sibling
            // generation and every other store directory are unaffected.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: parsing '{path}' aborted on a malformed/hostile store ({ex.GetType().Name}) — isolated; other sources unaffected.");
            return;
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: parsed '{path}' — {stats.BlocksDecoded:N0}/{stats.BlocksTotal:N0} data blocks decompressed " +
            $"({stats.BlocksFailedDecompress:N0} failed, {stats.BlocksUnrecognizedMagic:N0} non-data blocks skipped), " +
            $"{stats.RecordsParsed:N0} records parsed ({stats.RecordsMalformedSkipped:N0} malformed/skipped, " +
            $"{stats.RecordsPropertyLoopTruncated:N0} had their property list stop early on an unrecognized " +
            $"property id/value type — whatever properties were already decoded for those records are kept, " +
            "not discarded), " + $"{stats.PropertiesDecoded:N0} total property values decoded." +
            (stats.RecordCapHit ? $" TRUNCATED: hit the {MaxRecordsPerFile:N0}-record cap for this file." : "") +
            (stats.TimeBudgetHit ? $" TRUNCATED: hit the {ParseBudget.TotalMinutes:N0}-minute parse budget for this file." : ""));

        if (bytes.LongLength >= MaxStoreFileBytes)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{path}' is at least {MaxStoreFileBytes / (1024 * 1024):N0}MB — only that much of the file " +
                "was read and parsed (per-file size cap); records past that point in the file are NOT represented.");

        // Build the item→(parent,name) map for parent-chain path reconstruction (gateway §4),
        // structurally identical to LinuxDeletedCollector's ext4 approach: item id is the record's own
        // id, parent id is its containing directory's item id. NOT reused verbatim from
        // MacDeletedCollector.BuildPath — that helper's completion check is hardcoded to the fixed
        // APFS root inode (2), which has no meaning in Spotlight's own item-id space.
        var byItem = new Dictionary<long, (long ParentId, string Name)>();
        foreach (var r in records)
            if (r.Properties.TryGetValue("_kMDItemFileName", out var fn) && fn.Length > 0)
                byItem[r.ItemId] = (r.ParentId, fn);

        int emitted = 0;
        foreach (var r in records)
        {
            if (r.Properties.Count == 0) continue; // nothing recoverable — not worth a fact

            var fields = new Dictionary<string, string?>
            {
                ["item_id"] = "0x" + r.ItemId.ToString("x"),
                ["parent_id"] = r.ParentId.ToString(),
                ["last_updated_utc"] = r.LastUpdatedUtc?.ToString("O"),
                ["source_generation"] = generation,
                ["source_store_dir"] = storeDir,
                ["volume"] = spotlightRoot,
            };

            if (r.Properties.TryGetValue("_kMDItemFileName", out var fileNameVal))
                fields["file_name"] = fileNameVal;
            if (r.Properties.TryGetValue("kMDItemContentType", out var contentType))
                fields["content_type"] = contentType;
            if (r.Properties.TryGetValue("kMDItemWhereFroms", out var whereFroms))
            {
                fields["where_froms"] = whereFroms;
                fields["where_froms_fidelity"] = "Decoded from the Spotlight metadata store, verified against a " +
                    "real volume store where this field yields genuine download URLs. Spotlight records where a " +
                    "file came from at index time; it is provenance recorded by the OS, not proof the user " +
                    "performed the download, and the store is a cache whose entries are evicted over time.";
            }

            if (byItem.TryGetValue(r.ItemId, out var self))
            {
                var (path2, complete) = BuildItemPath(r.ItemId, byItem);
                fields["path_complete"] = complete.ToString();
                // Only emitted when the chain actually resolved. An unresolved chain yields "/name", which
                // reads as "this file sat at the volume root" — a claim about where evidence lived that the
                // data does not support. Measured on a real volume store: NOT ONE of 100,006 parent ids
                // matched any parsed record's item id, so the gateway §4 parent-chain premise is unproven
                // and no path is asserted until it is.
                if (!complete)
                    fields["path_fidelity"] = "NOT RECONSTRUCTED — the parent chain did not resolve, so no path " +
                        "is claimed for this record. The file name is reported on its own; where the file lived " +
                        "is unknown from this artifact alone.";
                else
                {
                    fields["reconstructed_path"] = path2;
                    // Resolved against the volume the store was FOUND on, not the boot volume: a store under
                    // /Volumes/EXTERNAL reconstructs paths rooted at "/", and stat'ing those on the examiner's
                    // own boot disk reported files that are sitting on the mounted external drive as deleted.
                    var livePath = Path.GetFullPath(Path.Combine(spotlightRoot, path2.TrimStart('/')));
                    var contained = livePath.StartsWith(
                        Path.GetFullPath(spotlightRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                        StringComparison.Ordinal) || livePath == Path.GetFullPath(spotlightRoot);
                    // A recovered name is seized-media data and may contain "..", so a path that escapes the
                    // volume is never stat'ed and never judged.
                    var liveness = contained
                        ? MacDeletedCollector.CheckLiveness(livePath)
                        : MacDeletedCollector.Liveness.Undeterminable;
                    fields["liveness_checked_at"] = contained ? livePath : "(not checked — reconstructed path escaped the volume root)";
                    fields["liveness"] = liveness switch
                    {
                        MacDeletedCollector.Liveness.ProvablyAbsent => "ProvablyAbsent — the index still has a record for a file that is now gone from the volume",
                        MacDeletedCollector.Liveness.Present => "Present",
                        _ => "Undeterminable — could not confirm presence or absence (e.g. a permissions error on a parent directory); NOT reported as a deletion",
                    };
                }
            }

            var otherProps = r.Properties
                .Where(kv => kv.Key is not ("_kMDItemFileName" or "kMDItemContentType" or "kMDItemWhereFroms"))
                .Select(kv => $"{kv.Key}={kv.Value}");
            var otherJoined = string.Join(" | ", otherProps);
            if (otherJoined.Length > 0) fields["other_properties"] = otherJoined;

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, fields));
            emitted++;
        }

        if (emitted == 0 && records.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{path}' decoded {records.Count:N0} record(s) but none carried any recognizable " +
                "property (every property loop stopped on its very first entry) — no facts emitted from this file.");
    }

    /// <summary>Rebuilds a path from the parent chain built out of THIS run's own parsed records —
    /// necessarily bounded to what was actually parsed (the record cap, the per-file size cap, and
    /// whichever store generation was read), so <c>Complete</c> is very often false on a real, large
    /// store; that is the honest, expected outcome (gateway §4), not a bug. Guard-bounded against a
    /// cyclic/hostile parent chain.</summary>
    internal static (string Path, bool Complete) BuildItemPath(long itemId, Dictionary<long, (long ParentId, string Name)> byItem)
    {
        var parts = new List<string>();
        long cur = itemId;
        bool complete = false;
        for (int guard = 0; guard < 256 && byItem.TryGetValue(cur, out var info); guard++)
        {
            parts.Add(info.Name);
            cur = info.ParentId;
            if (cur == 0) { complete = true; break; } // 0 observed as the terminal parent id on both real stores' shallow chains
        }
        parts.Reverse();
        return ("/" + string.Join("/", parts), complete);
    }

    private static byte[]? ReadCapped(string path, string moduleId, CollectionContext context)
    {
        // No File.Exists(path) pre-check: verified (CLAUDE.md's Real-Host Verification Gate; same
        // root cause already fixed above for Directory.Exists) that File.Exists ALSO collapses EACCES
        // into false, indistinguishable from genuine absence. Opening the stream directly and reading
        // the exception TYPE is the only reliable way to tell "this store-uuid directory listed fine
        // but this one file inside it is individually root-owned" from "the file genuinely isn't here".
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' via the standard file API — no macOS raw-volume-bypass route exists " +
                "in this codebase yet (disclosed fallback, may touch this file's atime).");
            long take = Math.Min(stream.Length, MaxStoreFileBytes);
            var buffer = new byte[take];
            int total = 0, n;
            while (total < take && (n = stream.Read(buffer, total, (int)take - total)) > 0)
                total += n;
            return buffer;
        }
        catch (UnauthorizedAccessException)
        {
            // Gateway §8 ceiling #1: unelevated denial is disclosed as DENIED, never as empty.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' was DENIED (Permission denied) — this run is unelevated. " +
                "This is a denial, not an empty/absent result.");
            return null;
        }
        catch (FileNotFoundException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{path}' not present — skipped.");
            return null;
        }
        catch (IOException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: reading '{path}' failed ({ex.GetType().Name}) — skipped, other files unaffected.");
            return null;
        }
    }
}
