using System.IO.Compression;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// FSEvents sub-collector for Gateway #15 phase-2b (docs/gateways/filesystem-system-artifacts.md
/// §1.2 row "FSEvents"): reads every per-volume <c>/.fseventsd/&lt;hex&gt;</c> gzip-compressed log
/// file and decodes it with <see cref="FsEventsParser"/> — a coarse filesystem-change timeline
/// that survives file deletion (the event says a path was removed; it doesn't need the path to
/// still exist).
///
/// Targeted enumeration only (§ "Prefer targeted enumeration... never sequential full-disk
/// crawls"): the root/boot volume's <c>/.fseventsd</c> plus one level down into
/// <c>/Volumes/&lt;name&gt;/.fseventsd</c> for other mounted volumes — never a filesystem walk.
/// A boot-volume mount alias occasionally also appears under <c>/Volumes</c>; if so its events are
/// read twice (once via <c>/</c>, once via the alias) — a redundant-but-harmless duplication, not
/// a correctness bug, not worth a dedup pass for a first Lab-tier cut.
///
/// No raw-volume-bypass route exists for macOS in this codebase yet (only Windows has
/// <see cref="WindowsRawVolumeReader"/> so far) — same disclosed-fallback-only posture every other
/// macOS Live/Lab collector in this suite already takes (e.g. <c>MacRecentItemsCollector</c>,
/// <c>MacInstallLogCollector</c>): a standard <see cref="FileStream"/> read, footprint-disclosed
/// as a potential atime touch, never a silent skip.
///
/// Two defensive caps beyond <see cref="FsEventsParser.MaxRecords"/>: (1) a per-file gzip
/// decompression cap (<see cref="MaxDecompressedBytesPerFile"/>) — an attacker-crafted small gzip
/// file must not be trusted to expand to an unbounded size (a "zip bomb"); truncating and
/// disclosing beats an unbounded allocation. (2) a per-directory file-count cap
/// (<see cref="MaxFilesPerDirectory"/>) — real <c>.fseventsd</c> directories hold at most a few
/// hundred retained log files before macOS itself rotates/deletes older ones.
/// </summary>
internal static class FsEventsCollector
{
    private const string Sub = "macOS FSEvents";

    // FSEvents log files are named as a 16-hex-digit starting event id. The directory also
    // commonly holds a plain-text "fseventsd-uuid" file (not gzip) and sometimes a lock file —
    // neither matches this pattern and both are silently skipped by construction, not "missed".
    private static readonly Regex LogFileName = new(@"^[0-9a-fA-F]{16}$", RegexOptions.Compiled);

    private const long MaxDecompressedBytesPerFile = 256L * 1024 * 1024; // 256MB per-file decompression ceiling
    private const int MaxFilesPerDirectory = 1_000; // defensive; real dirs run to low hundreds
    private const int MaxVolumes = 64; // defensive cap on /Volumes enumeration

    public static Task<IReadOnlyList<Fact>> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        var facts = new List<Fact>();
        int totalSkipped = 0;
        bool capHit = false;

        foreach (var fseventsDir in CandidateDirectories(moduleId, context))
        {
            if (capHit)
                break;

            IReadOnlyList<string> files;
            try
            {
                if (!Directory.Exists(fseventsDir))
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: '{fseventsDir}' not present — skipped.");
                    continue;
                }
                // Targeted: ONE known directory, top-level only — never a recursive/full-disk crawl.
                files = Directory.EnumerateFiles(fseventsDir)
                    .Where(f => LogFileName.IsMatch(Path.GetFileName(f)))
                    .Take(MaxFilesPerDirectory)
                    .ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{fseventsDir}' failed ({ex.GetType().Name}) — likely needs Full Disk " +
                    "Access (TCC) or elevation. Skipped, other volumes unaffected.");
                continue;
            }

            foreach (var file in files)
            {
                if (facts.Count >= FsEventsParser.MaxRecords)
                {
                    capHit = true;
                    break;
                }

                try
                {
                    using var fileStream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: reading '{file}' via the standard file API (no macOS raw-volume-bypass " +
                        "route exists in this codebase yet — disclosed fallback, may touch this file's atime).");

                    var (buffer, gzipTruncated) = ReadGzipCapped(fileStream, MaxDecompressedBytesPerFile);
                    if (gzipTruncated)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"{Sub}: '{file}' decompressed past the {MaxDecompressedBytesPerFile / (1024 * 1024):N0}MB " +
                            "per-file cap — only the data up to the cap was parsed (zip-bomb defense).");

                    var records = FsEventsParser.Parse(buffer, out int skipped, out bool parseTruncated);
                    totalSkipped += skipped;
                    if (parseTruncated)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"{Sub}: '{file}' stopped early — an unrecognized page signature or an impossible " +
                            "declared page size was hit. Records parsed before that point are kept.");

                    foreach (var r in records)
                    {
                        facts.Add(ToFact(moduleId, file, r));
                        if (facts.Count >= FsEventsParser.MaxRecords)
                            break;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    // InvalidDataException also covers a GZipStream that isn't actually valid gzip
                    // (a corrupt/truncated/hostile file) — isolate this ONE file, siblings unaffected.
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: '{file}' failed to read/decompress ({ex.GetType().Name}) — skipped, other files unaffected.");
                }
            }
        }

        if (totalSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {totalSkipped:N0} corrupt/unrecognized page or record span(s) were skipped across all " +
                "files — every record successfully parsed before and after each one is kept.");
        if (capHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: hit the {FsEventsParser.MaxRecords:N0}-record cap for this run — the timeline is TRUNCATED.");

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    /// <summary>The root/boot volume's <c>.fseventsd</c> plus one level into <c>/Volumes</c> for
    /// other mounted volumes — bounded, targeted, never a filesystem walk.</summary>
    private static IEnumerable<string> CandidateDirectories(string moduleId, CollectionContext context)
    {
        yield return "/.fseventsd";

        const string volumesRoot = "/Volumes";
        List<string> volumeDirs;
        try
        {
            volumeDirs = Directory.Exists(volumesRoot)
                ? Directory.EnumerateDirectories(volumesRoot).Take(MaxVolumes).ToList()
                : new List<string>();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: listing '{volumesRoot}' failed ({ex.GetType().Name}) — only the boot volume was checked.");
            yield break;
        }

        foreach (var v in volumeDirs)
            yield return Path.Combine(v, ".fseventsd");
    }

    /// <summary>Decompress a gzip stream up to <paramref name="capBytes"/>, TRUNCATING (not
    /// throwing) if the decompressed data would exceed it — the same truncate-and-disclose
    /// tradeoff <c>UsnJrnlCollector.ReadCapped</c> already applies, but here the cap guards
    /// against attacker-controlled decompression EXPANSION (a zip bomb), not just a large file.
    /// </summary>
    private static (byte[] Buffer, bool Truncated) ReadGzipCapped(Stream compressed, long capBytes)
    {
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress, leaveOpen: true);
        using var mem = new MemoryStream();
        var chunk = new byte[81920];
        long total = 0;
        bool truncated = false;
        int n;
        while ((n = gzip.Read(chunk, 0, chunk.Length)) > 0)
        {
            long room = capBytes - total;
            if (room <= 0)
            {
                truncated = true;
                break;
            }
            int toWrite = n > room ? (int)room : n;
            mem.Write(chunk, 0, toWrite);
            total += toWrite;
            if (toWrite < n)
            {
                truncated = true;
                break;
            }
        }
        return (mem.ToArray(), truncated);
    }

    private static Fact ToFact(string moduleId, string sourceFile, FsEventsParser.FsEventRecord r) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = r.Path,
                ["event_id"] = r.EventId.ToString(),
                ["node_id"] = r.NodeId?.ToString(),
                ["dls_version"] = r.Version == FsEventsParser.DlsVersion.V2 ? "DLS2" : "DLS1",
                ["event_flags_raw"] = "0x" + r.EventFlags.ToString("x8"),
                ["event_flags_decoded"] = FsEventsParser.DecodeFlags(r.EventFlags),
                ["source_file"] = sourceFile,
            });
}
