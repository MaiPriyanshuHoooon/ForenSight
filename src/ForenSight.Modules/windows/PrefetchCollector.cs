using ForenSight.Core;
using Prefetch;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Prefetch sub-collector for Gateway #15 phase-1a (docs/gateways/filesystem-system-artifacts.md
/// §6.5): <c>C:\Windows\Prefetch\*.pf</c> — executable run count, last-run times (up to 8), and
/// referenced files. Parsing is delegated entirely to Eric Zimmerman's <c>Prefetch</c> 2026.5.2
/// (MIT) per §6.3 — no hand-rolled .pf parser.
///
/// Directory listing uses <see cref="Directory.EnumerateFiles"/> (targeted, single non-recursive
/// directory — not a full-disk crawl) purely to discover filenames; every file's BYTES then go
/// through <see cref="WindowsHiveAccess.TryReadFileBytes"/> (raw-volume-first, disclosed-fallback,
/// §6.2) so the .pf body itself is read the same honest way every other artifact in this suite is.
/// </summary>
internal static class PrefetchCollector
{
    private const string Sub = "Prefetch";

    // Real Prefetch dirs hold a few hundred files even on a busy machine; this is a defensive cap
    // against a directory listing gone wrong, not a realistic ceiling.
    private const int MaxFiles = 5_000;

    // Facts carry a bounded SAMPLE of referenced files (a .pf can reference thousands of DLLs) —
    // the full count is still reported, just not every path inline in one field.
    private const int ReferencedFilesSample = 25;

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var prefetchDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");

        // S1 hardening: this directory listing is built from the HOST's own special folder, not
        // context.TargetPath — see WindowsHiveAccess.DiscloseHostRootedEnumeration's doc for why (no
        // raw target-volume directory-listing capability exists yet). No-op on a live boot-volume scan.
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, Sub, prefetchDir);

        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(prefetchDir))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{prefetchDir}' does not exist on this host — skipped.");
                return Array.Empty<Fact>();
            }
            files = Directory.EnumerateFiles(prefetchDir, "*.pf").Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // C:\Windows\Prefetch's default ACL denies listing to non-Administrators — this is the
            // expected shape of "not elevated", not a bug.
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: listing '{prefetchDir}' failed ({ex.GetType().Name}) — likely unelevated; " +
                "the directory's default ACL restricts listing to Administrators/SYSTEM. Skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();

            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, file);
            if (bytes is null)
                continue; // already disclosed by TryReadFileBytes

            IPrefetch pf;
            try
            {
                using var ms = new MemoryStream(bytes, writable: false);
                pf = PrefetchFile.Open(ms, file);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{Path.GetFileName(file)}' failed to parse ({ex.GetType().Name}) — skipped, " +
                    "other prefetch files unaffected.");
                continue;
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["pf_file"] = Path.GetFileName(file),
                    ["executable"] = pf.Header.ExecutableFilename,
                    ["prefetch_hash"] = pf.Header.Hash,
                    ["run_count"] = pf.RunCount.ToString(),
                    ["last_run_times_utc"] = string.Join(";", pf.LastRunTimes.Select(t => t.UtcDateTime.ToString("o"))),
                    ["volume_count"] = pf.VolumeCount.ToString(),
                    ["referenced_files_count"] = pf.Filenames.Count.ToString(),
                    ["referenced_files_sample"] = string.Join(" | ", pf.Filenames.Take(ReferencedFilesSample)),
                    ["parsing_error"] = pf.ParsingError.ToString(),
                }));
        }

        return facts;
    }
}
