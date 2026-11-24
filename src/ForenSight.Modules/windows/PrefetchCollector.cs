using ForenSight.Core;
using ForenSight.Modules.Common;
using Prefetch;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Prefetch sub-collector for Gateway #15 phase-1a (docs/decisions/filesystem-system-artifacts.md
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

    /// <summary>Drop Prefetch's <c>\VOLUME{serial-guid}\</c> device prefix, leaving the volume-relative
    /// path. Returns the input unchanged when there is no such prefix — a UNC or already-relative entry
    /// is passed through rather than mangled.</summary>
    private static string StripVolumePrefix(string name)
    {
        if (!name.StartsWith(@"\VOLUME{", StringComparison.OrdinalIgnoreCase))
            return name;
        var close = name.IndexOf('}');
        return close < 0 || close + 1 >= name.Length ? name : name[(close + 1)..];
    }

    /// <summary>Splits <c>\VOLUME{time-serial}\rest</c> once into (rest, serial); serial is only an exact 8-hex-digit segment, never list-parsed. Null when there is no such prefix.</summary>
    internal static (string Rel, string? Serial)? ParseVolumePrefix(string name)
    {
        if (!name.StartsWith(@"\VOLUME{", StringComparison.OrdinalIgnoreCase)) return null;
        var close = name.IndexOf('}');
        if (close < 0 || close + 1 >= name.Length) return null;
        var inner = name[@"\VOLUME{".Length..close];
        var seg = inner[(inner.LastIndexOf('-') + 1)..];
        var ok = inner.Contains('-') && seg.Length == 8 && seg.All(Uri.IsHexDigit);
        return (name[(close + 1)..], ok ? seg.ToUpperInvariant() : null);
    }

    /// <summary>The executable's volume-relative path and volume serial (8 upper-case hex, the LNK form); exact name match first, else a unique prefix match for a header name truncated at 29 chars; nulls when none or ambiguous.</summary>
    internal static (string? Path, string? Serial) ExecutableLocation(IEnumerable<string> filenames, string? exeName)
    {
        if (string.IsNullOrEmpty(exeName)) return (null, null);
        var parsed = filenames.Select(ParseVolumePrefix).Where(p => p is not null).Select(p => p!.Value).ToList();
        foreach (var p in parsed)
            if (p.Rel.EndsWith(@"\" + exeName, StringComparison.OrdinalIgnoreCase)) return (p.Rel, p.Serial);
        if (exeName.Length < 29) return (null, null);
        var hits = parsed.Where(p => p.Rel[(p.Rel.LastIndexOf('\\') + 1)..].StartsWith(exeName, StringComparison.OrdinalIgnoreCase)).ToList();
        return hits.Count == 1 ? (hits[0].Rel, hits[0].Serial) : (null, null);
    }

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
                    $"{Sub}: the Prefetch folder was not found on this computer. '{prefetchDir}' does not exist on this host; skipped.");
                return Array.Empty<Fact>();
            }
            files = Directory.EnumerateFiles(prefetchDir, "*.pf").Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // C:\Windows\Prefetch's default ACL denies listing to non-Administrators — this is the
            // expected shape of "not elevated", not a bug.
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{Sub}: the Prefetch folder could not be listed (probably not elevated). Listing '{prefetchDir}' failed ({ex.GetType().Name}); " +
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
                    $"{Sub}: {Path.GetFileName(file)} could not be read and was skipped. It failed to parse ({ex.GetType().Name}); " +
                    "other prefetch files unaffected.");
                continue;
            }

            // Volume-relative, so the reader sees WINDOWS\SYSTEM32\X.DLL rather than the device form
            // \VOLUME{01dd39f14393af9d-f243a779}\WINDOWS\SYSTEM32\X.DLL (§4A). The prefix is stripped
            // BEFORE the exclusion check so the shared Windows fragments match, and identically on both.
            var nonSystem = pf.Filenames
                .Select(StripVolumePrefix)
                .Where(f => !SystemPathExclusions.IsStockSystemPath(f, context.TargetPath, context.HostOs))
                .ToList();

            var (exePath, exeSerial) = ExecutableLocation(pf.Filenames, pf.Header.ExecutableFilename);
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["pf_file"] = Path.GetFileName(file),
                    ["executable"] = pf.Header.ExecutableFilename,
                    // Where the program ran from and on which volume (matches LNK volume_serial_number), so a removable-drive run joins to its LNK.
                    ["executable_path"] = exePath,
                    ["volume_serial"] = exeSerial,
                    // prefetch_hash is gone: it is the hash segment of pf_file, printed a second time
                    // in its own column (Rule 4C, redundant).
                    ["run_count"] = pf.RunCount.ToString(),
                    ["last_run_times_utc"] = string.Join(";", pf.LastRunTimes.Select(t => t.UtcDateTime.ToString("o"))),
                    ["volume_count"] = pf.VolumeCount.ToString(),
                    ["referenced_files_count"] = pf.Filenames.Count.ToString(),
                    // §4B, and the whole point of reading this list. The old sample was the first 25
                    // referenced files, which on every one of the 268 entries of the real Windows 11 host
                    // meant NTDLL.DLL, KERNEL32.DLL, KERNELBASE.DLL, the .NLS locale tables — the stock
                    // DLLs EVERY process loads — each carrying an identical unreadable
                    // "\VOLUME{01dd39f14393af9d-f243a779}\" prefix. It answered neither question an
                    // investigator brings to Prefetch. What this program touched that is NOT stock Windows
                    // does, so that is what is sampled, through the same shared exclusion set every other
                    // file scanner uses. The full count above is unchanged, and a program that referenced
                    // nothing but system DLLs reports 0 here — which is itself the answer.
                    ["non_system_files_count"] = nonSystem.Count.ToString(),
                    ["non_system_files_sample"] = nonSystem.Count == 0
                        ? null
                        : string.Join(" | ", nonSystem.Take(ReferencedFilesSample)),
                    // Only when TRUE. It was "False" on all 268 entries of the real Windows 11 host, and a
                    // column that says "nothing went wrong" on every row is Rule 4C noise — but a record
                    // that DID fail to parse is worth flagging, so the column appears exactly when it has
                    // something to say and the report drops it when it does not.
                    ["parsing_error"] = pf.ParsingError ? "true" : null,
                }));
        }

        return facts;
    }
}
