using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Optional offline MAC-prefix (OUI) → manufacturer lookup for the Live/IoC passive ARP-cache
/// surface (docs/decisions/live-ioc.md §0.2 row 3 / §6 Q2): "OUI→manufacturer via an OPTIONAL
/// sidecar file (e.g. &lt;sidecar&gt;/oui/oui.csv, absent → manufacturer omitted, disclosed; never a
/// network lookup)". Same USB-sidecar model/disclosure convention as
/// <c>ForenSight.Modules.Analyzers.SidecarPaths</c> — a missing table degrades to "manufacturer
/// omitted", never a throw and never an IEEE web lookup.
///
/// File shape: CSV, one entry per line, `AA:BB:CC,Manufacturer Name` (prefix may also be written
/// bare hex `AABBCC` — both accepted). Lines starting with '#' or blank are skipped.
/// </summary>
internal static class OuiLookup
{
    // Bounded exactly like EncryptionSidecar's dictionary caps — this is a lookup TABLE (tens of
    // thousands of IEEE-assigned prefixes at most), not an NSRL-scale hashset; no mmap tier needed.
    private const long MaxBytes = 16L * 1024 * 1024;
    private const int MaxLines = 200_000;

    public static string FilePath(CollectionContext context) =>
        Path.Combine(context.SidecarBaseDirectory, "oui", "oui.csv");

    /// <summary>Loads the optional OUI table, or an empty lookup (disclosed) if absent/oversized.
    /// Never throws.</summary>
    public static IReadOnlyDictionary<string, string> Load(string moduleId, CollectionContext context)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var path = FilePath(context);

        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return map; // no sidecar table — manufacturer field stays omitted, silently (normal shape)
            if (info.Length > MaxBytes)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The manufacturer lookup table '{Path.GetFileName(path)}' was not loaded. It exceeds the {MaxBytes / (1024 * 1024)}MB " +
                    "cap; manufacturer field omitted for all devices.");
                return map;
            }

            int lineCount = 0;
            foreach (var raw in File.ReadLines(path))
            {
                if (++lineCount > MaxLines)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"The manufacturer lookup table '{Path.GetFileName(path)}' was only partly loaded. It exceeds the {MaxLines:N0}-line cap and was " +
                        "truncated at that point.");
                    break;
                }

                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;

                var comma = line.IndexOf(',');
                if (comma < 0)
                    continue;

                var prefix = NormalizePrefix(line[..comma]);
                var vendor = line[(comma + 1)..].Trim();
                if (prefix is not null && vendor.Length > 0)
                    map[prefix] = vendor;
            }

            SidecarPathsDisclosure(moduleId, context, path, map.Count);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The manufacturer lookup table '{Path.GetFileName(path)}' could not be read ({ex.GetType().Name}); " +
                "manufacturer field omitted for all devices.");
        }

        return map;
    }

    /// <summary>Looks up a MAC address's manufacturer by its first 3 octets. Returns null when the
    /// table is empty/absent or the prefix isn't in it — callers omit the field, never fabricate one.</summary>
    public static string? Resolve(IReadOnlyDictionary<string, string> table, string macAddress)
    {
        var prefix = NormalizePrefix(macAddress);
        return prefix is not null && table.TryGetValue(prefix, out var vendor) ? vendor : null;
    }

    /// <summary>Normalizes any of "AA:BB:CC", "AA-BB-CC", "AABBCC", or a full MAC down to the
    /// upper-case 6-hex-digit OUI prefix. Returns null for anything that isn't at least 6 hex digits.</summary>
    private static string? NormalizePrefix(string raw)
    {
        var hex = new string(raw.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        return hex.Length >= 6 ? hex[..6] : null;
    }

    private static void SidecarPathsDisclosure(string moduleId, CollectionContext context, string path, int count)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Loaded the manufacturer lookup table '{Path.GetFileName(path)}' with {count:N0} manufacturer prefix{(count == 1 ? "" : "es")}. " +
            "It was read from the tool media, never the target or the network.");
    }
}
