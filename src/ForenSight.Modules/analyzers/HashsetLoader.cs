using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

internal enum HashAlgoKind { Unknown, Md5, Sha256 }

/// <summary>One hashset entry: the raw hash bytes and, when the source format carries it, the
/// file size (the MAG24 prefilter signal, docs/decisions/keyword-hash.md §3/§5 #6/#7).</summary>
internal readonly record struct HashsetEntry(byte[] Hash, long? SizeBytes);

/// <summary>One loaded, named hashset with its known-good/known-bad tag, detected algorithm, and
/// default severity (gateway §5 #3 "Per-list/set metadata: kind, algo, default severity").
/// <see cref="DefaultSeverity"/> is meaningless for a known-good set (a hit there suppresses,
/// never scores).</summary>
internal sealed record LoadedHashset(string Name, bool KnownGood, HashAlgoKind Algo, IReadOnlyList<HashsetEntry> Entries, Severity DefaultSeverity, bool Seize = false);   // Seize: this file was marked seize-on-match and is a known-bad set

/// <summary>Result of the known-bad size-prefilter scan (gateway §5 #6/#7): the distinct sizes
/// to prefilter on, plus whether any loaded known-bad set carried NO sizes at all (a plain
/// hash-per-line list — the common abuse.ch/MalwareBazaar MD5 export shape). A sizeless set can't
/// be prefiltered, so its presence is the collector's signal to fall back to hashing every
/// category-matched candidate instead of silently matching nothing (fix B1).</summary>
internal readonly record struct KnownBadSizeIndexResult(IReadOnlySet<long> Sizes, bool HasSizelessSet)
{
    /// <summary>True the instant ANY known-bad set was loaded (sized or sizeless) — false means
    /// the known-bad folder is empty/absent, the only case that stays a zero-read no-op.</summary>
    public bool AnySetLoaded => Sizes.Count > 0 || HasSizelessSet;
}

/// <summary>
/// Loads USB-sidecar hashsets (docs/decisions/keyword-hash.md §4/§5 #3): plain hash-per-line,
/// `hash,size` CSV, an NSRL-RDS-shaped quoted CSV (header carries "SHA-256"/"MD5"/"FileSize"
/// columns), and a Project VIC-shaped JSON array (crypto-hash fields only — PhotoDNA/perceptual
/// fields are read never, per the §0.3 scope boundary). Kind (known-good vs known-bad) comes from
/// which sidecar subfolder a file lives in (<c>hashsets/known-good/</c> vs
/// <c>hashsets/known-bad/</c>) rather than a separate manifest — one less format to invent, and
/// mirrors the keyword engine's filename-convention approach.
///
/// Every format is bounded by <see cref="MaxHashsetFileBytes"/> (whole file, checked before any
/// read) and <see cref="MaxHashsetEntries"/> (parsed entry count, checked while reading) — a
/// hostile or corrupt sidecar file cannot OOM the process. Both caps are a safety backstop for
/// this in-memory TEXT loader, and they never apply to NSRL-scale sets: those ship as a `.hashidx`
/// binary index, which this loader skips outright (see the guard in every enumeration below) and
/// <see cref="MappedFileHashSetStore"/> memory-maps with no entry cap at all — the H1 tier is
/// built, not deferred. The CSV/plain-text formats
/// still stream line-by-line (no whole-file buffering of raw TEXT), but every parsed row is kept
/// as a <see cref="HashsetEntry"/> in the returned list — that list itself IS fully materialized
/// in memory for every format, JSON included; the caps above are what keeps that bounded.
/// </summary>
internal static class HashsetLoader
{
    // Tests pass small maxBytes/maxEntries to ParseFile/LoadAll; production uses these caps.
    internal const long MaxHashsetFileBytes = 256 * 1024 * 1024;
    internal const int MaxHashsetEntries = 5_000_000;

    public static IReadOnlyList<LoadedHashset> LoadAll(AnalysisContext context, string moduleId, long maxBytes = MaxHashsetFileBytes, int maxEntries = MaxHashsetEntries)
        => LoadAll(context.SidecarBaseDirectory, context.Footprint, context.SidecarDigests, moduleId, maxBytes, maxEntries);

    /// <summary>Collector-side entry: a collector has no <see cref="AnalysisContext"/>, only the sidecar directory.</summary>
    public static IReadOnlyList<LoadedHashset> LoadAll(string sidecarBaseDirectory, FootprintLog footprint, SidecarDigests? digests, string moduleId, long maxBytes = MaxHashsetFileBytes, int maxEntries = MaxHashsetEntries)
    {
        var baseDir = SidecarPaths.HashsetsDir(sidecarBaseDirectory);
        var results = new List<LoadedHashset>();
        results.AddRange(LoadFolder(Path.Combine(baseDir, "known-good"), knownGood: true, footprint, digests, moduleId, maxBytes, maxEntries));
        results.AddRange(LoadFolder(Path.Combine(baseDir, "known-bad"), knownGood: false, footprint, digests, moduleId, maxBytes, maxEntries));
        return results;
    }

    /// <summary>
    /// The collector-side MAG24 prefilter's input (docs/decisions/keyword-hash.md §0.1/§3):
    /// every distinct file size that appears in a KNOWN-BAD sidecar set, plus whether a sizeless
    /// known-bad set was loaded (fix B1 — see <see cref="KnownBadSizeIndexResult"/>). Known-good
    /// (NSRL-class) sets never drive this index — per gateway §5 #7 they are "a lookup on
    /// already-computed hashes," never a reason to read a new file. Takes a plain directory path
    /// (not <see cref="AnalysisContext"/>) so the collector layer, which has no analyzer context,
    /// can call it too — see <c>FileHashProvider</c>/<c>FileCategoryModule</c> in
    /// ForenSight.Modules (Common/Crossplatform).
    /// </summary>
    /// <summary>Whether any known-good set (text or .hashidx) sits on the sidecar. Used only to
    /// tell "nothing was hashed" apart from "nothing matched" in the footprint — it never changes
    /// what gets read.</summary>
    public static bool AnyKnownGoodSetPresent(string sidecarBaseDirectory) =>
        SidecarPaths.ListFiles(Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-good")).Count > 0;

    public static KnownBadSizeIndexResult LoadKnownBadSizeIndex(string sidecarBaseDirectory, string moduleId, FootprintLog footprint)
    {
        var dir = Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-bad");
        var sizes = new HashSet<long>();
        var hasSizeless = false;

        foreach (var file in SidecarPaths.ListFiles(dir))
        {
            // .hashidx is the binary mmap tier (HashMatcher.Load owns it) — never text-parse it.
            if (file.EndsWith(".hashidx", StringComparison.OrdinalIgnoreCase))
                continue;
            var (entries, truncated) = ParseFile(file);
            if (truncated)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"Keyword/Hash: the known-bad hashset '{Path.GetFileName(file)}' was only partly loaded. It exceeded the loader's " +
                    $"{MaxHashsetFileBytes / (1024 * 1024)}MB/{MaxHashsetEntries:N0}-entry safety cap and was " +
                    "truncated (some entries not loaded; the size-prefilter built from this file is incomplete).");
            }
            if (entries.Count == 0)
                continue;

            var sizedCount = 0;
            foreach (var entry in entries)
            {
                if (entry.SizeBytes is { } s)
                {
                    sizes.Add(s);
                    sizedCount++;
                }
            }
            if (sizedCount == 0)
                hasSizeless = true; // B1: a plain hash-per-line file — can't be size-prefiltered
        }

        return new KnownBadSizeIndexResult(sizes, hasSizeless);
    }

    private static IEnumerable<LoadedHashset> LoadFolder(string dir, bool knownGood, FootprintLog footprint, SidecarDigests? digests, string moduleId, long maxBytes, int maxEntries)
    {
        var results = new List<LoadedHashset>();
        foreach (var file in SidecarPaths.ListFiles(dir))
        {
            // .hashidx is the binary mmap tier (HashMatcher.Load owns it) — never text-parse it.
            if (file.EndsWith(".hashidx", StringComparison.OrdinalIgnoreCase))
                continue;
            var (entries, truncated) = ParseFile(file, maxBytes, maxEntries);
            if (truncated)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"Keyword/Hash: the {(knownGood ? "known-good" : "known-bad")} hashset '{Path.GetFileName(file)}' was only partly loaded. " +
                    $"It exceeded the loader's {maxBytes / (1024 * 1024)}MB/{maxEntries:N0}-entry " +
                    "safety cap and was truncated (some entries not loaded). This is a corrupt/hostile-file backstop " +
                    "for TEXT hashsets only; NSRL-scale sets ship as a .hashidx binary index, which this loader " +
                    "skips entirely and MappedFileHashSetStore mmaps without any entry cap.");
            }
            var parsed = ParseListStem(Path.GetFileNameWithoutExtension(file), Severity.High);
            if (entries.Count == 0)
            {
                if (parsed.Seize) SidecarPaths.DiscloseSeizeIgnored(footprint, moduleId, file, "it loaded no entries");
                continue;
            }

            var algo = entries[0].Hash.Length switch { 16 => HashAlgoKind.Md5, 32 => HashAlgoKind.Sha256, _ => HashAlgoKind.Unknown };

            // Optional per-set severity override via filename suffix ("<name>.high.txt" etc.) —
            // same lightweight filename-convention approach as the keyword engine's ".substr"
            // suffix (one less manifest format to invent). Defaults to High for known-bad
            // (gateway §4/§5 #4); irrelevant for known-good (suppression only, never scores).
            var seize = parsed.Seize && !knownGood;   // a known-good set suppresses; a flag there is disclosed once by DiscloseUnsupportedSeize
            results.Add(new LoadedHashset(parsed.Name, knownGood, algo, entries, parsed.Severity, seize));
            SidecarPaths.DisclosureLoad(footprint, digests, moduleId, knownGood ? "known-good hashset" : "known-bad hashset", file, entries.Count, seize);
        }
        return results;
    }

    /// <summary>Parses one sidecar hashset file. Returns the parsed entries (capped at
    /// <see cref="MaxHashsetEntries"/>) and whether the cap (file-size OR entry-count) was hit —
    /// callers footprint-log a truncation, never silently under-load.</summary>
    internal static (List<HashsetEntry> Entries, bool Truncated) ParseFile(string path, long maxBytes = MaxHashsetFileBytes, int maxEntries = MaxHashsetEntries)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return (new List<HashsetEntry>(), false);
            if (info.Length > maxBytes)
                return (new List<HashsetEntry>(), true); // whole file skipped — too large to safely buffer

            using var reader = new StreamReader(path);
            // Format sniffing must ignore leading '#' comments/blank lines: a provenance header like
            // "# … distinct SHA-256 …" would otherwise trip LooksLikeNsrlHeader and parse the whole
            // file as a headed CSV whose columns don't exist -> ZERO entries, silently. Hit for real
            // by tools/provision-sidecar.py's abuse.ch export (ProvisionedSidecarLoadTests).
            string? firstLine;
            while ((firstLine = reader.ReadLine()) is not null)
            {
                var t = firstLine.Trim();
                if (t.Length > 0 && !t.StartsWith('#'))
                    break;
            }
            if (firstLine is null)
                return (new List<HashsetEntry>(), false);

            var trimmed = firstLine.TrimStart();
            if (trimmed.StartsWith('[') || trimmed.StartsWith('{'))
                return ParseJson(path, maxEntries); // re-reads the file itself (needs the full JSON text); already size-capped above

            if (LooksLikeNsrlHeader(firstLine))
                return ParseCsvWithHeader(firstLine, reader, maxEntries);

            var entries = new List<HashsetEntry>();
            var truncated = false;
            TryAddPlainOrSizeCsvLine(firstLine, entries);
            string? line;
            while (!truncated && (line = reader.ReadLine()) is not null)
            {
                TryAddPlainOrSizeCsvLine(line, entries);
                if (entries.Count >= maxEntries)
                    truncated = true;
            }
            return (entries, truncated);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (new List<HashsetEntry>(), false);
        }
    }

    /// <summary>Shared with <see cref="KeywordMatcher"/>'s regex-list loader so the
    /// "&lt;name&gt;.high.txt" severity convention means the same thing for a regex list as it
    /// does for a hashset — one convention, one implementation.</summary>
    internal static (string Name, Severity Severity) ParseSeveritySuffix(string stem, Severity fallback)
    {
        var (name, severity, _) = ParseListStem(stem, fallback);
        return (name, severity);
    }

    /// <summary>Name, severity and the seize-on-match flag of a list file stem, in any token order.</summary>
    internal static (string Name, Severity Severity, bool Seize) ParseListStem(string stem, Severity fallback)
    {
        var (name, sev, seize) = SidecarPaths.ParseStem(stem, "low", "medium", "high");
        return (name, sev switch { "low" => Severity.Low, "medium" => Severity.Medium, "high" => Severity.High, _ => fallback }, seize);
    }

    private static bool LooksLikeNsrlHeader(string line) =>
        line.Contains("SHA-256", StringComparison.OrdinalIgnoreCase) || line.Contains("\"MD5\"", StringComparison.OrdinalIgnoreCase);

    private static void TryAddPlainOrSizeCsvLine(string raw, List<HashsetEntry> entries)
    {
        var line = raw.Trim();
        if (line.Length == 0 || line.StartsWith('#'))
            return;

        var parts = line.Split(',', 2);
        if (!TryParseHex(parts[0].Trim().Trim('"'), out var hash))
            return;

        long? size = null;
        if (parts.Length > 1 && long.TryParse(parts[1].Trim().Trim('"'), out var s))
            size = s;

        entries.Add(new HashsetEntry(hash, size));
    }

    private static (List<HashsetEntry> Entries, bool Truncated) ParseCsvWithHeader(string headerLine, StreamReader reader, int maxEntries)
    {
        var headers = SplitCsvLine(headerLine);
        var sha256Idx = headers.FindIndex(h => h.Trim('"').Equals("SHA-256", StringComparison.OrdinalIgnoreCase));
        var md5Idx = headers.FindIndex(h => h.Trim('"').Equals("MD5", StringComparison.OrdinalIgnoreCase));
        var sizeIdx = headers.FindIndex(h => h.Trim('"').Equals("FileSize", StringComparison.OrdinalIgnoreCase));
        var hashIdx = sha256Idx >= 0 ? sha256Idx : md5Idx;

        var entries = new List<HashsetEntry>();
        if (hashIdx < 0)
            return (entries, false);

        var truncated = false;
        string? line;
        while (!truncated && (line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0)
                continue;
            var fields = SplitCsvLine(line);
            if (hashIdx >= fields.Count || !TryParseHex(fields[hashIdx].Trim('"'), out var hash))
                continue;

            long? size = null;
            if (sizeIdx >= 0 && sizeIdx < fields.Count && long.TryParse(fields[sizeIdx].Trim('"'), out var s))
                size = s;

            entries.Add(new HashsetEntry(hash, size));
            if (entries.Count >= maxEntries)
                truncated = true;
        }
        return (entries, truncated);
    }

    private static List<string> SplitCsvLine(string line)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        foreach (var c in line)
        {
            if (c == '"') { inQuotes = !inQuotes; continue; }
            if (c == ',' && !inQuotes) { fields.Add(sb.ToString()); sb.Clear(); continue; }
            sb.Append(c);
        }
        fields.Add(sb.ToString());
        return fields;
    }

    private static (List<HashsetEntry> Entries, bool Truncated) ParseJson(string path, int maxEntries)
    {
        var entries = new List<HashsetEntry>();

        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var root = doc.RootElement;
        var items = root.ValueKind == JsonValueKind.Array
            ? root.EnumerateArray()
            : root.ValueKind == JsonValueKind.Object && root.TryGetProperty("hashes", out var arr) && arr.ValueKind == JsonValueKind.Array
                ? arr.EnumerateArray()
                : Enumerable.Empty<JsonElement>();

        var truncated = false;
        foreach (var item in items)
        {
            if (item.ValueKind != JsonValueKind.Object)
                continue;

            // Crypto-hash fields only — PhotoDNA/perceptual fields are never read here (§0.3
            // scope boundary: perceptual/fuzzy matching is deliberately not implemented).
            var hashText = JsonHelpers.GetString(item, "sha256") ?? JsonHelpers.GetString(item, "SHA256")
                ?? JsonHelpers.GetString(item, "md5") ?? JsonHelpers.GetString(item, "MD5");
            if (hashText is null || !TryParseHex(hashText, out var hash))
                continue;

            long? size = null;
            if (item.TryGetProperty("size", out var sizeEl) && sizeEl.ValueKind == JsonValueKind.Number && sizeEl.TryGetInt64(out var s))
                size = s;

            entries.Add(new HashsetEntry(hash, size));
            if (entries.Count >= maxEntries)
            {
                truncated = true;
                break;
            }
        }
        return (entries, truncated);
    }

    // Accepts MD5 (32 hex chars) and SHA256 (64 hex chars); a 40-char SHA1 value is recognized
    // as valid hex but intentionally not modeled as its own HashAlgoKind — Planning.md §10.1
    // scopes this engine to MD5/SHA256, matching FileCategoryEngine's own signature-only scope.
    private static bool TryParseHex(string text, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (text.Length is not (32 or 40 or 64) || !text.All(Uri.IsHexDigit))
            return false;
        bytes = Convert.FromHexString(text);
        return true;
    }
}
