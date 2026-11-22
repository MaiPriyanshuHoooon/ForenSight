using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>One reference-data file in the sidecar folder, as the scan will read it.</summary>
public sealed record ReferenceListInfo(string Kind, string Name, string FileName, string Folder, int Count, bool WillLoad);

/// <summary>Lists the operator's reference data and edits the keyword lists, in the format the scan loader reads (one keyword per line, '#' comments, ".substr"/".seize" stems).</summary>
public static partial class ReferenceData
{
    private static readonly (string Folder, string Kind, string[] Extensions)[] Kinds =
    {
        ("keywords", "Keywords", new[] { ".txt" }),
        ("keywords-regex", "Patterns", new[] { ".txt" }),
        ("hashsets/known-bad", "Known-Bad Hashes", Array.Empty<string>()),
        ("hashsets/known-good", "Known-Good Hashes", Array.Empty<string>()),
        ("yara-rules", "YARA Rules", new[] { ".yar", ".yara" }),
        ("crypto-addresses", "Wallet Addresses", new[] { ".txt" }),
        ("ioc/c2-ips", "C2 Addresses", Array.Empty<string>()),
        ("ioc/c2-domains", "C2 Domains", Array.Empty<string>()),
        ("ioc/filename-patterns", "Filename Patterns", Array.Empty<string>()),
        ("oui", "MAC Vendors", new[] { ".csv" }),
    };

    [GeneratedRegex(@"^\s*(?:(?:private|global)\s+)*rule\s+\w+")]
    private static partial Regex YaraRule();

    /// <summary>Every list under <paramref name="sidecarBase"/>, enumerated and counted with the loaders' own readers; a missing folder gives an empty list.</summary>
    public static IReadOnlyList<ReferenceListInfo> List(string sidecarBase)
    {
        var result = new List<ReferenceListInfo>();
        foreach (var (folder, kind, extensions) in Kinds)
        {
            foreach (var file in SidecarPaths.ListFiles(Path.Combine(sidecarBase, folder)))
            {
                if (extensions.Length > 0 && !extensions.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase)) continue;
                var stem = Path.GetFileNameWithoutExtension(file);
                var name = folder == "keywords" ? KeywordListLoader.ParseKeywordStem(stem).Name : stem;
                var count = Count(file, kind);
                result.Add(new ReferenceListInfo(kind, name, Path.GetFileName(file), folder, count, count > 0));
            }
        }
        return result;
    }

    // Text lists use the loaders' line reader; a .hashidx reads its header only, never as text.
    private static int Count(string file, string kind)
    {
        if (kind == "YARA Rules") return SafeRuleCount(file);
        if (kind.EndsWith("Hashes", StringComparison.Ordinal))
        {
            if (!file.EndsWith(".hashidx", StringComparison.OrdinalIgnoreCase)) return HashsetLoader.ParseFile(file).Entries.Count;
            using var store = MappedFileHashSetStore.TryOpen(file, kind.StartsWith("Known-Good", StringComparison.Ordinal));
            return (int)Math.Min(store?.Count ?? 0, int.MaxValue);
        }
        return KeywordListLoader.ReadLines(file).Count;
    }

    private static int SafeRuleCount(string file)
    {
        try { return File.ReadLines(file).Count(l => YaraRule().IsMatch(l)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static string KeywordsDir(string sidecarBase) => Path.Combine(sidecarBase, "keywords");

    /// <summary>The keywords a list file holds, as the scan reads them.</summary>
    public static IReadOnlyList<string> ReadKeywords(string sidecarBase, string listFile) =>
        KeywordListLoader.ReadLines(Path.Combine(KeywordsDir(sidecarBase), Path.GetFileName(listFile)));

    /// <summary>Adds one keyword to an existing list file, or to a new list when <paramref name="listFile"/> is a plain name. Trims, rejects empty, skips a duplicate.</summary>
    public static (bool Ok, string Message) AddKeyword(string sidecarBase, string listFile, string keyword)
    {
        keyword = keyword.Trim();
        if (keyword.Length == 0) return (false, "Enter a keyword.");
        if (keyword.StartsWith('#') || keyword.Contains('\n') || keyword.Contains('\r')) return (false, "Enter a single-line keyword that does not start with #.");
        if (!Directory.Exists(sidecarBase)) return (false, "No reference data found.");
        var file = ResolveFile(sidecarBase, listFile);
        if (file is null) return (false, "Enter a list name using letters, numbers, spaces, - or _.");
        if (ReadKeywordsAt(file).Contains(keyword, StringComparer.OrdinalIgnoreCase)) return (false, "Already in the list.");

        Directory.CreateDirectory(KeywordsDir(sidecarBase));
        var needsBreak = File.Exists(file) && new FileInfo(file).Length > 0 && !EndsWithNewline(file);
        File.AppendAllText(file, (needsBreak ? "\n" : "") + keyword + "\n");
        return (true, "Added.");
    }

    /// <summary>Removes every line equal to <paramref name="keyword"/> (ignoring case) from a list, keeping comments and the rest.</summary>
    public static (bool Ok, string Message) RemoveKeyword(string sidecarBase, string listFile, string keyword)
    {
        var file = Path.Combine(KeywordsDir(sidecarBase), Path.GetFileName(listFile));
        if (!File.Exists(file)) return (false, "List not found.");
        var all = File.ReadAllLines(file);
        var kept = all.Where(l => !l.Trim().Equals(keyword.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        if (kept.Count == all.Length) return (false, "Not in the list.");
        var temp = file + ".tmp";
        File.WriteAllLines(temp, kept);
        File.Move(temp, file, overwrite: true);
        return (true, "Removed.");
    }

    /// <summary>True when <paramref name="path"/> is on a volume selected for scanning, by the scan's own MountBoundary rule.</summary>
    public static bool IsOnScannedVolume(string path, IEnumerable<string> scannedRoots) =>
        scannedRoots.Any(r => MountBoundary.PathRule(r, HostOsDetector.Current)(Path.GetFullPath(path)));

    // A path that is not an existing list file is a new list's name; names cannot carry path or stem characters.
    private static string? ResolveFile(string sidecarBase, string listFile)
    {
        var existing = Path.Combine(KeywordsDir(sidecarBase), Path.GetFileName(listFile));
        if (File.Exists(existing)) return existing;
        var name = listFile.Trim();
        return name.Length > 0 && name.All(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '_') ? Path.Combine(KeywordsDir(sidecarBase), name + ".txt") : null;
    }

    private static IReadOnlyList<string> ReadKeywordsAt(string file) => File.Exists(file) ? KeywordListLoader.ReadLines(file) : Array.Empty<string>();

    private static bool EndsWithNewline(string file)
    {
        using var s = File.OpenRead(file);
        s.Seek(-1, SeekOrigin.End);
        return s.ReadByte() == '\n';
    }
}
