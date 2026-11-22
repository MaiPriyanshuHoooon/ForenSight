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
            if (!file.EndsWith(".hashidx", StringComparison.OrdinalIgnoreCase)) return CountHashLines(file);
            using var store = MappedFileHashSetStore.TryOpen(file, kind.StartsWith("Known-Good", StringComparison.Ordinal));
            return (int)Math.Min(store?.Count ?? 0, int.MaxValue);
        }
        return KeywordListLoader.ReadLines(file).Count;
    }

    // Counts data lines without building entries, so a multi-GB list does not stall the window; a CSV header row is not an entry.
    private static int CountHashLines(string file)
    {
        try
        {
            var count = 0;
            var first = true;
            foreach (var raw in File.ReadLines(file))
            {
                var line = raw.AsSpan().Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                if (first)
                {
                    first = false;
                    var field = line.ToString().Split(',', ';', '\t')[0].Trim('"', ' ');
                    if (field.Length > 0 && !field.All(Uri.IsHexDigit)) continue;
                }
                count++;
            }
            return count;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static int SafeRuleCount(string file)
    {
        try { return File.ReadLines(file).Count(l => YaraRule().IsMatch(l)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static string KeywordsDir(string sidecarBase) => Path.Combine(sidecarBase, "keywords");

    public const int MaxListNameLength = 64;
    public const int MaxKeywordLength = 256;

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    /// <summary>The keywords a list file holds, as the scan reads them; empty when the folder cannot be read.</summary>
    public static IReadOnlyList<string> ReadKeywords(string sidecarBase, string listFile)
    {
        try { return KeywordListLoader.ReadLines(Path.Combine(KeywordsDir(sidecarBase), Path.GetFileName(listFile))); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return Array.Empty<string>(); }
    }

    /// <summary>Adds one keyword to an existing list file, or to a new list when <paramref name="listFile"/> is a plain name. Trims, rejects empty, skips a duplicate; refuses a folder on a scanned volume.</summary>
    public static (bool Ok, string Message) AddKeyword(string sidecarBase, string listFile, string keyword, IEnumerable<string>? scannedRoots = null)
    {
        keyword = keyword.Trim();
        if (keyword.Length == 0) return (false, "Enter a keyword.");
        if (keyword.Length > MaxKeywordLength) return (false, $"Enter a keyword of {MaxKeywordLength} characters or fewer.");
        if (keyword.StartsWith('#') || keyword.Contains('\n') || keyword.Contains('\r')) return (false, "Enter a single-line keyword that does not start with #.");
        if (!Directory.Exists(sidecarBase)) return (false, "No reference data found.");
        var file = ResolveFile(sidecarBase, listFile);
        if (file is null) return (false, "Enter a list name using letters, numbers, spaces, - or _, not a reserved device name, up to 64 characters.");
        string? temp = null;
        try
        {
            if (OnScannedVolume(KeywordsDir(sidecarBase), scannedRoots)) return (false, ScannedMessage);
            if (ReadKeywordsAt(file).Contains(keyword, StringComparer.OrdinalIgnoreCase)) return (false, "Already in the list.");
            Directory.CreateDirectory(KeywordsDir(sidecarBase));
            var existing = File.Exists(file) ? File.ReadAllText(file) : "";
            temp = Path.Combine(KeywordsDir(sidecarBase), "." + Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllText(temp, existing + (existing.Length > 0 && !existing.EndsWith('\n') ? "\n" : "") + keyword + "\n");
            File.Move(temp, file, overwrite: true);
            temp = null;
            return (true, "Added.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return (false, "Unable to save the keyword. The reference data folder is not writable.");
        }
        finally { DeleteQuietly(temp); }
    }

    /// <summary>Removes every line equal to <paramref name="keyword"/> (ignoring case) from a list, keeping comments and the rest.</summary>
    public static (bool Ok, string Message) RemoveKeyword(string sidecarBase, string listFile, string keyword, IEnumerable<string>? scannedRoots = null)
    {
        string? temp = null;
        try
        {
            var file = Path.Combine(KeywordsDir(sidecarBase), Path.GetFileName(listFile));
            if (OnScannedVolume(KeywordsDir(sidecarBase), scannedRoots)) return (false, ScannedMessage);
            if (!File.Exists(file)) return (false, "List not found.");
            var all = File.ReadAllLines(file);
            var kept = all.Where(l => !l.Trim().Equals(keyword.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
            if (kept.Count == all.Length) return (false, "Not in the list.");
            temp = Path.Combine(KeywordsDir(sidecarBase), "." + Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllLines(temp, kept);
            File.Move(temp, file, overwrite: true);
            temp = null;
            return (true, "Removed.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return (false, "Unable to save the change. The reference data folder is not writable.");
        }
        finally { DeleteQuietly(temp); }
    }

    private const string ScannedMessage = "Unable to edit reference data. The folder is on a volume selected for scanning.";

    private static void DeleteQuietly(string? path)
    {
        if (path is null) return;
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>True when <paramref name="path"/> is on a volume selected for scanning, by the scan's own MountBoundary rule.</summary>
    public static bool IsOnScannedVolume(string path, IEnumerable<string> scannedRoots) =>
        scannedRoots.Any(r => MountBoundary.PathRule(r, HostOsDetector.Current)(Path.GetFullPath(path)));

    // The folder is checked as written and as its symlinks resolve, so a link onto a scanned volume is refused.
    private static bool OnScannedVolume(string folder, IEnumerable<string>? scannedRoots)
    {
        var roots = scannedRoots?.ToList();
        if (roots is null || roots.Count == 0) return false;
        if (IsOnScannedVolume(folder, roots)) return true;
        try
        {
            var target = new DirectoryInfo(folder).ResolveLinkTarget(returnFinalTarget: true)?.FullName;
            if (target is not null && IsOnScannedVolume(target, roots)) return true;
            // A linked parent (the sidecar folder itself) resolves through its real path.
            var parent = new DirectoryInfo(Path.GetDirectoryName(Path.GetFullPath(folder))!).ResolveLinkTarget(returnFinalTarget: true)?.FullName;
            return parent is not null && IsOnScannedVolume(Path.Combine(parent, Path.GetFileName(folder)), roots);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
    }

    // A path that is not an existing list file is a new list's name; names cannot carry path or stem characters, and match existing lists ignoring case.
    private static string? ResolveFile(string sidecarBase, string listFile)
    {
        var dir = KeywordsDir(sidecarBase);
        var existing = Path.Combine(dir, Path.GetFileName(listFile));
        if (File.Exists(existing)) return existing;
        var name = listFile.Trim();
        if (name.Length == 0 || name.Length > MaxListNameLength || ReservedNames.Contains(name)) return null;
        if (!name.All(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '_')) return null;
        var wanted = name + ".txt";
        try
        {
            if (Directory.Exists(dir) && Directory.EnumerateFiles(dir).FirstOrDefault(f => Path.GetFileName(f).Equals(wanted, StringComparison.OrdinalIgnoreCase)) is { } match) return match;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Path.Combine(dir, wanted);
    }

    private static IReadOnlyList<string> ReadKeywordsAt(string file) => File.Exists(file) ? KeywordListLoader.ReadLines(file) : Array.Empty<string>();
}
