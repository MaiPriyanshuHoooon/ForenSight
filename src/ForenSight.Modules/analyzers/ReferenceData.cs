using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>One reference-data file in the sidecar folder, as the scan will read it.</summary>
public sealed record ReferenceListInfo(string Kind, string Name, string FileName, string Folder, int Count, bool WillLoad);

/// <summary>Lists the operator's reference data and edits the keyword lists, in the format the scan loader reads (one keyword per line, '#' comments, ".substr"/".seize" stems).</summary>
public static partial class ReferenceData
{
    private static readonly (string Folder, string Kind, string Pattern)[] Kinds =
    {
        ("keywords", "Keywords", "*.txt"),
        ("keywords-regex", "Patterns", "*.txt"),
        ("hashsets/known-bad", "Known-Bad Hashes", "*"),
        ("hashsets/known-good", "Known-Good Hashes", "*"),
        ("yara-rules", "YARA Rules", "*.y*"),
        ("crypto-addresses", "Wallet Addresses", "*.txt"),
        ("ioc/c2-ips", "C2 Addresses", "*"),
        ("ioc/c2-domains", "C2 Domains", "*"),
        ("ioc/filename-patterns", "Filename Patterns", "*"),
        ("oui", "MAC Vendors", "*.csv"),
    };

    [GeneratedRegex(@"^\s*(?:(?:private|global)\s+)*rule\s+\w+")]
    private static partial Regex YaraRule();

    /// <summary>Every list under <paramref name="sidecarBase"/>, read once with the loader's own line reader; a missing folder gives an empty list.</summary>
    public static IReadOnlyList<ReferenceListInfo> List(string sidecarBase)
    {
        var result = new List<ReferenceListInfo>();
        foreach (var (folder, kind, pattern) in Kinds)
        {
            var dir = Path.Combine(sidecarBase, folder);
            if (!Directory.Exists(dir)) continue;
            foreach (var file in Directory.EnumerateFiles(dir, pattern, SearchOption.TopDirectoryOnly).Order(StringComparer.Ordinal))
            {
                var fileName = Path.GetFileName(file);
                if (SidecarBase.IsFilesystemMetadata(fileName)) continue;
                var stem = Path.GetFileNameWithoutExtension(file);
                var name = folder == "keywords" ? KeywordListLoader.ParseKeywordStem(stem).Name : stem;
                var count = kind == "YARA Rules" ? SafeRuleCount(file) : KeywordListLoader.ReadLines(file).Count;
                var loads = count > 0 && (folder != "keywords" || fileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase));
                result.Add(new ReferenceListInfo(kind, name, fileName, folder, count, loads));
            }
        }
        return result;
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
        var kept = File.ReadAllLines(file).Where(l => !l.Trim().Equals(keyword.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        var temp = file + ".tmp";
        File.WriteAllLines(temp, kept);
        File.Move(temp, file, overwrite: true);
        return (true, "Removed.");
    }

    /// <summary>True when <paramref name="path"/> sits inside any scanned root, so an edit there would touch an examined volume.</summary>
    public static bool IsUnderAny(string path, IEnumerable<string> roots)
    {
        static string Dir(string p) => Path.GetFullPath(p).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var target = Dir(path);
        return roots.Any(r => target.StartsWith(Dir(r), cmp));
    }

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
