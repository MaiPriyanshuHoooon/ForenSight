namespace ForenSight.Core;

/// <summary>This run's own process id, binary path and absolute output folder, taken from the runtime (never from collected facts) so the tool can exclude itself without a target process being able to spoof it.</summary>
public sealed record RunIdentity(int Pid, string ImagePath, string OutputFolder)
{
    public const string FootprintPrefix = "Scan identity (this scan's own process and output folder, excluded from correlation and the Triage Assessment): ";

    private const string LegacyPrefix = "Run identity (the tool's own process and output folder, excluded from correlation and the verdict): ";

    public static RunIdentity? Current(string outputFolder) =>
        Environment.ProcessPath is { Length: > 0 } p ? new RunIdentity(Environment.ProcessId, p, Path.GetFullPath(outputFolder)) : null;

    public string Describe() => $"{FootprintPrefix}pid={Pid}; image='{ImagePath}'; output='{OutputFolder}'.";

    /// <summary>Rebuilds the identity from a saved footprint line, so a replay of an old sweep excludes the same rows; null when the line is not one.</summary>
    public static RunIdentity? TryParse(string line)
    {
        if (!line.StartsWith(FootprintPrefix, StringComparison.Ordinal) && !line.StartsWith(LegacyPrefix, StringComparison.Ordinal)) return null;
        var m = System.Text.RegularExpressions.Regex.Match(line, @"pid=(\d+); image='(.*)'; output='(.*)'\.$", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1));
        return m.Success && int.TryParse(m.Groups[1].Value, out var pid) ? new RunIdentity(pid, m.Groups[2].Value, m.Groups[3].Value) : null;
    }

    /// <summary>Why an output root is refused (it is, or contains, a filesystem root, a users folder, a home or a volume mount area), or null when it is acceptable. Symlinks are resolved first.</summary>
    public static string? RefuseOutput(string outputRoot)
    {
        var full = Resolve(Path.GetFullPath(outputRoot)).TrimEnd('/', '\\');
        var cmp = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;   // APFS and NTFS are case-insensitive by default
        if (full.Length == 0 || (full.Length == 2 && full[1] == ':')) return "it is a filesystem root";
        var protectedPaths = new List<string> { "/Users", "/home", "/root", "/Volumes", "/mnt", "/media", "/System/Volumes/Data", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
        foreach (var users in new[] { "/Users", "/home", Path.Combine(Path.GetPathRoot(full) ?? "/", "Users") })
            try { if (Directory.Exists(users)) protectedPaths.AddRange(Directory.GetDirectories(users)); } catch (Exception) { }
        foreach (var raw in protectedPaths)
        {
            string p;
            try { p = Path.GetFullPath(raw).TrimEnd('/', '\\'); } catch (Exception) { continue; }   // normalised like the output path, so '/mnt' and 'D:\mnt' compare on Windows
            if (p.Length == 0) continue;
            foreach (var q in new[] { p, Resolve(p).TrimEnd('/', '\\') })
                if (string.Equals(q, full, cmp) || q.StartsWith(full + Path.DirectorySeparatorChar, cmp) || q.StartsWith(full + "/", cmp)) return $"it is, or contains, the protected area '{p}'";
        }
        return null;
    }

    /// <summary>The path with every symlinked ancestor resolved, as far as the path exists; unchanged when nothing resolves.</summary>
    private static string Resolve(string path)
    {
        try
        {
            var existing = path;
            while (existing.Length > 0 && !Directory.Exists(existing) && !File.Exists(existing)) existing = Path.GetDirectoryName(existing) ?? "";
            if (existing.Length == 0) return path;
            var real = RealPath(existing);
            return real is null ? path : real + path[existing.Length..];
        }
        catch (Exception) { return path; }
    }

    private static string? RealPath(string existing)
    {
        // Component by component, so a symlinked ancestor (/tmp -> /private/tmp) resolves too.
        var root = Path.GetPathRoot(existing) ?? "";
        var cur = root;
        foreach (var seg in existing[root.Length..].Split('/', '\\', StringSplitOptions.RemoveEmptyEntries))
        {
            var next = Path.Combine(cur, seg);
            cur = new FileInfo(next).ResolveLinkTarget(true)?.FullName ?? next;
        }
        return cur;
    }
}
