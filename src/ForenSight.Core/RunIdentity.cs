namespace ForenSight.Core;

/// <summary>This run's own process id, binary path and absolute output folder, taken from the runtime (never from collected facts) so the tool can exclude itself without a target process being able to spoof it.</summary>
public sealed record RunIdentity(int Pid, string ImagePath, string OutputFolder)
{
    public const string FootprintPrefix = "Run identity (the tool's own process and output folder, excluded from correlation and the verdict): ";

    public static RunIdentity? Current(string outputFolder) =>
        Environment.ProcessPath is { Length: > 0 } p ? new RunIdentity(Environment.ProcessId, p, Path.GetFullPath(outputFolder)) : null;

    public string Describe() => $"{FootprintPrefix}pid={Pid}; image='{ImagePath}'; output='{OutputFolder}'.";

    /// <summary>Rebuilds the identity from a saved footprint line, so a replay of an old sweep excludes the same rows; null when the line is not one.</summary>
    public static RunIdentity? TryParse(string line)
    {
        if (!line.StartsWith(FootprintPrefix, StringComparison.Ordinal)) return null;
        var m = System.Text.RegularExpressions.Regex.Match(line, @"pid=(\d+); image='(.*)'; output='(.*)'\.$", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1));
        return m.Success && int.TryParse(m.Groups[1].Value, out var pid) ? new RunIdentity(pid, m.Groups[2].Value, m.Groups[3].Value) : null;
    }

    /// <summary>Why an output root is refused (it is, or contains, a filesystem root, a users folder or a home), or null when it is acceptable.</summary>
    public static string? RefuseOutput(string outputRoot)
    {
        var full = Path.GetFullPath(outputRoot).TrimEnd('/', '\\');
        var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (full.Length == 0 || (full.Length == 2 && full[1] == ':')) return "it is a filesystem root";
        var protectedPaths = new List<string> { "/Users", "/home", "/root", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
        foreach (var users in new[] { "/Users", "/home", Path.Combine(Path.GetPathRoot(full) ?? "/", "Users") })
            try { if (Directory.Exists(users)) protectedPaths.AddRange(Directory.GetDirectories(users)); } catch (Exception) { }
        foreach (var raw in protectedPaths)
        {
            var p = raw.TrimEnd('/', '\\');
            if (p.Length == 0) continue;
            if (string.Equals(p, full, cmp) || p.StartsWith(full + Path.DirectorySeparatorChar, cmp) || p.StartsWith(full + "/", cmp)) return $"it is, or contains, the user area '{p}'";
        }
        return null;
    }
}
