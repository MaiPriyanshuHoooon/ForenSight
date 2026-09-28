using System.IO.Enumeration;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Directories THIS run owns and no walk may enter: the --output folder (a sibling module may be growing
/// a RAM image, carved/ files or a snapshot mount there right now) and the tool's own
/// <c>forensight-*-scratch-*</c> directories under the temp folder (browser, artifact and content copies).
/// Roots are resolved once — the given path AND its symlink-free real path (macOS /tmp → /private/tmp) —
/// and matched case-sensitively on Linux, case-insensitively on Windows/macOS. Thread-safe; skips counted.
/// </summary>
internal sealed class OwnRunPaths
{
    private static readonly StringComparison Cmp =
        OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

    private readonly string[] _outputRoots;
    private readonly string[] _tempRoots;
    private int _outputSkips;
    private int _scratchSkips;

    internal OwnRunPaths(string? outputDirectory, string tempDirectory)
    {
        _outputRoots = string.IsNullOrEmpty(outputDirectory) ? Array.Empty<string>() : Forms(outputDirectory);
        _tempRoots = Forms(tempDirectory);
    }

    public static OwnRunPaths For(CollectionContext context) => new(context.OutputDirectory, Path.GetTempPath());

    /// <summary>True when <paramref name="fullPath"/> is inside --output or one of our scratch dirs; counted
    /// when <paramref name="count"/>. Call it on directories to prune whole subtrees.</summary>
    public bool IsOwn(string fullPath, bool count = true)
    {
        foreach (var root in _outputRoots)
            if (IsUnderOrEqual(fullPath, root))
            {
                if (count)
                    Interlocked.Increment(ref _outputSkips);
                return true;
            }
        foreach (var temp in _tempRoots)
        {
            if (!fullPath.StartsWith(temp + Path.DirectorySeparatorChar, Cmp))
                continue;
            var rest = fullPath.AsSpan(temp.Length + 1);
            var cut = rest.IndexOf(Path.DirectorySeparatorChar);
            if (IsScratchName(cut < 0 ? rest : rest[..cut]))
            {
                if (count)
                    Interlocked.Increment(ref _scratchSkips);
                return true;
            }
        }
        return false;
    }

    /// <summary>Files (or directories) under <paramref name="directory"/> per <paramref name="options"/>, never
    /// descending into an own directory. The root itself is the caller's to check with <see cref="IsOwn"/>.</summary>
    public IEnumerable<string> Enumerate(string directory, bool directories, EnumerationOptions options) =>
        new FileSystemEnumerable<string>(directory, (ref FileSystemEntry e) => e.ToFullPath(), options)
        {
            ShouldIncludePredicate = (ref FileSystemEntry e) =>
                e.IsDirectory == directories && (!directories || !IsOwn(e.ToFullPath(), count: false)),
            ShouldRecursePredicate = (ref FileSystemEntry e) => !IsOwn(e.ToFullPath()),
        };

    /// <summary>One footprint line when anything was skipped — the count of pruned entries, never silent.</summary>
    public void Disclose(FootprintLog footprint, string moduleId, string label)
    {
        if (_outputSkips + _scratchSkips == 0)
            return;
        footprint.Record(FootprintKind.Other, moduleId,
            $"{label}: did not enter {_outputSkips:N0} director(ies) at or inside this run's own --output folder " +
            $"('{string.Join("' / '", _outputRoots)}') or {_scratchSkips:N0} of ForenSight's own temporary " +
            "forensight-*-scratch-* directories. Both are written by THIS tool during THIS run — a sibling module's " +
            "RAM image, carved files or working copies — so they are the tool reading itself back, not evidence. " +
            "Directories were pruned whole, so their contents were never enumerated or opened.");
    }

    internal static bool IsScratchName(ReadOnlySpan<char> name) =>
        name.StartsWith("forensight-", Cmp) && name.Contains("-scratch", Cmp);

    private static bool IsUnderOrEqual(string path, string root) =>
        path.Equals(root, Cmp) || path.StartsWith(root + Path.DirectorySeparatorChar, Cmp);

    // The path as given and its real path, both absolute and without a trailing separator.
    private static string[] Forms(string path)
    {
        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var real = RealPath(full);
            return string.Equals(full, real, Cmp) ? new[] { full } : new[] { full, real };
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return Array.Empty<string>();
        }
    }

    // Resolves symlinks component by component; a component that does not exist is kept verbatim.
    internal static string RealPath(string fullPath, int depth = 0)
    {
        var root = Path.GetPathRoot(fullPath) ?? "";
        var current = root;
        foreach (var part in fullPath[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            var info = new DirectoryInfo(current);
            // A link's target may itself sit under a link (/var → /private/var); resolve it again, bounded against cycles.
            if (info.Exists && info.LinkTarget is not null && depth < 32
                && info.ResolveLinkTarget(returnFinalTarget: true)?.FullName is { } target)
                current = RealPath(Path.GetFullPath(target), depth + 1);
        }
        return Path.TrimEndingDirectorySeparator(current);
    }
}
