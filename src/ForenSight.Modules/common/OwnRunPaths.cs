using System.IO.Enumeration;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Directories THIS run owns and no walk may enter: the --output folder (a sibling module may be growing
/// a RAM image, carved/ files or a snapshot mount there right now), which also holds this run's
/// <c>.forensight-scratch</c> root (browser, artifact and content copies).
/// Roots are resolved once — the given path AND its symlink-free real path (macOS /tmp → /private/tmp) —
/// and matched case-sensitively on Linux, case-insensitively on Windows/macOS. Thread-safe; skips counted.
/// </summary>
internal sealed class OwnRunPaths
{
    private static readonly StringComparison Cmp =
        OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

    private readonly string[] _outputRoots;
    private int _outputSkips;

    internal OwnRunPaths(string? outputDirectory) =>
        _outputRoots = string.IsNullOrEmpty(outputDirectory) ? Array.Empty<string>() : Forms(outputDirectory);

    public static OwnRunPaths For(CollectionContext context) => new(context.OutputDirectory);

    /// <summary>True when <paramref name="fullPath"/> is inside --output (scratch included); counted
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
        return false;
    }

    /// <summary>Files (or directories) under <paramref name="directory"/> per <paramref name="options"/>, never
    /// descending into an own directory. The root itself is the caller's to check with <see cref="IsOwn"/>.</summary>
    public IEnumerable<string> Enumerate(string directory, bool directories, EnumerationOptions options) =>
        Enumerate(directory, directories, null, options);

    /// <summary>As above, and when <paramref name="boundary"/> is given also never descending into a mount point it prunes (a volume the operator did not select).</summary>
    public IEnumerable<string> Enumerate(string directory, bool directories, MountBoundary? boundary, EnumerationOptions options) =>
        new FileSystemEnumerable<string>(directory, (ref FileSystemEntry e) => e.ToFullPath(), options)
        {
            ShouldIncludePredicate = (ref FileSystemEntry e) =>
                e.IsDirectory == directories && (!directories || !IsOwn(e.ToFullPath(), count: false)),
            ShouldRecursePredicate = (ref FileSystemEntry e) => !IsOwn(e.ToFullPath()) && (boundary is null || !boundary.ShouldSkip(e.ToFullPath())),
        };

    /// <summary>One footprint line when anything was skipped — the count of pruned entries, never silent.</summary>
    public void Disclose(FootprintLog footprint, string moduleId, string label)
    {
        if (_outputSkips == 0)
            return;
        footprint.Record(FootprintKind.Other, moduleId,
            $"{label}: skipped this scan's own output folder. {_outputSkips:N0} director{(_outputSkips == 1 ? "y was" : "ies were")} not entered, at or inside this run's own --output folder " +
            $"('{string.Join("' / '", _outputRoots)}'), which includes this run's .forensight-scratch working copies. " +
            "It is written by ForenSight during this run — a sibling module's " +
            "RAM image, carved files or working copies — so it is ForenSight reading itself back, not evidence. " +
            "Directories were pruned whole, so their contents were never enumerated or opened.");
    }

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
