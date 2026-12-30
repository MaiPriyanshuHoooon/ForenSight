using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>Names the files behind quarantine events: macOS writes the event ID on each arriving file, and the event list holds the same ID but no name.</summary>
internal static class MacQuarantineNames
{
    private static readonly string[] Folders = { "Downloads", "Desktop", "Documents", "Movies", "Music", "Pictures", ".Trash" };
    private static readonly HashSet<string> SkipFolders = new(StringComparer.OrdinalIgnoreCase) { "node_modules", ".git" };
    private const int NoFollow = 1;

    [DllImport("libc", EntryPoint = "getxattr", SetLastError = true)]
    private static extern nint GetXattr([MarshalAs(UnmanagedType.LPUTF8Str)] string path, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, byte[] value, nint size, uint position, int options);

    /// <summary>Event ID to the files that carry it, for the user folders on the selected volume. Reads attributes only; no file is opened.</summary>
    internal static Dictionary<string, List<string>> Read(string home, CollectionContext context, string moduleId, CancellationToken ct)
    {
        var tagged = new List<(string Path, string Id)>();
        if (!OperatingSystem.IsMacOS()) return Group(tagged);
        var boundary = MountBoundary.For(context.TargetPath, context.HostOs);
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint, MaxRecursionDepth = 8 };
        var buf = new byte[1024];
        foreach (var root in Folders.Select(f => Path.Combine(home, f)).Where(d => Directory.Exists(d) && !boundary.ShouldSkip(d)))
        {
            try
            {
                var walk = new FileSystemEnumerable<string>(root, (ref FileSystemEntry e) => e.ToFullPath(), options)
                {
                    ShouldRecursePredicate = (ref FileSystemEntry e) => !SkipFolders.Contains(e.FileName.ToString()) && !e.FileName.EndsWith(".photoslibrary", StringComparison.OrdinalIgnoreCase) && !boundary.ShouldSkip(e.ToFullPath()),
                };
                foreach (var path in walk)
                {
                    ct.ThrowIfCancellationRequested();
                    var n = (int)GetXattr(path, "com.apple.quarantine", buf, buf.Length, 0, NoFollow);
                    if (n > 0 && EventId(Encoding.UTF8.GetString(buf, 0, n)) is { } id) tagged.Add((path, id));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"AirDrop History: '{root}' could not be listed ({ex.GetType().Name}); files there are not named.");
            }
        }
        return Group(tagged);
    }

    /// <summary>The event ID in a quarantine tag (flags;time;app;ID), or null.</summary>
    internal static string? EventId(string tag) =>
        tag.Split(';') is { Length: >= 4 } p && Guid.TryParse(p[3].TrimEnd('\0'), out var id) ? id.ToString("D") : null;

    /// <summary>Files by event ID; an item inside a folder that carries the same ID is left out, since the folder is what arrived.</summary>
    internal static Dictionary<string, List<string>> Group(IEnumerable<(string Path, string Id)> tagged) =>
        tagged.GroupBy(t => t.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g =>
        {
            var tops = new List<string>();
            foreach (var p in g.Select(t => t.Path).OrderBy(p => p, StringComparer.Ordinal))
                if (!tops.Any(t => p.StartsWith(t + "/", StringComparison.Ordinal))) tops.Add(p);
            return tops;
        }, StringComparer.OrdinalIgnoreCase);
}
