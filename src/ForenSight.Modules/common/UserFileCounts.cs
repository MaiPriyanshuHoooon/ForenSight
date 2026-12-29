using System.Collections.Concurrent;
using System.IO.Enumeration;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>How many files of each type each user keeps, per folder. Directory listings only: no file is opened.</summary>
internal static class UserFileCounts
{
    public const string Sub = "User File Counts";
    public const string Other = "Other";

    // One list for the collector and the report, so both put a file in the same group.
    private static readonly Dictionary<string, string> TypeByExtension = LoadTypes();

    // Program data, dependency trees and app packages hold files no person saved.
    private static readonly HashSet<string> SkippedFolders = new(StringComparer.OrdinalIgnoreCase)
        { "Library", "AppData", "Application Data", "Local Settings", "node_modules", "site-packages", "__pycache__", "venv", "snap" };
    private static readonly HashSet<string> SkippedPackages = new(StringComparer.OrdinalIgnoreCase)
        { ".app", ".bundle", ".framework", ".photoslibrary", ".xcodeproj", ".xcassets", ".musiclibrary", ".tvlibrary" };

    private static Dictionary<string, string> LoadTypes()
    {
        using var s = typeof(UserFileCounts).Assembly.GetManifestResourceStream("ForenSight.Modules.Resources.file-types.json")!;
        using var doc = JsonDocument.Parse(s);
        return doc.RootElement.EnumerateObject().SelectMany(g => g.Value.EnumerateArray().Select(e => (Ext: e.GetString()!, Type: g.Name)))
            .ToDictionary(x => x.Ext, x => x.Type, StringComparer.OrdinalIgnoreCase);
    }

    internal static string TypeOf(ReadOnlySpan<char> fileName) =>
        TypeByExtension.GetValueOrDefault(Path.GetExtension(fileName).TrimStart('.').ToString(), Other);

    private sealed class Tally { public long Count, Bytes; public DateTimeOffset Newest; }
    private readonly record struct Item(string Type, long Size, DateTimeOffset Modified);

    private static bool Skipped(ReadOnlySpan<char> name) =>
        name.StartsWith(".") || SkippedFolders.Contains(name.ToString()) || SkippedPackages.Contains(Path.GetExtension(name).ToString());

    public static async Task<IReadOnlyList<Fact>> RunAsync(string moduleId, IReadOnlyList<string> homes, CollectionContext context, CancellationToken ct)
    {
        var own = OwnRunPaths.For(context);
        var boundary = MountBoundary.For(context.TargetPath, context.HostOs);
        var facts = new ConcurrentBag<Fact>();
        var folders = new List<(string User, string Path, string Label, bool Recurse)>();
        foreach (var home in homes)
        {
            folders.Add((BrowserHomes.NameOf(home), home, "Home folder", false));   // loose files in the home itself
            try
            {
                folders.AddRange(new DirectoryInfo(home).EnumerateDirectories()
                    .Where(d => !Skipped(d.Name) && (d.Attributes & (FileAttributes.ReparsePoint | FileAttributes.System)) == 0 && !own.IsOwn(d.FullName) && !boundary.ShouldSkip(d.FullName))
                    .Select(d => (BrowserHomes.NameOf(home), d.FullName, d.Name, true)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: the home folder '{home}' could not be listed ({ex.GetType().Name}).");
            }
        }

        long unreadable = 0, total = 0;
        await Parallel.ForEachAsync(folders, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = context.CapWorkers(Environment.ProcessorCount) }, (f, token) =>
        {
            if (Crossplatform.RecycleTrashCollector.ListingDenied(f.Path) is { } denied)
            {
                Interlocked.Increment(ref unreadable);
                facts.Add(new Fact(moduleId, BrowserDenials.SubBlocked, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                    { ["location"] = f.Label, ["home_folder"] = f.User, ["path"] = f.Path, ["error"] = denied, ["fix"] = BrowserDenials.Fix(context.HostOs) }));
                return ValueTask.CompletedTask;
            }
            var tallies = new Dictionary<string, Tally>(StringComparer.Ordinal);
            var walk = new FileSystemEnumerable<Item>(f.Path, (ref FileSystemEntry e) => new Item(TypeOf(e.FileName), e.Length, e.LastWriteTimeUtc),
                new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = f.Recurse, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System })
            {
                ShouldIncludePredicate = (ref FileSystemEntry e) => !e.IsDirectory && !e.FileName.StartsWith(".") && !e.FileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase),
                ShouldRecursePredicate = (ref FileSystemEntry e) => !Skipped(e.FileName) && !own.IsOwn(e.ToFullPath()) && !boundary.ShouldSkip(e.ToFullPath()),
            };
            try
            {
                foreach (var item in walk)
                {
                    token.ThrowIfCancellationRequested();
                    if (!tallies.TryGetValue(item.Type, out var t)) tallies[item.Type] = t = new Tally();
                    t.Count++; t.Bytes += item.Size;
                    if (item.Modified > t.Newest) t.Newest = item.Modified;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: counting in '{f.Path}' ended early ({ex.GetType().Name}), so its counts are too low.");
            }
            foreach (var (type, t) in tallies)
                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["file_type"] = type, ["file_count"] = t.Count.ToString(), ["folder"] = f.Label, ["user"] = f.User,
                    ["total_size_bytes"] = t.Bytes.ToString(), ["newest_modified_utc"] = t.Newest.UtcDateTime.ToString("O"), ["path"] = f.Path,
                }));
            Interlocked.Add(ref total, tallies.Values.Sum(t => t.Count));
            return ValueTask.CompletedTask;
        });

        own.Disclose(context.Footprint, moduleId, Sub);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {total:N0} file{(total == 1 ? "" : "s")} counted in {folders.Count - unreadable:N0} folders of {homes.Count:N0} user{(homes.Count == 1 ? "" : "s")}. " +
            (unreadable > 0 ? $"{unreadable:N0} folder{(unreadable == 1 ? " was" : "s were")} refused and not counted; see Collection Blocked. " : "") +
            "The type comes from the file extension, so a renamed file is counted under its new extension. No file was opened. Not counted: hidden files and folders, " +
            "Library and AppData, links and online-only cloud files that Windows shows as links, app packages, photo libraries, developer dependency folders, and files outside the user home folders.");
        return facts.OrderBy(f => f.Fields.GetValueOrDefault("user"), StringComparer.OrdinalIgnoreCase)
            .ThenByDescending(f => long.TryParse(f.Fields.GetValueOrDefault("file_count"), out var n) ? n : 0).ToList();
    }
}
