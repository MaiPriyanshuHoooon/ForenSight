using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Recent/MRU sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Recent / MRU"): per-app Shared File
/// List v2 (<c>*.sfl2</c>) — file/host access history.
///
/// Reduced/deferred scope, both disclosed rather than silently skipped:
///
/// - <b>Shared File List (<c>*.sfl2</c>)</b>: these are <c>NSKeyedArchiver</c>-wrapped, bookmark-
///   encoded plists (Apple's binary bookmark format is itself a whole separate, complex spec on
///   top of the archiver wrapping). A full bookmark decode is out of scope for this Live-tier
///   pass. What IS cheaply and safely recoverable: the container is a valid bplist, and every
///   plain string object inside it (paths, volume names, bundle-relative fragments) is directly
///   readable from its <c>$objects</c> array via <see cref="BinaryPlist"/> — the exact
///   "extract what's cheaply recoverable... document the reduced fidelity" posture the gateway
///   brief calls out, same technique <see cref="MacPersistenceCollector"/> already uses for BTM
///   login items (<see cref="MacPersistenceCollector.ExtractCandidateStrings"/>, reused here).
/// - <b><c>com.apple.recentitems.plist</c></b>: verified NOT present on this dev host in any
///   single, documented location on a modern macOS install (Recent Items today live inside the
///   SFL2 store above, or per-app inside NSDocument Cocoa preference keys with no fixed catalog
///   file) — not attempted; disclosed rather than guessed at.
/// - <b><c>.DS_Store</c></b>: Apple's own binary format (a "buddy allocator" B-tree), a real
///   parser project in its own right and a bigger lift than the rest of this artifact class
///   justifies for a first Live-tier pass — explicitly allowed to be deferred by the gateway
///   brief. <c>ponytail:</c> hand-roll a bounds-checked buddy-allocator/B-tree reader if
///   per-directory MRU becomes evidentially load-bearing; not attempted this round.
/// </summary>
internal static class MacRecentItemsCollector
{
    private const string Sub = "Recent Items (MRU)";
    private const int MaxFiles = 2_000; // defensive; a real sharedfilelist tree runs to low hundreds

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var sflDir = Path.Combine(home, "Library", "Application Support", "com.apple.sharedfilelist");

        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(sflDir))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{sflDir}' not present on this host — skipped.");
                return Array.Empty<Fact>();
            }
            // Targeted enumeration of ONE known artifact directory tree (Shared File List entries
            // nest one level under per-app subdirectories), not a sequential full-disk crawl.
            // FavoriteVolumes is deliberately excluded: OS Artifacts' "USB Device History" owns it as the
            // persistent removable-media record, and a second copy here would double-count the same volumes.
            files = Directory.EnumerateFiles(sflDir, "*.sfl2", SearchOption.AllDirectories)
                .Where(f => !Path.GetFileName(f).StartsWith("com.apple.LSSharedFileList.FavoriteVolumes", StringComparison.Ordinal))
                .Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: listing '{sflDir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        foreach (var file in files)
        {
            try
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
                var parsed = PlistReader.ParseAny(bytes);
                var recovered = MacPersistenceCollector.ExtractCandidateStrings(parsed)
                    .Where(s => s.Contains('/') || s.Contains('.')) // path-like or bundle-id-like only — drop pure noise tokens
                    .ToList();
                if (recovered.Count == 0)
                    continue;

                // Relative path under the SFL root doubles as which app/list this came from
                // (e.g. "com.apple.LSSharedFileList.ApplicationRecentDocuments/com.microsoft.excel.sfl2").
                var listName = Path.GetRelativePath(sflDir, file);
                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["list"] = listName,
                        ["recovered_values"] = string.Join(" | ", recovered),
                        ["source_file"] = file,
                        ["fidelity"] = "REDUCED — *.sfl2 is an NSKeyedArchiver-wrapped bookmark-encoded " +
                                       "plist; a full bookmark decode was not attempted. Strings were " +
                                       "recovered from the container's $objects array without per-entry " +
                                       "association (which string belongs to which recent item, or its " +
                                       "timestamp, is not resolvable at this fidelity).",
                    }));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{file}' failed to read/parse ({ex.GetType().Name}) — skipped, other lists unaffected.");
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: 'com.apple.recentitems.plist' not attempted — verified not present at any single, " +
            "documented location on a modern macOS host (see class doc). '.DS_Store' deferred entirely — " +
            "Apple's buddy-allocator B-tree format is a bigger parser lift than this Live-tier pass " +
            "justifies (ponytail, see class doc).");

        return facts;
    }
}
