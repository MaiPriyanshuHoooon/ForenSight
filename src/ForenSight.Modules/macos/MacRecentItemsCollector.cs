using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Recent/MRU sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Recent / MRU"): per-app Shared File
/// List (<c>*.sfl2</c>/<c>*.sfl3</c>/<c>*.sfl4</c>) — file/host access history.
///
/// Reduced/deferred scope, both disclosed rather than silently skipped:
///
/// - <b>Shared File List</b>: these are <c>NSKeyedArchiver</c>-wrapped, bookmark-encoded plists.
///   The archive's own string table does NOT hold the recent-file paths — verified on a real host,
///   recovering every string from it returns only format vocabulary
///   (<c>com.apple.LSSharedFileList.DesignatedRequirement</c>, <c>MaxAmount</c>,
///   <c>AppIdentifier</c>), which is what "18 recent items" looked like before this was fixed. The
///   real target of each entry lives in an Apple binary bookmark blob stored as NSData inside the
///   archive, and <see cref="AppleBookmark"/> already decodes exactly that, so entries are read
///   through it and yield genuine file paths. Per-entry timestamps and ordering still require a
///   full keyed-archiver unpack and remain a disclosed ceiling.
/// - <b>Generation suffixes.</b> The store is versioned by file extension and macOS keeps the
///   older generations alongside the current one. Reading only <c>*.sfl2</c> — as this collector
///   originally did — silently skips almost the entire store on any modern macOS: on the
///   verification host 18 files are <c>.sfl2</c> while the live Recent Documents, Recent
///   Applications, Recent Servers and iCloud lists are all <c>.sfl3</c>/<c>.sfl4</c>. Every
///   generation is read, and the one that produced each fact is recorded, because a stale
///   generation holds entries the current list has already dropped.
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
            files = Directory.EnumerateFiles(sflDir, "*.sfl*", SearchOption.AllDirectories)
                .Where(f => !Path.GetFileName(f).StartsWith("com.apple.LSSharedFileList.FavoriteVolumes", StringComparison.Ordinal))
                .Take(MaxFiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: listing '{sflDir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var decoded = 0;
        var fallback = 0;
        foreach (var file in files)
        {
            try
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream);

                // Relative path under the SFL root doubles as which app/list this came from
                // (e.g. "com.apple.LSSharedFileList.ApplicationRecentDocuments/com.microsoft.excel.sfl3").
                var listName = Path.GetRelativePath(sflDir, file);
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var blob in AppleBookmark.EnumerateBlobs(bytes))
                {
                    var target = AppleBookmark.TryReadTarget(blob);
                    if (target is null || !seen.Add(target.Path))
                        continue;

                    decoded++;
                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["list"] = listName,
                            ["path"] = target.Path,
                            ["name"] = Path.GetFileName(target.Path.TrimEnd('/')),
                            ["generation"] = Path.GetExtension(file).TrimStart('.'),
                            ["disk_image_backed"] = target.ImageBacked ? "True" : null,
                            ["backing_file"] = target.BackingFile,
                            ["source_file"] = file,
                            ["fidelity"] = "Path decoded from the entry's own Apple bookmark blob — exact. The " +
                                           "NSKeyedArchiver wrapper is not unpacked, so the per-entry access " +
                                           "TIMESTAMP and the list's ordering are not recoverable here: this " +
                                           "records that the file was opened by this app, not when.",
                        }));
                }

                if (seen.Count == 0)
                {
                    // No bookmark decoded — fall back to the string table, filtered to
                    // path/bundle-id shapes so archiver vocabulary is never reported as a recent item.
                    var recovered = MacPersistenceCollector.ExtractCandidateStrings(PlistReader.ParseAny(bytes))
                        .Where(MacPersistenceCollector.IsEvidenceShaped)
                        .ToList();
                    if (recovered.Count == 0)
                        continue;

                    fallback++;
                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["list"] = listName,
                            ["path"] = string.Join(" | ", recovered),
                            ["name"] = null,
                            ["generation"] = Path.GetExtension(file).TrimStart('.'),
                            ["disk_image_backed"] = null,
                            ["backing_file"] = null,
                            ["source_file"] = file,
                            ["fidelity"] = "REDUCED — no bookmark blob in this list decoded, so these values come " +
                                           "from the archive's string table instead, with no per-entry association " +
                                           "(which value belongs to which recent item, or its timestamp, is not " +
                                           "resolvable at this fidelity).",
                        }));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{file}' failed to read/parse ({ex.GetType().Name}) — skipped, other lists unaffected.");
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {files.Count} shared-file-list file(s) read across every .sfl2/.sfl3/.sfl4 generation " +
            $"(older generations are kept by macOS and hold entries the current list has dropped) — " +
            $"{decoded} yielded exact target paths by decoding their embedded Apple bookmark blobs, " +
            $"{fallback} fell back to filtered string-table recovery. Per-entry access timestamps require a " +
            "full NSKeyedArchiver unpack and are not recovered.");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: 'com.apple.recentitems.plist' not attempted — verified not present at any single, " +
            "documented location on a modern macOS host (see class doc). '.DS_Store' deferred entirely — " +
            "Apple's buddy-allocator B-tree format is a bigger parser lift than this Live-tier pass " +
            "justifies (ponytail, see class doc).");

        return facts;
    }
}
