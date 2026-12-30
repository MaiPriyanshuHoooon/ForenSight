using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Cross-platform trash / Recycle Bin sub-collector for Deleted-File Recovery
/// (docs/decisions/deleted-file-recovery.md §4 Option A — the Live-Triage-safe tier of the approved
/// Option B). Pure managed parsing of the OS trash structures; NO raw-volume read, NO elevation for
/// per-user trash. Emits FACTS only (original path, deletion time, size, recoverable-content pointer).
///
/// - Windows: <c>&lt;vol&gt;\$Recycle.Bin\{SID}\$I*</c> metadata + <c>$R*</c> content sibling.
/// - Linux:   XDG <c>&lt;home&gt;/.local/share/Trash/{files,info}</c> (<c>.trashinfo</c> metadata).
/// - macOS:   <c>&lt;home&gt;/.Trash</c> — original folder and name from Finder's "Put Back" records
///            (<c>ptbL</c>/<c>ptbN</c>) in <c>.Trash/.DS_Store</c>; items trashed outside Finder have none.
/// </summary>
internal static class RecycleTrashCollector
{
    private const int ItemCap = 50_000;           // bound the walk — triage, not an exhaustive crawl
    private const string SubRecycleBin = "Recycle Bin";
    private const string SubTrash = "Trash";
    internal const string SubDisclosure = "Recoverability Disclosure";

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Recycle Bin and Trash records were read with the standard file API. Trash/Recycle-Bin metadata files are read through the " +
            "standard file API (no raw-volume reader exists on this tier), so on a strictatime-mounted " +
            "volume (or a Windows volume without NtfsDisableLastAccessUpdate) reading them may update the " +
            "metadata file's atime. Disclosed here rather than hidden; the target content ($R*/files) " +
            "is never opened, only its presence checked.");

        switch (context.HostOs)
        {
            case HostOs.Windows:
                CollectWindowsRecycleBin(moduleId, context, facts, ct);
                break;
            case HostOs.Linux:
                CollectLinuxTrash(moduleId, context, facts, ct);
                break;
            case HostOs.MacOS:
                CollectMacTrash(moduleId, context, facts, ct);
                break;
        }

        if (facts.Count > 0)
            facts.Add(DisclosureFact(moduleId, context.HostOs));
        context.Progress.ReportItems(facts.Count);
        return facts;
    }

    // ---- Windows $Recycle.Bin ($I metadata + $R content sibling) --------------------------------

    private static void CollectWindowsRecycleBin(string moduleId, CollectionContext context, List<Fact> facts, CancellationToken ct)
    {
        var binRoot = Path.Combine(VolumeRoot(context.TargetPath), "$Recycle.Bin");
        if (!SafeDirExists(binRoot))
            return;

        foreach (var sidDir in SafeEnumerateDirs(binRoot))
        {
            var sid = Path.GetFileName(sidDir);
            if (ReportDenied(moduleId, context, facts, sidDir, SubRecycleBin, sid)) continue;
            foreach (var metaPath in SafeEnumerateFiles(sidDir))
            {
                ct.ThrowIfCancellationRequested();
                var name = Path.GetFileName(metaPath);
                if (!name.StartsWith("$I", StringComparison.Ordinal))
                    continue;
                if (facts.Count >= ItemCap)
                    return;

                byte[] bytes;
                try { bytes = ReadOnlyOpen.ReadAllBytes(metaPath); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

                var meta = ParseRecycleMetadata(bytes);
                if (meta is null)
                    continue;

                // $R<id> is the deleted content, sibling to $I<id> (same suffix after the 2-char tag).
                var contentPath = Path.Combine(sidDir, "$R" + name[2..]);
                var recoverable = SafeExists(contentPath);

                facts.Add(new Fact(moduleId, SubRecycleBin, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["user_sid"] = sid,
                        ["original_path"] = meta.Value.OriginalPath,
                        ["deleted_name"] = Path.GetFileName(meta.Value.OriginalPath),
                        ["size_bytes"] = meta.Value.Size.ToString(),
                        ["deletion_time_utc"] = FileTimeIso(meta.Value.DeletionFileTime),
                        ["recoverable"] = recoverable ? "true" : "false",
                        ["content_pointer"] = recoverable ? contentPath : null,
                    }));
            }
        }
    }

    /// <summary>Parse a Windows Vista+ <c>$I</c> Recycle-Bin metadata record. Header (Int64 version) +
    /// Int64 original size + Int64 deletion FILETIME + original path (v1: fixed 260 UTF-16 chars;
    /// v2: Int32 char-length prefix then UTF-16). Returns null on any malformed/short buffer.</summary>
    internal static (long Size, long DeletionFileTime, string OriginalPath)? ParseRecycleMetadata(ReadOnlySpan<byte> data)
    {
        if (data.Length < 24)
            return null;
        var version = BinaryPrimitives.ReadInt64LittleEndian(data);
        var size = BinaryPrimitives.ReadInt64LittleEndian(data[8..]);
        var deletion = BinaryPrimitives.ReadInt64LittleEndian(data[16..]);

        string path;
        if (version >= 2)
        {
            if (data.Length < 28)
                return null;
            var chars = BinaryPrimitives.ReadInt32LittleEndian(data[24..]);
            if (chars <= 0 || (long)chars * 2 > data.Length - 28)
                return null;
            path = System.Text.Encoding.Unicode.GetString(data.Slice(28, (chars - 1) * 2)); // drop trailing NUL
        }
        else
        {
            // v1: 260 UTF-16 chars (520 bytes) NUL-terminated, fixed field.
            var end = Math.Min(24 + 520, data.Length);
            path = System.Text.Encoding.Unicode.GetString(data[24..end]);
            var nul = path.IndexOf('\0');
            if (nul >= 0) path = path[..nul];
        }
        return (size, deletion, path);
    }

    // ---- Linux XDG Trash (files/ + info/*.trashinfo) --------------------------------------------

    private static void CollectLinuxTrash(string moduleId, CollectionContext context, List<Fact> facts, CancellationToken ct)
    {
        bool disclosed = false;
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var trashRoot = Path.Combine(home, ".local", "share", "Trash");
            var filesDir = Path.Combine(trashRoot, "files");
            var infoDir = Path.Combine(trashRoot, "info");
            if (!SafeDirExists(filesDir) || ReportDenied(moduleId, context, facts, filesDir, SubTrash, home))
                continue;

            if (!disclosed)
            {
                disclosed = true;
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    "Linux Trash deletion times were converted to UTC using this computer's time zone. The freedesktop .trashinfo 'DeletionDate' is recorded in the " +
                    "deleting machine's local time with no zone. deletion_time_utc is therefore a " +
                    $"conversion using this host's offset ({TimeZoneInfo.Local.BaseUtcOffset:hh\\:mm} " +
                    $"{TimeZoneInfo.Local.Id}); the untouched on-disk string is carried beside it as " +
                    "deletion_time_recorded. On a Lab-Mode image taken from a machine in another zone " +
                    "(or one whose zone changed since the deletion) the converted value will be wrong by " +
                    "that difference — reconcile against deletion_time_recorded.");
            }

            foreach (var content in SafeEnumerateEntries(filesDir))
            {
                ct.ThrowIfCancellationRequested();
                if (facts.Count >= ItemCap)
                    return;
                var name = Path.GetFileName(content);
                var (origPath, deletion) = ReadTrashInfo(Path.Combine(infoDir, name + ".trashinfo"));

                facts.Add(new Fact(moduleId, SubTrash, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["user_home"] = home,
                        ["original_path"] = origPath ?? name,
                        ["deleted_name"] = name,
                        ["size_bytes"] = SafeSize(content),
                        ["deletion_time_utc"] = TrashInfoUtc(deletion),
                        ["deletion_time_recorded"] = deletion,
                        ["recoverable"] = "true",
                        ["content_pointer"] = content,
                    }));
            }
        }
    }

    /// <summary>Read the freedesktop <c>.trashinfo</c> sidecar → (percent-decoded original Path, DeletionDate).</summary>
    private static (string? Path, string? Deletion) ReadTrashInfo(string infoPath)
    {
        string[] lines;
        try { lines = ReadOnlyOpen.ReadAllLines(infoPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (null, null); }

        string? path = null, deletion = null;
        foreach (var line in lines)
        {
            if (line.StartsWith("Path=", StringComparison.Ordinal))
                path = Uri.UnescapeDataString(line[5..]);
            else if (line.StartsWith("DeletionDate=", StringComparison.Ordinal))
                deletion = line[13..];
        }
        return (path, deletion);
    }

    /// <summary>The freedesktop Trash spec writes <c>DeletionDate</c> in the deleting machine's LOCAL
    /// time with no offset, so emitting it verbatim into a *_utc field mis-states every deletion by the
    /// host's UTC offset (+05:30 → 5.5 h of timeline error, and the sign flips per host). Convert with
    /// the local offset; honour an explicit offset/Z when an implementation wrote one. The raw on-disk
    /// string is kept alongside in deletion_time_recorded — never discard the recorded value.</summary>
    internal static string? TrashInfoUtc(string? recorded)
    {
        if (string.IsNullOrWhiteSpace(recorded))
            return null;
        // Round-trip/offset forms carry their own zone → absolute already.
        if (DateTimeOffset.TryParse(recorded, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var dto)
            && (recorded.EndsWith('Z') || recorded.Contains('+') || recorded.LastIndexOf('-') > 7))
            return dto.UtcDateTime.ToString("O");
        if (DateTime.TryParse(recorded, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var local))
            return DateTime.SpecifyKind(local, DateTimeKind.Local).ToUniversalTime().ToString("O");
        return null; // unparseable — the raw string still ships in deletion_time_recorded
    }

    // ---- macOS ~/.Trash (original location from Finder's Put Back records in .DS_Store) ----------

    private static void CollectMacTrash(string moduleId, CollectionContext context, List<Fact> facts, CancellationToken ct)
    {
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var trash = Path.Combine(home, ".Trash");
            if (!SafeDirExists(trash) || ReportDenied(moduleId, context, facts, trash, SubTrash, home)) continue;
            ReadMacTrashDir(moduleId, trash, "/", home, "This Mac", facts, ct);
        }
        CollectVolumeTrashes(moduleId, context, facts, ct, "/Volumes");
    }

    /// <summary>Finder's Trash also merges every mounted volume's <c>.Trashes/&lt;uid&gt;</c>; each row names its drive,
    /// and the drive holding --output is marked, because on a real case that can be the examiner's own.</summary>
    internal static void CollectVolumeTrashes(string moduleId, CollectionContext context, List<Fact> facts, CancellationToken ct, string volumesRoot)
    {
        var output = Path.GetFullPath(context.OutputDirectory).TrimEnd('/') + "/";
        foreach (var volume in SafeEnumerateEntries(volumesRoot))
        {
            ct.ThrowIfCancellationRequested();
            // "Macintosh HD" is a symlink to "/", already covered by the home Trash.
            try { if (new DirectoryInfo(volume).LinkTarget is not null) continue; } catch (IOException) { continue; }
            var trashes = Path.Combine(volume, ".Trashes");
            if (!SafeDirExists(trashes)) continue;
            var holdsReport = output.StartsWith(volume.TrimEnd('/') + "/", StringComparison.OrdinalIgnoreCase);
            if (holdsReport)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"The Trash on volume '{volume}' is included and marked. That drive also holds this report, so check whether it belongs to the examiner before relying on its items.");
            if (ReportDenied(moduleId, context, facts, trashes, SubTrash, volume)) continue;
            var before = facts.Count;
            var owners = SafeEnumerateEntries(trashes).ToList();
            foreach (var owner in owners)
                ReadMacTrashDir(moduleId, owner, volume, $"uid {Path.GetFileName(owner)} on {volume}", Path.GetFileName(volume) + (holdsReport ? " (also holds this report)" : ""), facts, ct);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{facts.Count - before:N0} Trash items were read from volume '{volume}'. They came from {owners.Count} account folder(s).");
        }
    }

    // One trash folder: Put Back paths in its .DS_Store are relative to the root of the volume it lives on.
    private static void ReadMacTrashDir(string moduleId, string trash, string volumeRoot, string owner, string drive, List<Fact> facts, CancellationToken ct)
    {
        if (!SafeDirExists(trash))
            return;
        var putBack = ReadPutBack(Path.Combine(trash, ".DS_Store"));

        foreach (var entry in SafeEnumerateEntries(trash))
        {
            ct.ThrowIfCancellationRequested();
            if (facts.Count >= ItemCap)
                return;
            var name = Path.GetFileName(entry);
            // .DS_Store is Finder's own; "._x" is the AppleDouble sidecar non-Apple filesystems keep beside x.
            if (name == ".DS_Store" || (name.StartsWith("._") && SafeExists(Path.Combine(trash, name[2..]))))
                continue;
            putBack.TryGetValue(name, out var origin);

            facts.Add(new Fact(moduleId, SubTrash, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["user_home"] = owner,
                    ["trash_drive"] = drive,
                    ["original_path"] = origin.Folder is null ? null : Path.Combine(volumeRoot, origin.Folder.Trim('/'), origin.Name ?? name),
                    ["deleted_name"] = origin.Name ?? name,
                    ["trash_name"] = origin.Name is not null && origin.Name != name ? name : null,
                    ["size_bytes"] = SafeSize(entry),
                    // Best-effort: mtime of the trashed item ≈ when it landed in the Trash. Not authoritative.
                    ["deletion_time_utc"] = SafeMtimeIso(entry),
                    ["recoverable"] = "true",
                    ["content_pointer"] = entry,
                }));
        }
    }

    // Trash item name → Finder's Put Back folder (ptbL) and original name (ptbN); empty when unreadable.
    private static Dictionary<string, (string? Folder, string? Name)> ReadPutBack(string dsStore)
    {
        var map = new Dictionary<string, (string? Folder, string? Name)>(StringComparer.Ordinal);
        byte[] data;
        try
        {
            if (!File.Exists(dsStore)) return map;
            using var stream = ReadOnlyOpen.Open(dsStore);
            data = BoundedFileReader.ReadAllBytesCapped(stream);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return map; }

        foreach (var (name, code, value) in DsStore.ReadStrings(data))
        {
            map.TryGetValue(name, out var e);
            if (code == "ptbL") map[name] = (value, e.Name);
            else if (code == "ptbN") map[name] = (e.Folder, value);
        }
        return map;
    }

    // ---- disclosure + small filesystem/encoding helpers -----------------------------------------

    private static Fact DisclosureFact(string moduleId, HostOs os) =>
        new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["scope"] = "Items currently in the OS trash/Recycle Bin only — not items emptied from it. " +
                            "True post-empty recovery on NTFS is the $MFT deleted-entry tier; deep unallocated " +
                            "carving is a separate Lab-Mode pass.",
                ["macos_original_path"] = os == HostOs.MacOS
                    ? "from Finder's Put Back records in ~/.Trash/.DS_Store; items moved to the Trash outside Finder (e.g. mv, rm-to-trash tools) have none"
                    : null,
            });

    /// <summary>Normalize a target path to a volume root so <c>$Recycle.Bin</c> resolves: a bare
    /// drive spec like "C:" must become "C:\" or Path.Combine treats it as CWD-relative.</summary>
    private static string VolumeRoot(string target) =>
        target.EndsWith(':') ? target + Path.DirectorySeparatorChar : target;

    private static string? FileTimeIso(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static string? SafeSize(string path)
    {
        try { return new FileInfo(path).Length.ToString(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static string? SafeMtimeIso(string path)
    {
        try { return File.GetLastWriteTimeUtc(path).ToString("O"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool SafeExists(string p) { try { return File.Exists(p) || Directory.Exists(p); } catch { return false; } }
    private static bool SafeDirExists(string p) { try { return Directory.Exists(p); } catch { return false; } }

    private static IEnumerable<string> SafeEnumerateDirs(string dir) => SafeEnumerate(() => Directory.EnumerateDirectories(dir));
    private static IEnumerable<string> SafeEnumerateFiles(string dir) => SafeEnumerate(() => Directory.EnumerateFiles(dir));
    // .Trashes is d-wx--x--t: attributes read fine while listing is refused, so test the listing itself.
    internal static string? ListingDenied(string dir)
    {
        try { using var e = Directory.EnumerateFileSystemEntries(dir).GetEnumerator(); e.MoveNext(); return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return ex.Message; }
    }

    // A refused folder becomes a visible row; without it a blocked Trash reads as an empty one.
    private static bool ReportDenied(string moduleId, CollectionContext context, List<Fact> facts, string dir, string location, string owner)
    {
        if (ListingDenied(dir) is not { } error) return false;
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"The {location} of '{owner}' could not be read. Listing '{dir}' was refused ({error}). This does not mean it is empty.");
        facts.Add(new Fact(moduleId, BrowserDenials.SubBlocked, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["location"] = location,
                ["home_folder"] = owner,
                ["path"] = dir,
                ["error"] = error,
                ["fix"] = BrowserDenials.Fix(context.HostOs),
            }));
        return true;
    }

    private static IEnumerable<string> SafeEnumerateEntries(string dir) => SafeEnumerate(() => Directory.EnumerateFileSystemEntries(dir));

    private static IEnumerable<string> SafeEnumerate(Func<IEnumerable<string>> source)
    {
        IEnumerator<string> e;
        try { e = source().GetEnumerator(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { yield break; }
        using var _ = e;
        while (true)
        {
            try { if (!e.MoveNext()) yield break; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { yield break; }
            yield return e.Current;
        }
    }
}
