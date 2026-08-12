using System.IO.Compression;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

internal static class ZipEntryScanner
{
    public const int MaxArchivesPerScan = 500;

    private const long MaxSourceBytes = 200L * 1024 * 1024;
    private const int MaxEntriesPerArchive = 5000;
    private const int MaxEntryNameLength = 512;
    private const int MaxTotalFilenameBytes = 256 * 1024;

    public static Fact? Scan(string moduleId, string path, FootprintLog footprint)
    {
        long size;
        try { size = new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }

        if (size == 0 || size > MaxSourceBytes)
            return null;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read);

            var names = new List<string>();
            long totalNameBytes = 0;
            var declaredCount = 0;
            var truncated = false;

            foreach (var entry in archive.Entries)
            {
                declaredCount++;
                if (names.Count >= MaxEntriesPerArchive || totalNameBytes >= MaxTotalFilenameBytes)
                {
                    truncated = true;
                    continue;
                }

                var name = entry.FullName ?? "";
                if (name.Length > MaxEntryNameLength)
                {
                    name = name[..MaxEntryNameLength];
                    truncated = true;
                }
                var cleaned = Sanitize(name);
                names.Add(cleaned);
                totalNameBytes += Encoding.UTF8.GetByteCount(cleaned);
            }

            if (names.Count == 0)
                return null;

            if (truncated)
                footprint.Record(FootprintKind.Other, moduleId,
                    $"Archive scan: '{path}' — entry-name list truncated at {names.Count} of {declaredCount} " +
                    $"declared entries (caps: {MaxEntriesPerArchive} entries / {MaxTotalFilenameBytes / 1024}KB " +
                    $"total filename bytes / {MaxEntryNameLength} chars per name).");

            return new Fact(moduleId, "Archive Contents", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["path"] = path,
                ["archive_format"] = "zip",
                ["declared_entry_count"] = declaredCount.ToString(),
                ["listed_entry_count"] = names.Count.ToString(),
                ["entries_truncated"] = truncated.ToString(),
                ["entries"] = string.Join("\n", names),
            });
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private static string Sanitize(string s)
    {
        foreach (var c in s)
            if (IsUnsafeForLog(c))
                return new string(Array.ConvertAll(s.ToCharArray(), ch => IsUnsafeForLog(ch) ? '�' : ch));
        return s;
    }

    private static bool IsUnsafeForLog(char c) =>
        char.IsControl(c)
        || (c >= '​' && c <= '‏')
        || (c >= '‪' && c <= '‮')
        || (c >= '⁦' && c <= '⁩');
}
