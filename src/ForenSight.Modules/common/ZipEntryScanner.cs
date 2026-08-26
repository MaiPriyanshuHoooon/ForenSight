using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

internal static class ZipEntryScanner
{
    public const int MaxArchivesPerScan = 500;

    private const long MaxSourceBytes = 200L * 1024 * 1024;
    private const int MaxEntriesPerArchive = 5000;
    private const int MaxDeclaredEntries = 100_000;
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

            var centralDirectoryOffset = ReadCentralDirectoryOffset(stream);
            if (centralDirectoryOffset is null)
                return null;

            if (CountCentralDirectoryRecords(stream, centralDirectoryOffset.Value) is null)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"Archive scan: '{Sanitize(path)}' — NOT opened, entry names NOT listed. Its central directory " +
                    $"holds more than the {MaxDeclaredEntries:N0}-record hard ceiling. .NET's ZipArchive " +
                    "materialises EVERY central-directory record before any per-entry cap can apply, so an " +
                    "archive packed with millions of minimal records would allocate gigabytes and can be " +
                    "planted on seized media for exactly that effect; the record count is therefore walked " +
                    "first, without allocating, and an archive over the ceiling is skipped whole. This is a " +
                    "SKIPPED READ, not a finding that the archive is empty.");
                return null;
            }

            stream.Position = 0;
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
                    $"Archive scan: '{Sanitize(path)}' — entry-name list truncated at {names.Count} of {declaredCount} " +
                    $"declared entries (caps: {MaxEntriesPerArchive} entries / {MaxTotalFilenameBytes / 1024}KB " +
                    $"total filename bytes / {MaxEntryNameLength} chars per name).");

            // Concealment shapes, read from the names alone — no entry is ever decompressed.
            // The entry-name list itself is already matched against the keyword/regex/PII lists by
            // the analyzer, which walks every fact field; these three add what a word list cannot
            // express, because they are about the SHAPE of a name rather than its content.
            var doubleExtension = names.Where(LooksDoubleExtension).ToList();
            var nestedArchives = names.Where(n => ArchiveExtensions.Contains(Path.GetExtension(n))).ToList();

            return new Fact(moduleId, "Archive Contents", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["path"] = path,
                ["archive_format"] = "zip",
                ["declared_entry_count"] = declaredCount.ToString(),
                ["listed_entry_count"] = names.Count.ToString(),
                ["entries_truncated"] = truncated.ToString(),
                ["entries"] = string.Join("\n", names),
                // "invoice.pdf.exe" — a document-shaped name over an executable extension.
                ["double_extension_entries"] = doubleExtension.Count > 0 ? string.Join("\n", doubleExtension.Take(50)) : null,
                ["double_extension_count"] = doubleExtension.Count.ToString(),
                // An archive inside an archive defeats name-level inspection of its own contents.
                ["nested_archive_entries"] = nestedArchives.Count > 0 ? string.Join("\n", nestedArchives.Take(50)) : null,
                ["nested_archive_count"] = nestedArchives.Count.ToString(),
                ["nested_contents_examined"] = nestedArchives.Count > 0 ? "False" : null,
                ["nested_note"] = nestedArchives.Count > 0
                    ? "This archive contains further archive(s). Their entry names were NOT enumerated — nesting is " +
                      "not descended — so no keyword or filename evidence inside them appears anywhere in this report."
                    : null,
            });
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private static readonly HashSet<string> ArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".tar", ".tgz", ".cab", ".arj", ".lzh", ".iso",
    };

    // Extensions that EXECUTE. A name whose real extension is one of these, carried behind an
    // inner extension that suggests a document, is a deliberate disguise rather than a coincidence.
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".bat", ".cmd", ".pif", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".ps1", ".msi", ".jar", ".lnk", ".app", ".dmg", ".sh", ".hta", ".cpl",
    };

    private static readonly HashSet<string> DocumentLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg",
        ".png", ".gif", ".mp4", ".mp3", ".csv", ".htm", ".html",
    };

    /// <summary>True for "invoice.pdf.exe": a document-looking inner extension in front of a real
    /// extension that executes.</summary>
    private static bool LooksDoubleExtension(string name)
    {
        var fileName = Path.GetFileName(name);
        var outer = Path.GetExtension(fileName);
        if (!ExecutableExtensions.Contains(outer))
            return false;
        var inner = Path.GetExtension(Path.GetFileNameWithoutExtension(fileName));
        return DocumentLikeExtensions.Contains(inner);
    }

    private static long? ReadCentralDirectoryOffset(FileStream stream)
    {
        const int EocdFixedLength = 22;
        if (stream.Length < EocdFixedLength)
            return null;

        var tailLength = (int)Math.Min(stream.Length, EocdFixedLength + 65_535);
        var tail = new byte[tailLength];
        stream.Position = stream.Length - tailLength;
        stream.ReadExactly(tail);

        for (var i = tailLength - EocdFixedLength; i >= 0; i--)
        {
            if (tail[i] != 0x50 || tail[i + 1] != 0x4B || tail[i + 2] != 0x05 || tail[i + 3] != 0x06)
                continue;
            var offset = BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i + 16));
            return offset == uint.MaxValue || offset >= (ulong)stream.Length ? null : offset;
        }
        return null;
    }

    private static int? CountCentralDirectoryRecords(FileStream stream, long centralDirectoryOffset)
    {
        const uint CentralDirectorySignature = 0x02014B50;
        var header = new byte[46];
        stream.Position = centralDirectoryOffset;

        for (var count = 0; count <= MaxDeclaredEntries; count++)
        {
            if (stream.Length - stream.Position < header.Length)
                return count;
            stream.ReadExactly(header);
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralDirectorySignature)
                return count;

            var skip = (long)BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28))
                     + BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30))
                     + BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(32));
            if (stream.Position + skip > stream.Length)
                return count;
            stream.Position += skip;
        }
        return null;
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
