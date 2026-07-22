using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Binary Integrity Mapping (docs/gateways/live-ioc.md §0.2 row "Binary integrity" / §4 Option C):
/// magic-number header verification vs declared extension + double-extension check, on a BOUNDED
/// candidate set only (process images + persistence targets — never a disk walk). Reuses the
/// existing bounded-header-read discipline (<see cref="FileSignatures"/>'s pattern) and
/// <see cref="FileHashProvider"/> (Gateway #4) for MD5/SHA256 — no new hashing code. Collector-side
/// only: emits NEUTRAL facts, the magic/extension MISMATCH judgment is the analyzer's job (§0.1).
/// </summary>
internal static class BinaryIntegrityScan
{
    public const int HeaderReadBytes = 16;

    // A hand-curated executable/script magic set — same "small curated table, not a libmagic-scale
    // classifier" philosophy as FileSignatures (docs/gateways/file-category.md §4 Option C).
    private static readonly (byte[] Magic, string Format)[] Signatures =
    {
        (new byte[] { 0x4D, 0x5A }, "PE (MZ)"),                                  // Windows EXE/DLL/SYS
        (new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' }, "ELF"),           // Linux/Unix ELF
        (new byte[] { 0xFE, 0xED, 0xFA, 0xCE }, "Mach-O 32-bit (BE)"),
        (new byte[] { 0xCE, 0xFA, 0xED, 0xFE }, "Mach-O 32-bit (LE)"),
        (new byte[] { 0xFE, 0xED, 0xFA, 0xCF }, "Mach-O 64-bit (BE)"),
        (new byte[] { 0xCF, 0xFA, 0xED, 0xFE }, "Mach-O 64-bit (LE)"),
        (new byte[] { 0xCA, 0xFE, 0xBA, 0xBE }, "Mach-O Universal (fat)"),
        (new byte[] { 0xCA, 0xFE, 0xBA, 0xBF }, "Mach-O Universal 64 (fat)"),
        (new byte[] { (byte)'#', (byte)'!' }, "Script (#!)"),
    };

    public readonly record struct HeaderVerdict(string? Format, bool Readable);

    /// <summary>Bounded (<see cref="HeaderReadBytes"/>-byte) header read + curated magic compare.
    /// Never throws — a locked/vanished/permission-denied file returns <c>Readable=false</c>, which
    /// callers treat as "skip this one candidate", never as "verification failed" (same untrusted-
    /// input discipline as FileSignatures.Verify).</summary>
    public static HeaderVerdict ReadMagic(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> buffer = stackalloc byte[HeaderReadBytes];
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            foreach (var (magic, format) in Signatures)
                if (read >= magic.Length && buffer[..magic.Length].SequenceEqual(magic))
                    return new HeaderVerdict(format, true);
            return new HeaderVerdict(null, true); // readable, no signature in our curated set matched
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new HeaderVerdict(null, false);
        }
    }

    /// <summary>True when a filename carries two or more dot-separated segments after the base name
    /// (e.g. "invoice.pdf.exe") — the classic disguise pattern. Purely name-shaped; the analyzer
    /// decides whether it's actually suspicious given the header/extension mismatch too.</summary>
    public static bool HasDoubleExtension(string fileName)
    {
        var parts = fileName.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3;
    }

    /// <summary>
    /// Emits one neutral "Binary Integrity" fact per readable candidate in a DEDUPED, BOUNDED set
    /// (never a disk walk — callers pass process images + persistence targets only). Hashing reuses
    /// <see cref="FileHashProvider"/>'s size-less fallback mode (<c>sizeIndex: null</c>) — every
    /// candidate that clears the shared 500MB cap gets MD5/SHA256, footprint-logged exactly like the
    /// Gateway #4 hashing path (no second hashing implementation).
    /// </summary>
    public static IReadOnlyList<Fact> Scan(string moduleId, IEnumerable<string> candidatePaths, CollectionContext context)
    {
        var deduped = candidatePaths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var hashByPath = FileHashProvider
            .ComputeHashFacts(moduleId, deduped.Select(p => (Path: p, SizeBytes: (long?)null)), sizeIndex: null, context)
            .ToDictionary(f => f.Fields["path"]!, f => f);

        var facts = new List<Fact>();
        foreach (var path in deduped)
        {
            var verdict = ReadMagic(path);
            if (!verdict.Readable)
                continue; // vanished/locked/permission-denied — skip, never throw (§4)

            hashByPath.TryGetValue(path, out var hashFact);

            facts.Add(new Fact(moduleId, "Binary Integrity", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = path,
                    ["declared_extension"] = System.IO.Path.GetExtension(path),
                    ["header_signature"] = verdict.Format ?? "unrecognized",
                    ["double_extension"] = HasDoubleExtension(System.IO.Path.GetFileName(path)) ? "true" : "false",
                    ["md5"] = hashFact?.Fields.GetValueOrDefault("md5"),
                    ["sha256"] = hashFact?.Fields.GetValueOrDefault("sha256"),
                }));
        }

        return facts;
    }
}
