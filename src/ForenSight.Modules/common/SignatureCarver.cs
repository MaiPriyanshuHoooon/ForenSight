using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// Header/footer signature carving engine (Gateway #12, docs/gateways/unallocated-carving.md Option D).
/// Pure, in-memory, OS-agnostic: scans a byte buffer for known file signatures, determines each object's
/// length (explicit footer, size-from-header, or a bounded max), runs a per-format structural validator to
/// cut false positives, and yields the located objects. The PhotoRec/Scalpel model, reimplemented managed —
/// no GPL binary, no native dependency.
///
/// Round-1 scope (disclosed): a curated validated-signature set + footer/size-from-header length
/// determination over an in-memory buffer. Deferred to later rounds: fragmentation-aware (bifragment gap)
/// reconstruction, allocation-map-guided free-space-only scanning, and streaming/memory-mapped carving of
/// multi-hundred-GB raw devices (this round reads a capped buffer).
/// </summary>
internal static class SignatureCarver
{
    /// <summary>One located object: which signature matched, where, and how long.</summary>
    internal readonly record struct CarveHit(CarveSignature Signature, long Offset, int Length);

    internal sealed record CarveSignature(
        string Name,
        string Extension,
        byte[] Header,
        byte[]? Footer,
        int MaxBytes,
        Func<ReadOnlyMemory<byte>, int>? LengthFromHeader = null,
        Func<ReadOnlyMemory<byte>, bool>? Validator = null)
    {
        /// <summary>True when this signature carries a structural validator (not just a magic-byte match).</summary>
        public bool IsValidated => Validator is not null;
    }

    /// <summary>The curated round-1 signature set — high-value families with explicit footers or
    /// size-from-header, each with a cheap structural validator where one is meaningful.</summary>
    internal static IReadOnlyList<CarveSignature> DefaultSignatures() => _defaults;

    private static readonly CarveSignature[] _defaults =
    {
        // JPEG: SOI FF D8 FF … EOI FF D9
        new("JPEG image", "jpg", new byte[] { 0xFF, 0xD8, 0xFF }, new byte[] { 0xFF, 0xD9 }, 30_000_000,
            Validator: c => c.Length >= 4 && c.Span[0] == 0xFF && c.Span[1] == 0xD8),
        // PNG: 8-byte magic … IEND + CRC
        new("PNG image", "png",
            new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A },
            new byte[] { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 }, 50_000_000,
            Validator: c => c.Length >= 16),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF89a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF87a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        // BMP: "BM" + u32 file size at offset 2
        new("Bitmap image", "bmp", System.Text.Encoding.ASCII.GetBytes("BM"), null, 20_000_000,
            LengthFromHeader: h => h.Length >= 6 ? (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(h.Span.Slice(2)), int.MaxValue) : 0,
            Validator: c => c.Length >= 54),
        // PDF: %PDF- … %%EOF
        new("PDF document", "pdf", System.Text.Encoding.ASCII.GetBytes("%PDF-"),
            System.Text.Encoding.ASCII.GetBytes("%%EOF"), 100_000_000,
            Validator: c => c.Length >= 8),
        // ZIP / OOXML (docx/xlsx/pptx): PK\x03\x04 … EOCD PK\x05\x06 (+22-byte trailer, comment ignored round-1)
        new("ZIP/OOXML archive", "zip", new byte[] { 0x50, 0x4B, 0x03, 0x04 }, new byte[] { 0x50, 0x4B, 0x05, 0x06 }, 200_000_000,
            Validator: c => c.Length >= 22),
        // GZIP: 1F 8B 08 (no footer — bounded)
        new("GZIP archive", "gz", new byte[] { 0x1F, 0x8B, 0x08 }, null, 50_000_000),
        // TIFF little/big-endian
        new("TIFF image", "tif", new byte[] { 0x49, 0x49, 0x2A, 0x00 }, null, 40_000_000),
        new("TIFF image", "tif", new byte[] { 0x4D, 0x4D, 0x00, 0x2A }, null, 40_000_000),
        // SQLite: length = page_size (u16 @16, BE) * page_count (u32 @28, BE)
        new("SQLite database", "sqlite", System.Text.Encoding.ASCII.GetBytes("SQLite format 3\0"), null, 500_000_000,
            LengthFromHeader: SqliteLength, Validator: c => c.Length >= 512),
        // WAV: RIFF <u32 size> WAVE  → length = size + 8
        new("WAV audio", "wav", System.Text.Encoding.ASCII.GetBytes("RIFF"), null, 100_000_000,
            LengthFromHeader: h => h.Length >= 12 && h.Span.Slice(8, 4).SequenceEqual("WAVE"u8)
                ? (int)Math.Min((long)BinaryPrimitives.ReadUInt32LittleEndian(h.Span.Slice(4)) + 8, int.MaxValue) : 0),
        new("RAR archive", "rar", new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07 }, null, 200_000_000),
        new("7-Zip archive", "7z", new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, null, 200_000_000),
    };

    private static int SqliteLength(ReadOnlyMemory<byte> h)
    {
        if (h.Length < 32) return 0;
        int pageSize = BinaryPrimitives.ReadUInt16BigEndian(h.Span.Slice(16));
        if (pageSize == 1) pageSize = 65536; // SQLite encodes 64 KiB pages as 1
        long pages = BinaryPrimitives.ReadUInt32BigEndian(h.Span.Slice(28));
        long len = (long)pageSize * pages;
        return len is > 0 and <= int.MaxValue ? (int)len : 0;
    }

    /// <summary>Scan <paramref name="data"/> for signature matches. Yields non-overlapping hits in order:
    /// on a validated match the scan resumes past the carved object. Bounded by <paramref name="maxFiles"/>
    /// and <paramref name="maxTotalBytes"/> so a run can't grow unbounded (the fast-triage discipline the
    /// gateway requires even in Lab mode).</summary>
    internal static IEnumerable<CarveHit> Carve(
        byte[] data, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes)
    {
        // Index signatures by first header byte so most positions cost one dictionary lookup.
        var byFirstByte = new List<CarveSignature>?[256];
        foreach (var sig in signatures)
            (byFirstByte[sig.Header[0]] ??= new()).Add(sig);

        long total = 0;
        int count = 0;
        int i = 0;
        while (i < data.Length)
        {
            var candidates = byFirstByte[data[i]];
            if (candidates is null) { i++; continue; }

            bool matched = false;
            foreach (var sig in candidates)
            {
                if (i + sig.Header.Length > data.Length) continue;
                if (!data.AsSpan(i, sig.Header.Length).SequenceEqual(sig.Header)) continue;

                int len = DetermineLength(data, i, sig);
                if (len <= 0) continue;
                var content = new ReadOnlyMemory<byte>(data, i, len);
                if (sig.Validator is not null && !sig.Validator(content)) continue;

                yield return new CarveHit(sig, i, len);
                if (++count >= maxFiles || (total += len) >= maxTotalBytes) yield break;
                i += len; // resume past the carved object (non-overlapping)
                matched = true;
                break;
            }
            if (!matched) i++;
        }
    }

    private static int DetermineLength(byte[] data, int offset, CarveSignature sig)
    {
        int max = (int)Math.Min(sig.MaxBytes, (long)data.Length - offset);
        if (max <= 0) return 0;

        if (sig.LengthFromHeader is not null)
        {
            int headerWindow = Math.Min(64, data.Length - offset);
            int len = sig.LengthFromHeader(new ReadOnlyMemory<byte>(data, offset, headerWindow));
            return len > 0 && len <= max ? len : 0;
        }
        if (sig.Footer is not null)
        {
            int searchStart = offset + sig.Header.Length;
            int searchLimit = offset + max;
            int fp = IndexOf(data, sig.Footer, searchStart, searchLimit);
            return fp < 0 ? 0 : fp + sig.Footer.Length - offset;
        }
        return max; // headerless format — bounded chunk (round-1 over-carve, disclosed)
    }

    /// <summary>First index of <paramref name="needle"/> in data[start..limit), or -1.</summary>
    private static int IndexOf(byte[] data, byte[] needle, int start, int limit)
    {
        int end = Math.Min(limit, data.Length) - needle.Length;
        for (int i = start; i <= end; i++)
        {
            if (data.AsSpan(i, needle.Length).SequenceEqual(needle))
                return i;
        }
        return -1;
    }
}
