using System.Buffers;
using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// Header/footer signature carving engine (Gateway #12, docs/gateways/unallocated-carving.md Option D).
/// Streaming, seek-based, OS-agnostic: scans a seekable byte surface for known file signatures, determines
/// each object's length (explicit footer, size-from-header, or a bounded max), runs a per-format structural
/// validator to cut false positives, and yields the located objects as (offset, length) — the caller
/// extracts the bytes. The PhotoRec/Scalpel model, reimplemented managed — no GPL binary, no native
/// dependency.
///
/// Round-2 scope: streaming carve of an arbitrarily large device/image via a sliding window with
/// max-header overlap for DETECTION plus a targeted forward stream for footer search, so a signature is
/// found and completed regardless of where window boundaries fall. Deferred to later rounds:
/// allocation-map-guided free-space-only scanning, and fragmentation-aware (bifragment gap) reconstruction.
///
/// Concurrency invariant: EVERY read here seeks first (<see cref="Fill"/> / <see cref="ReadInto"/>), so the
/// caller may share the same stream handle for extraction between yields without corrupting the scan.
/// </summary>
internal static class SignatureCarver
{
    /// <summary>Sliding scan window — also the read granularity of the streaming footer search.</summary>
    internal const int DefaultWindowBytes = 8 * 1024 * 1024;

    /// <summary>Bytes of an object's head handed to a validator. ponytail: a validator needing more than
    /// this must take a stream instead; nothing in the curated set does.</summary>
    private const int PrefixBytes = 64;

    /// <summary>One located object: which signature matched, where, and how long.</summary>
    internal readonly record struct CarveHit(CarveSignature Signature, long Offset, int Length);

    /// <summary>A validator sees the object's leading <see cref="PrefixBytes"/> and its determined length —
    /// never the whole body, which may be hundreds of MB living on the device rather than in memory.</summary>
    internal sealed record CarveSignature(
        string Name,
        string Extension,
        byte[] Header,
        byte[]? Footer,
        int MaxBytes,
        Func<ReadOnlyMemory<byte>, int>? LengthFromHeader = null,
        Func<ReadOnlyMemory<byte>, long, bool>? Validator = null)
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
            Validator: (h, _) => h.Length >= 4 && h.Span[0] == 0xFF && h.Span[1] == 0xD8),
        // PNG: 8-byte magic … IEND + CRC
        new("PNG image", "png",
            new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A },
            new byte[] { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 }, 50_000_000,
            Validator: (_, len) => len >= 16),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF89a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF87a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        // BMP: "BM" + u32 file size at offset 2
        new("Bitmap image", "bmp", System.Text.Encoding.ASCII.GetBytes("BM"), null, 20_000_000,
            LengthFromHeader: h => h.Length >= 6 ? (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(h.Span.Slice(2)), int.MaxValue) : 0,
            Validator: (_, len) => len >= 54),
        // PDF: %PDF- … %%EOF
        new("PDF document", "pdf", System.Text.Encoding.ASCII.GetBytes("%PDF-"),
            System.Text.Encoding.ASCII.GetBytes("%%EOF"), 100_000_000,
            Validator: (_, len) => len >= 8),
        // ZIP / OOXML (docx/xlsx/pptx): PK\x03\x04 … EOCD PK\x05\x06 (+22-byte trailer, comment ignored round-1)
        new("ZIP/OOXML archive", "zip", new byte[] { 0x50, 0x4B, 0x03, 0x04 }, new byte[] { 0x50, 0x4B, 0x05, 0x06 }, 200_000_000,
            Validator: (_, len) => len >= 22),
        // GZIP: 1F 8B 08 (no footer — bounded)
        new("GZIP archive", "gz", new byte[] { 0x1F, 0x8B, 0x08 }, null, 50_000_000),
        // TIFF little/big-endian
        new("TIFF image", "tif", new byte[] { 0x49, 0x49, 0x2A, 0x00 }, null, 40_000_000),
        new("TIFF image", "tif", new byte[] { 0x4D, 0x4D, 0x00, 0x2A }, null, 40_000_000),
        // SQLite: length = page_size (u16 @16, BE) * page_count (u32 @28, BE)
        new("SQLite database", "sqlite", System.Text.Encoding.ASCII.GetBytes("SQLite format 3\0"), null, 500_000_000,
            LengthFromHeader: SqliteLength, Validator: (_, len) => len >= 512),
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

    /// <summary>In-memory convenience overload — used by tests and small targets.</summary>
    internal static IEnumerable<CarveHit> Carve(
        byte[] data, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes,
        int windowBytes = DefaultWindowBytes)
        => Carve(new MemoryStream(data, writable: false), data.Length, signatures, maxFiles, maxTotalBytes, windowBytes);

    /// <summary>Scan a seekable <paramref name="source"/> for signature matches. Yields non-overlapping hits
    /// in offset order: on a validated match the scan resumes past the carved object. <paramref name="length"/>
    /// is the surface size, or &lt;= 0 when unknown (a raw device that won't report one) — the scan then runs
    /// until the first short read. Bounded by <paramref name="maxFiles"/> and <paramref name="maxTotalBytes"/>
    /// so a run can't grow unbounded (the fast-triage discipline the gateway requires even in Lab mode).</summary>
    internal static IEnumerable<CarveHit> Carve(
        Stream source, long length, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes,
        int windowBytes = DefaultWindowBytes)
    {
        if (length <= 0) length = long.MaxValue; // unknown surface — Fill's short read ends the scan

        // Index signatures by first header byte so most positions cost one array lookup.
        var byFirstByte = new List<CarveSignature>?[256];
        int maxHeader = 1;
        foreach (var sig in signatures)
        {
            (byFirstByte[sig.Header[0]] ??= new()).Add(sig);
            maxHeader = Math.Max(maxHeader, sig.Header.Length);
        }
        var firstBytes = SearchValues.Create(signatures.Select(s => s.Header[0]).Distinct().ToArray());

        // Overlap of (maxHeader - 1) is what stops a header straddling a window edge from being missed.
        var buf = new byte[Math.Max(windowBytes, maxHeader * 2)];
        long windowStart = -1;
        int filled = 0;
        bool eof = false;

        long total = 0;
        int count = 0;
        long pos = 0;
        while (pos < length)
        {
            long windowEnd = windowStart + filled;
            if (windowStart < 0 || pos < windowStart || pos >= windowEnd || (pos + maxHeader > windowEnd && !eof))
            {
                if (eof && pos >= windowEnd) yield break;
                windowStart = pos;
                filled = Fill(source, windowStart, buf);
                if (filled <= 0) yield break;
                eof = filled < buf.Length;
                windowEnd = windowStart + filled;
            }

            int i = (int)(pos - windowStart);
            var candidates = byFirstByte[buf[i]];
            if (candidates is null)
            {
                // Skip to the next possible header byte in one vectorised pass — at device scale this
                // loop is the whole scan, and byte-at-a-time costs ~10x.
                int rel = NextCandidate(buf, i, filled, firstBytes);
                pos = rel < 0 ? windowEnd : pos + rel;
                continue;
            }

            bool matched = false;
            foreach (var sig in candidates)
            {
                if (i + sig.Header.Length > filled) continue;
                if (!buf.AsSpan(i, sig.Header.Length).SequenceEqual(sig.Header)) continue;

                int len = DetermineLength(source, length, buf, windowStart, filled, pos, sig);
                if (len <= 0) continue;
                if (sig.Validator is not null && !sig.Validator(Prefix(source, buf, windowStart, filled, pos, Math.Min(PrefixBytes, len)), len))
                    continue;

                yield return new CarveHit(sig, pos, len);
                if (++count >= maxFiles || (total += len) >= maxTotalBytes) yield break;
                pos += len; // resume past the carved object (non-overlapping)
                matched = true;
                break;
            }
            if (!matched) pos++;
        }
    }

    private static int DetermineLength(
        Stream s, long length, byte[] buf, long windowStart, int filled, long offset, CarveSignature sig)
    {
        long max = Math.Min(sig.MaxBytes, length - offset);
        if (max <= 0) return 0;

        if (sig.LengthFromHeader is not null)
        {
            int len = sig.LengthFromHeader(Prefix(s, buf, windowStart, filled, offset, (int)Math.Min(PrefixBytes, max)));
            return len > 0 && len <= max ? len : 0;
        }
        if (sig.Footer is not null)
        {
            long fp = FindFooter(s, buf, windowStart, filled, offset + sig.Header.Length, offset + max, sig.Footer);
            return fp < 0 ? 0 : (int)(fp + sig.Footer.Length - offset);
        }
        return (int)max; // headerless format — bounded chunk (over-carve, disclosed)
    }

    /// <summary>Absolute offset of the first <paramref name="needle"/> in [start, limit), or -1. Searches the
    /// live window first, then streams forward with a (needle-1) overlap so a footer never straddles a read —
    /// the silent-truncation bug this whole rewrite exists to avoid.</summary>
    private static long FindFooter(Stream s, byte[] buf, long windowStart, int filled, long start, long limit, byte[] needle)
    {
        long inWindowEnd = Math.Min(limit, windowStart + filled);
        if (start >= windowStart && start < inWindowEnd)
        {
            int idx = IndexOf(buf.AsSpan((int)(start - windowStart), (int)(inWindowEnd - start)), needle);
            if (idx >= 0) return start + idx;
            if (inWindowEnd >= limit) return -1;
            start = Math.Max(start, inWindowEnd - (needle.Length - 1));
        }

        var scratch = new byte[buf.Length];
        long p = start;
        int carry = 0;
        while (p < limit)
        {
            int want = (int)Math.Min(scratch.Length - carry, limit - p);
            if (want <= 0) break;
            int n = ReadInto(s, p, scratch.AsSpan(carry, want));
            if (n == 0) break;
            int have = carry + n;
            int idx = IndexOf(scratch.AsSpan(0, have), needle);
            if (idx >= 0) return p - carry + idx;
            p += n;
            carry = Math.Min(needle.Length - 1, have);
            Array.Copy(scratch, have - carry, scratch, 0, carry);
        }
        return -1;
    }

    /// <summary>The object's leading bytes — straight from the window when it covers them, else a targeted read.</summary>
    private static ReadOnlyMemory<byte> Prefix(Stream s, byte[] buf, long windowStart, int filled, long offset, int count)
    {
        if (count <= 0) return ReadOnlyMemory<byte>.Empty;
        if (offset >= windowStart && offset + count <= windowStart + filled)
            return new ReadOnlyMemory<byte>(buf, (int)(offset - windowStart), count);

        var tmp = new byte[count];
        int n = ReadInto(s, offset, tmp);
        return new ReadOnlyMemory<byte>(tmp, 0, n);
    }

    private static int IndexOf(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
        => haystack.IndexOf(needle);

    /// <summary>Offset (relative to <paramref name="from"/>) of the next byte that could start a signature, or -1.</summary>
    private static int NextCandidate(byte[] buf, int from, int filled, SearchValues<byte> firstBytes)
        => buf.AsSpan(from, filled - from).IndexOfAny(firstBytes);

    /// <summary>Seek-then-read as much as possible into <paramref name="buf"/>. 0 means end of surface.</summary>
    private static int Fill(Stream s, long offset, byte[] buf) => ReadInto(s, offset, buf.AsSpan());

    private static int ReadInto(Stream s, long offset, Span<byte> dest)
    {
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            int read = 0;
            while (read < dest.Length)
            {
                int n = s.Read(dest.Slice(read));
                if (n == 0) break;
                read += n;
            }
            return read;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return 0; // a raw surface is untrusted territory — an unreadable region ends the scan, never throws
        }
    }
}
