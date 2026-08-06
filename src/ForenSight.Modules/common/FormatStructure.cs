using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// Per-format structural walkers for the carver (Gateway #12 "per-format validators that reject false
/// headers"). Two jobs, and the distinction between them is the whole design:
///
/// 1. <b>Skeleton walk</b> — follow the format's own internal length fields from the header. Cheap
///    (12-byte hops for PNG), works at any file size, and answers two questions the old
///    <c>len >= 512</c> stub validators could not: is this a REAL file of this type, and if it stops
///    making sense, exactly WHERE. That offset is where a fragmented file's first fragment ends.
///
/// 2. <b>CRC verification</b> — recompute the format's own checksums over assembled bytes. Only PNG
///    (and ZIP, later) carry one. This is the ONLY thing that can confirm a reassembly, which is why
///    <see cref="ForenSight.Modules.Crossplatform.CarvingModule"/> reassembles fragments for
///    CRC-bearing formats and refuses to for the rest — see the fabrication note there.
///
/// Every input is a seized volume's bytes: hostile, truncated, and free to declare a 4 GB chunk inside
/// a 200-byte file. Every length is bounded before use and every walk fails to a verdict, never a throw.
/// </summary>
internal static class FormatStructure
{
    /// <summary>Outcome of a skeleton walk. <see cref="Complete"/> means the walk reached the format's
    /// own end marker; <see cref="ValidPrefixBytes"/> is how far the structure parsed cleanly either
    /// way — for an incomplete walk that is the candidate end of fragment 1.</summary>
    /// <param name="DeclaredTotalBytes">What the file's OWN length fields say its full size is, even
    /// though the bytes on disk stop making sense before then. This is what makes bifragment search
    /// tractable: knowing the total means fragment 2's length follows from fragment 1's, so the search
    /// is one-dimensional instead of two. 0 when the format cannot say.</param>
    internal readonly record struct Verdict(
        bool Complete, long TotalBytes, long ValidPrefixBytes, string Note, long DeclaredTotalBytes = 0)
    {
        public static Verdict Invalid(string note) => new(false, 0, 0, note);
        public static Verdict Truncated(long validPrefix, string note, long declaredTotal = 0)
            => new(false, 0, validPrefix, note, declaredTotal);
    }

    private const int MaxChunk = 64 << 20;  // a single PNG chunk / JPEG segment larger than this is a lie

    // ---- PNG ----------------------------------------------------------------------------------------
    // Signature, then [len u32be][type 4][data len][crc u32be]*, terminated by a zero-length IEND.

    /// <summary>Walk the chunk chain by its own length fields. Does NOT verify CRCs — that needs the
    /// full body; see <see cref="VerifyPngCrcs"/>.</summary>
    public static Verdict PngSkeleton(Stream s, long offset, long maxBytes)
    {
        var sig = Read(s, offset, 8);
        if (sig is null || !sig.AsSpan().SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }))
            return Verdict.Invalid("not a PNG signature");

        long pos = 8;
        bool sawIhdr = false;
        while (pos + 12 <= maxBytes)
        {
            var head = Read(s, offset + pos, 8);
            if (head is null) return Verdict.Truncated(pos, "ran off the end of the surface mid-chunk");

            // The walk HOPS over a chunk using its declared length, so on a fragmented file it sails past
            // the break and lands in whatever data follows on disk. `pos` is therefore the end of the last
            // chunk the file itself declared — NOT the fragment boundary. If the only thing left is IEND
            // (the usual single-IDAT layout) the real total is pos + 12. Both failures below mean exactly
            // that "landed on non-chunk data at pos", so both carry the same estimate: garbage read as a
            // chunk header fails whichever check happens to trip first, and which one it is says nothing
            // about the file.
            long len = BinaryPrimitives.ReadUInt32BigEndian(head);
            var type = head.AsSpan(4, 4);
            if (len > MaxChunk || pos + 12 + len > maxBytes)
                return Verdict.Truncated(pos, $"chunk declares {len:N0} bytes, which does not fit", declaredTotal: pos + 12);
            if (!IsPngType(type))
                return Verdict.Truncated(pos, "chunk type is not four ASCII letters", declaredTotal: pos + 12);
            if (!sawIhdr && !type.SequenceEqual("IHDR"u8))
                return Verdict.Invalid("first chunk is not IHDR");
            sawIhdr = true;

            if (type.SequenceEqual("IEND"u8))
                return new Verdict(true, pos + 12 + len, pos + 12 + len, "chunk chain ends at IEND");
            pos += 12 + len;
        }
        return Verdict.Truncated(pos, "no IEND within the bounded search");
    }

    /// <summary>Recompute every PNG chunk CRC over an assembled body. This is what makes a reassembly
    /// provable rather than plausible: a wrong fragment fails its chunk's CRC-32 with probability
    /// ~1-2^-32, so a pass is evidence the bytes are the original ones, not a lucky concatenation.</summary>
    public static bool VerifyPngCrcs(ReadOnlyMemory<byte> bodyMemory)
    {
        var body = bodyMemory.Span;
        if (body.Length < 20) return false;
        int pos = 8;
        bool sawIend = false;
        while (pos + 12 <= body.Length)
        {
            long len = BinaryPrimitives.ReadUInt32BigEndian(body[pos..]);
            if (len > MaxChunk || pos + 12 + len > body.Length) return false;

            var typeAndData = body.Slice(pos + 4, (int)len + 4);
            uint stored = BinaryPrimitives.ReadUInt32BigEndian(body[(pos + 8 + (int)len)..]);
            if (Crc32(typeAndData) != stored) return false;

            if (body.Slice(pos + 4, 4).SequenceEqual("IEND"u8)) { sawIend = true; pos += 12 + (int)len; break; }
            pos += 12 + (int)len;
        }
        return sawIend;
    }

    private static bool IsPngType(ReadOnlySpan<byte> t)
    {
        foreach (var b in t)
            if (!(b is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z')) return false;
        return true;
    }

    // ---- JPEG ---------------------------------------------------------------------------------------
    // SOI, then marker segments; SOS is followed by entropy-coded data with no declared length, so the
    // walk has to scan for the next real marker (FF followed by something that isn't 00 or a RST).

    public static Verdict JpegSkeleton(Stream s, long offset, long maxBytes)
    {
        var soi = Read(s, offset, 2);
        if (soi is null || soi[0] != 0xFF || soi[1] != 0xD8)
            return Verdict.Invalid("not a JPEG SOI");

        long pos = 2;
        bool sawFrame = false;
        // EOI is only TWO bytes, so requiring four here would fail to complete any JPEG that ends exactly
        // at the end of the searchable range — which is the normal case for a file at the end of an extent.
        while (pos + 2 <= maxBytes)
        {
            var m = Read(s, offset + pos, (int)Math.Min(4, maxBytes - pos));
            if (m is null) return Verdict.Truncated(pos, "ran off the end of the surface mid-marker");
            if (m[0] != 0xFF) return Verdict.Truncated(pos, "expected a marker, found entropy data");

            byte marker = m[1];
            if (marker == 0xD9)
                return new Verdict(true, pos + 2, pos + 2, "marker chain ends at EOI");
            if (marker is 0x01 or (>= 0xD0 and <= 0xD7)) { pos += 2; continue; } // standalone, no payload
            if (marker == 0xFF) { pos += 1; continue; }                          // fill byte

            if (m.Length < 4) return Verdict.Truncated(pos, "segment header is cut off by the end of the range");
            int len = BinaryPrimitives.ReadUInt16BigEndian(m.AsSpan(2));
            if (len < 2 || pos + 2 + len > maxBytes)
                return Verdict.Truncated(pos, $"segment declares {len} bytes, which does not fit");
            if (marker is >= 0xC0 and <= 0xCF and not 0xC4 and not 0xC8 and not 0xCC) sawFrame = true;

            pos += 2 + len;
            if (marker != 0xDA) continue;

            // Start of Scan: entropy data follows with no length. Scan for the next real marker.
            long scan = ScanPastEntropy(s, offset, pos, maxBytes);
            if (scan < 0) return Verdict.Truncated(pos, "entropy-coded data never reaches another marker");
            pos = scan;
        }
        return Verdict.Truncated(pos, sawFrame ? "no EOI within the bounded search" : "no frame header found");
    }

    /// <summary>Advance past entropy-coded scan data to the next real marker. FF00 is a stuffed literal
    /// and FFD0-FFD7 are restart markers — neither ends the scan.</summary>
    private static long ScanPastEntropy(Stream s, long offset, long pos, long maxBytes)
    {
        var buf = new byte[64 << 10];
        while (pos < maxBytes)
        {
            int want = (int)Math.Min(buf.Length, maxBytes - pos);
            int n = ReadInto(s, offset + pos, buf, want);
            // Fewer than two bytes cannot hold a marker, and `pos += n - 1` would not advance — which
            // is an INFINITE LOOP on a truncated scan, i.e. a hang triggered by hostile input. Bail.
            if (n < 2) return -1;

            for (int i = 0; i < n - 1; i++)
            {
                if (buf[i] != 0xFF) continue;
                byte next = buf[i + 1];
                if (next == 0x00 || next == 0xFF || (next >= 0xD0 && next <= 0xD7)) continue;
                return pos + i;
            }
            // Re-examine the final byte next round in case an FF straddles the buffer edge.
            pos += n - 1;
            if (n < want) return -1;
        }
        return -1;
    }

    // ---- CRC-32 (PNG / zlib polynomial, reflected) ---------------------------------------------------

    private static readonly uint[] _crcTable = BuildCrcTable();

    private static uint[] BuildCrcTable()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }

    internal static uint Crc32(ReadOnlySpan<byte> data)
    {
        uint c = 0xFFFF_FFFFu;
        foreach (var b in data) c = _crcTable[(c ^ b) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFF_FFFFu;
    }

    // ---- bounded positional reads --------------------------------------------------------------------

    private static byte[]? Read(Stream s, long offset, int count)
    {
        var buf = new byte[count];
        return ReadInto(s, offset, buf, count) == count ? buf : null;
    }

    private static int ReadInto(Stream s, long offset, byte[] buf, int count)
    {
        if (count <= 0 || offset < 0) return 0;
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            int read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n == 0) break;
                read += n;
            }
            return read;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return 0;
        }
    }
}
