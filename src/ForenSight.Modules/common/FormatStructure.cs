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
internal static partial class FormatStructure
{
    /// <summary>Why a candidate was not accepted. Drives the per-format drop counts in the footprint.</summary>
    internal enum DropReason { None, NotThisFormat, Truncated, Corrupt, BombCap, Unsupported }

    /// <summary>Outcome of a structure walk. <see cref="Complete"/> means the walk reached the format's
    /// own end marker AND every integrity check the format offers passed. The trailing fields describe an ACCEPTED object for the module's later stages.</summary>
    /// <param name="DeclaredTotalBytes">What the file's OWN length fields say its full size is, even
    /// though the bytes on disk stop making sense before then. This is what makes bifragment search
    /// tractable: knowing the total means fragment 2's length follows from fragment 1's, so the search
    /// is one-dimensional instead of two. 0 when the format cannot say.</param>
    internal readonly record struct Verdict(
        bool Complete, long TotalBytes, string Note, long DeclaredTotalBytes = 0,
        DropReason Reason = DropReason.None, int Width = 0, int Height = 0, bool Alpha = false,
        string? Detail = null, string? Extension = null, string? OriginalName = null, DateTime? ModifiedUtc = null,
        bool WebCache = false, bool AppPackage = false, string? Executables = null, double? Seconds = null, bool SiriCatalog = false)
    {
        public static Verdict Invalid(string note) => new(false, 0, note, Reason: DropReason.NotThisFormat);
        public static Verdict Corrupt(string note) => new(false, 0, note, Reason: DropReason.Corrupt);
        public static Verdict Bomb(string note) => new(false, 0, note, Reason: DropReason.BombCap);
        public static Verdict Unsupported(string note) => new(false, 0, note, Reason: DropReason.Unsupported);
        public static Verdict Truncated(long validPrefix, string note, long declaredTotal = 0)
            => new(false, 0, validPrefix > 0 ? $"{note} (structure parsed without error to byte {validPrefix:N0})" : note, declaredTotal, DropReason.Truncated);
        public static Verdict Ok(long total, string note, int w = 0, int h = 0, bool alpha = false,
            string? detail = null, string? ext = null, string? name = null, DateTime? modified = null,
            bool webCache = false, bool appPackage = false, string? executables = null, double? seconds = null, bool siriCatalog = false)
            => new(true, total, note, 0, DropReason.None, w, h, alpha, detail, ext, name, modified, webCache, appPackage, executables, seconds, siriCatalog);
    }

    /// <summary>Decoded-pixel ceiling shared by every image validator (decompression-bomb guard).</summary>
    internal const long MaxPixels = 200_000_000;

    private const int MaxChunk = 64 << 20;  // a single PNG chunk / JPEG segment larger than this is a lie

    // ---- PNG ----------------------------------------------------------------------------------------
    // Signature, then [len u32be][type 4][data len][crc u32be]*, terminated by a zero-length IEND.

    /// <summary>Walk the chunk chain by its own length fields. Does NOT verify CRCs — that needs the
    /// full body; see <see cref="PngFull"/>.</summary>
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
                return new Verdict(true, pos + 12 + len, "chunk chain ends at IEND");
            pos += 12 + len;
        }
        return Verdict.Truncated(pos, "no IEND within the bounded search");
    }

    private static bool IsPngType(ReadOnlySpan<byte> t)
    {
        foreach (var b in t)
            if (!(b is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z')) return false;
        return true;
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

    internal static uint Crc32(ReadOnlySpan<byte> data) => Crc32(0, data);

    /// <summary>Incremental form: feed the previous result back in as <paramref name="crc"/> (0 to start).</summary>
    internal static uint Crc32(uint crc, ReadOnlySpan<byte> data)
    {
        uint c = crc ^ 0xFFFF_FFFFu;
        foreach (var b in data) c = _crcTable[(c ^ b) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFF_FFFFu;
    }

    // ---- bounded positional reads --------------------------------------------------------------------

    /// <summary>Sequential buffered reader over [offset, offset+limit) of a stream. Never throws; past the
    /// limit or the end of data it answers -1 / false, which every walker turns into a Truncated verdict.</summary>
    internal sealed class Win
    {
        private readonly Stream _s;
        private readonly long _base, _limit;
        private readonly byte[] _buf = new byte[64 << 10];
        private long _bufStart = -1;
        private int _bufLen;
        public long Pos;
        public Win(Stream s, long offset, long limit) { _s = s; _base = offset; _limit = limit; }
        public long Limit => _limit;

        public int Next()
        {
            if (Pos >= _limit) return -1;
            if (_bufStart < 0 || Pos < _bufStart || Pos >= _bufStart + _bufLen)
            {
                _bufStart = Pos;
                _bufLen = ReadInto(_s, _base + Pos, _buf, (int)Math.Min(_buf.Length, _limit - Pos));
                if (_bufLen <= 0) { _bufLen = 0; _bufStart = -1; return -1; }
            }
            return _buf[Pos++ - _bufStart];
        }

        public bool Fill(Span<byte> dest)
        {
            for (int i = 0; i < dest.Length; i++)
            {
                int b = Next();
                if (b < 0) return false;
                dest[i] = (byte)b;
            }
            return true;
        }

        public int U16BE() { int a = Next(), b = Next(); return a < 0 || b < 0 ? -1 : (a << 8) | b; }
        public int U16LE() { int a = Next(), b = Next(); return a < 0 || b < 0 ? -1 : (b << 8) | a; }
    }

    /// <summary>Exact positional read into a fresh array, or null when fewer bytes exist.</summary>
    internal static byte[]? ReadExact(Stream s, long offset, int count) => Read(s, offset, count);

    private static byte[]? Read(Stream s, long offset, int count)
    {
        if (count < 0) return null;
        var buf = new byte[count];
        return ReadInto(s, offset, buf, count) == count ? buf : null;
    }

    private static int ReadInto(Stream s, long offset, byte[] buf, int count) => ReadSpan(s, offset, buf.AsSpan(0, Math.Max(count, 0)));

    private static int ReadSpan(Stream s, long offset, Span<byte> dest)
    {
        int count = dest.Length;
        if (count <= 0 || offset < 0) return 0;
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            int read = 0;
            while (read < count)
            {
                int n = s.Read(dest.Slice(read));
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
