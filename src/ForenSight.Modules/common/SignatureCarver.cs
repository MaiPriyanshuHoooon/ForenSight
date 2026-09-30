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

    /// <summary>One located object: which signature matched, where, and how long. <see cref="Fragments"/>
    /// is null for the normal contiguous case; when non-null the object was REASSEMBLED from those byte
    /// ranges in order and <see cref="Offset"/> is the first fragment's start.</summary>
    internal readonly record struct CarveHit(
        CarveSignature Signature, long Offset, int Length,
        IReadOnlyList<(long Offset, long Length)>? Fragments = null)
    {
        /// <summary>True when this body was stitched from more than one non-adjacent range.</summary>
        public bool IsReassembled => Fragments is { Count: > 1 };

        /// <summary>A header was found, no footer ever was, and the carve ran to the format's wall — so
        /// <see cref="Length"/> is a GUESS of the whole size cap, not a determined length.
        /// <c>CarvingModule</c> drops these before writing a byte, and the budget must not be billed for
        /// them (W-CARVE-BUDGET). One predicate, two consumers: they cannot drift apart.</summary>
        public bool IsUnvalidatedAtCap => !Signature.IsValidated && Length == Signature.MaxBytes;
    }

    /// <summary>Bounds for bifragment reassembly. Reassembly is attempted ONLY for signatures carrying a
    /// <see cref="CarveSignature.ConfirmAssembled"/> checksum test — see the fabrication note on
    /// <see cref="TryReassemble"/>.</summary>
    /// <param name="ClusterSize">Allocation unit; fragment boundaries only ever fall on one.</param>
    /// <param name="MaxGapBytes">How far past fragment 1 to look for fragment 2.</param>
    /// <param name="MaxAttempts">Total candidate pairs tested per run, so a noisy surface cannot stall a scan.</param>
    /// <param name="MaxAssembledBytes">Largest body reassembly will attempt; each candidate is
    /// materialised for its checksum test, so this bounds peak memory as well as work.</param>
    internal sealed record ReassemblyOptions(long ClusterSize, long MaxGapBytes, int MaxAttempts, long MaxAssembledBytes)
    {
        public static ReassemblyOptions Default { get; } = new(4096, 64L << 20, 20_000, 64L << 20);
    }

    /// <summary>A validator sees the object's leading <see cref="PrefixBytes"/> and its determined length —
    /// never the whole body, which may be hundreds of MB living on the device rather than in memory.</summary>
    internal sealed record CarveSignature(
        string Name,
        string Extension,
        byte[] Header,
        byte[]? Footer,
        int MaxBytes,
        Func<ReadOnlyMemory<byte>, int>? LengthFromHeader = null,
        Func<ReadOnlyMemory<byte>, long, bool>? Validator = null,
        Func<Stream, long, long, FormatStructure.Verdict>? Structure = null,
        Func<ReadOnlyMemory<byte>, bool>? ConfirmAssembled = null,
        int FooterTrailerBytes = 0,
        bool IncludeTrailingEol = false)
    {
        // IncludeTrailingEol: includes a REAL \r\n/\n/\r right after the footer, never a guessed/fixed
        // count (PDF; see docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.11 for the real pdflatex hash-mismatch this fixed).

        /// <summary>True when this signature carries a validator (not just a magic-byte match).</summary>
        public bool IsValidated => Validator is not null || Structure is not null;

        /// <summary>True when this format carries a checksum strong enough to CONFIRM a reassembly,
        /// which is the only condition under which fragments are ever stitched together.</summary>
        public bool CanConfirmReassembly => ConfirmAssembled is not null;
    }

    /// <summary>The curated round-1 signature set — high-value families with explicit footers or
    /// size-from-header, each with a cheap structural validator where one is meaningful.</summary>
    internal static IReadOnlyList<CarveSignature> DefaultSignatures() => _defaults;

    private static readonly CarveSignature[] _defaults =
    {
        // JPEG: marker-chain walk gives the exact length AND rejects false SOI headers. No
        // ConfirmAssembled — a marker chain cannot prove a reassembly is the ORIGINAL bytes, so JPEG is
        // never stitched (see TryReassemble).
        new("JPEG image", "jpg", new byte[] { 0xFF, 0xD8, 0xFF }, new byte[] { 0xFF, 0xD9 }, 30_000_000,
            Structure: FormatStructure.JpegSkeleton),
        // PNG: chunk-chain walk for length, per-chunk CRC-32 to CONFIRM a reassembly.
        new("PNG image", "png",
            new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A },
            new byte[] { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 }, 50_000_000,
            Structure: FormatStructure.PngSkeleton,
            ConfirmAssembled: FormatStructure.VerifyPngCrcs),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF89a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF87a"), new byte[] { 0x00, 0x3B }, 10_000_000),
        // BMP: "BM" + u32 file size at offset 2
        new("Bitmap image", "bmp", System.Text.Encoding.ASCII.GetBytes("BM"), null, 20_000_000,
            LengthFromHeader: h => h.Length >= 6 ? (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(h.Span.Slice(2)), int.MaxValue) : 0,
            Validator: (_, len) => len >= 54),
        // PDF: %PDF- … %%EOF, optionally followed by the file's own trailing newline (real PDF writers
        // always emit one — measured: a genuine pdflatex PDF ends "%%EOF\n", and stopping at the "F" cut
        // it one byte short, so its hash never matched the original at all).
        new("PDF document", "pdf", System.Text.Encoding.ASCII.GetBytes("%PDF-"),
            System.Text.Encoding.ASCII.GetBytes("%%EOF"), 100_000_000,
            Validator: (_, len) => len >= 8, IncludeTrailingEol: true),
        // ZIP / OOXML (docx/xlsx/pptx): PK\x03\x04 … EOCD PK\x05\x06. The EOCD is a 22-BYTE RECORD, of
        // which the signature is only the first 4 — stopping at the signature cut every carved archive 18
        // bytes short and left it unopenable by any tool (measured on the first real-host carve, 12 Sep: a
        // 136-byte ZIP came out at 118). Trailing archive COMMENT bytes past the record are still excluded.
        new("ZIP/OOXML archive", "zip", new byte[] { 0x50, 0x4B, 0x03, 0x04 }, new byte[] { 0x50, 0x4B, 0x05, 0x06 }, 200_000_000,
            Validator: (_, len) => len >= 22, FooterTrailerBytes: 18),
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
        int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null)
        => Carve(new MemoryStream(data, writable: false), data.Length, signatures, maxFiles, maxTotalBytes,
                 windowBytes, reassembly);

    /// <summary>Scan a seekable <paramref name="source"/> for signature matches. Yields non-overlapping hits
    /// in offset order: on a validated match the scan resumes past the carved object. <paramref name="length"/>
    /// is the surface size, or &lt;= 0 when unknown (a raw device that won't report one) — the scan then runs
    /// until the first short read. Bounded by <paramref name="maxFiles"/> and <paramref name="maxTotalBytes"/>
    /// so a run can't grow unbounded (the fast-triage discipline the gateway requires even in Lab mode).</summary>
    internal static IEnumerable<CarveHit> Carve(
        Stream source, long length, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes,
        int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null,
        Action<long>? onScanned = null, CancellationToken ct = default)
        => CarveRange(source, 0, length, signatures, maxFiles, maxTotalBytes, windowBytes, reassembly, onScanned, ct);

    /// <summary>Scan only the given byte ranges — the free extents of a volume, per
    /// <see cref="AllocationMap"/>. Each extent is scanned independently and a hit's length is bounded by
    /// its extent, so a body is never carved out of the allocated data that follows one; an object
    /// spanning two free extents recovers only its first fragment until fragmentation-aware carving
    /// lands. <paramref name="maxFiles"/>/<paramref name="maxTotalBytes"/> bound the run as a whole,
    /// not each extent.</summary>
    internal static IEnumerable<CarveHit> Carve(
        Stream source, IReadOnlyList<(long Offset, long Length)> extents, IReadOnlyList<CarveSignature> signatures,
        int maxFiles, long maxTotalBytes, int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null,
        Action<long>? onScanned = null, CancellationToken ct = default)
    {
        long total = 0;
        int count = 0;
        foreach (var (offset, len) in extents)
        {
            if (len <= 0) continue;
            foreach (var hit in CarveRange(source, offset, offset + len, signatures,
                                           maxFiles - count, maxTotalBytes - total, windowBytes, reassembly, onScanned, ct))
            {
                yield return hit;
                count++;
                // W-CARVE-BUDGET: a guessed length is never written, so it costs no output bytes.
                if (!hit.IsUnvalidatedAtCap) total += hit.Length;
                if (count >= maxFiles || total >= maxTotalBytes) yield break;
            }
        }
    }

    /// <summary>The scan core: [<paramref name="start"/>, <paramref name="end"/>). <paramref name="end"/>
    /// &lt;= 0 means "unknown surface" — run until the first short read.</summary>
    /// <param name="onScanned">Called with the absolute offset the scan has reached, once per window
    /// refill. A surface scan can run for many minutes between hits — the only progress signal used to
    /// be the hits themselves, so a carve that found nothing looked frozen and an operator could not
    /// tell slow from stuck. Windows are megabytes, so this fires often enough to be live and rarely
    /// enough to cost nothing.</param>
    /// <param name="ct">Checked once per window refill. Carving whole-volume free space is the
    /// longest-running thing this tool does and it had no cancellation path at all: pressing Cancel
    /// did nothing until the entire surface had been read.</param>
    private static IEnumerable<CarveHit> CarveRange(
        Stream source, long start, long end, IReadOnlyList<CarveSignature> signatures, int maxFiles,
        long maxTotalBytes, int windowBytes, ReassemblyOptions? reassembly = null,
        Action<long>? onScanned = null, CancellationToken ct = default)
    {
        if (end <= 0) end = long.MaxValue; // unknown surface — Fill's short read ends the scan
        long length = end;                 // every bound below is an absolute end-of-range
        if (maxFiles <= 0 || maxTotalBytes <= 0) yield break;
        int attempts = 0;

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
        long pos = start;
        while (pos < length)
        {
            long windowEnd = windowStart + filled;
            if (windowStart < 0 || pos < windowStart || pos >= windowEnd || (pos + maxHeader > windowEnd && !eof))
            {
                if (eof && pos >= windowEnd) yield break;
                // One refill = one window of surface consumed. Both the progress report and the
                // cancellation check live here: it is the only point in the scan that is guaranteed to
                // be reached regularly whether or not anything is being found.
                ct.ThrowIfCancellationRequested();
                onScanned?.Invoke(pos);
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

                int len;
                IReadOnlyList<(long, long)>? fragments = null;

                if (sig.Structure is not null)
                {
                    // A format that describes its own layout is believed over a footer search: the
                    // footer bytes occur inside real bodies by chance, which is how a false-positive
                    // header can swallow a genuine file that starts after it.
                    long budget = Math.Min(sig.MaxBytes, length - pos);
                    var verdict = sig.Structure(source, pos, budget);
                    if (verdict.Complete)
                    {
                        len = (int)verdict.TotalBytes;
                    }
                    else if (reassembly is not null && sig.CanConfirmReassembly && verdict.DeclaredTotalBytes > 0)
                    {
                        var stitched = TryReassemble(source, pos, verdict, length, sig, reassembly, ref attempts);
                        if (stitched is null) continue;
                        fragments = stitched;
                        len = (int)stitched.Sum(f => f.Item2);
                    }
                    else
                    {
                        continue; // structurally not a real file of this type — reject, don't guess
                    }
                }
                else
                {
                    len = DetermineLength(source, length, buf, windowStart, filled, pos, sig);
                    if (len <= 0) continue;
                    if (sig.Validator is not null &&
                        !sig.Validator(Prefix(source, buf, windowStart, filled, pos, Math.Min(PrefixBytes, len)), len))
                        continue;
                }
                if (len <= 0) continue;

                var hit = new CarveHit(sig, pos, len, fragments);
                yield return hit;
                // W-CARVE-BUDGET (measured on W11, 2026-09-21): `total += len` used to charge the budget
                // for EVERY hit, and for a footer-less family `len` is the whole size cap guessed — see
                // the note directly below. 85 three-byte GZIP/7-Zip magic matches, all of them dropped
                // before a byte was written, consumed 98.1% of the 5 GiB budget and ended the carve at
                // 0.06% of a 256 GB volume. A body that is never written costs no output bytes, so it is
                // not billed; the hit is still yielded, counted and disclosed by the module.
                if (!hit.IsUnvalidatedAtCap) total += len;
                if (++count >= maxFiles || total >= maxTotalBytes) yield break;
                // Resume past the FIRST fragment, not the last. Fragment 2 can be far downstream (22 MB
                // away in the real-host FAT32 case), and everything between the two fragments is ordinary
                // unallocated space that may hold other deleted files — jumping to the end of fragment 2
                // would silently skip all of it. Fragment 2's own tail cannot be re-carved as a duplicate
                // because it carries no header of its own.
                // And NEVER advance past a GUESSED end. A footer-less, structure-less family (GZIP, TIFF,
                // RAR, 7z) has its length guessed as the whole MaxBytes budget, so skipping to that end
                // discards surface no one ever looked at: on the first real-host carve (macOS, 12 Sep) one
                // genuine 3-byte GZIP header in .fseventsd over-carved 41 MB of a 48 MB volume and hid BOTH
                // files actually on it. Only a footer, a size-from-header or a structure walk confirms an
                // end; otherwise resume just past the header, as Scalpel does, and accept the overlap.
                pos = fragments is not null ? fragments[0].Item1 + fragments[0].Item2
                    : EndIsConfirmed(sig) ? pos + len
                    : pos + sig.Header.Length;
                matched = true;
                break;
            }
            if (!matched) pos++;
        }
    }

    /// <summary>
    /// Bifragment gap carving: the structure walk stopped part-way, so try to find the SECOND fragment
    /// that completes the file. Returns the fragment list, or null if nothing could be CONFIRMED.
    ///
    /// The rule that governs this method: <b>a reassembly is only ever emitted when the format's own
    /// checksum verifies it.</b> Carving that stitches fragments on a "looks plausible" basis does not
    /// fail by finding nothing — it fails by producing a file that never existed on the disk, which an
    /// investigator would then treat as recovered evidence. That is fabrication, and it is strictly
    /// worse than reporting nothing. So <see cref="CarveSignature.ConfirmAssembled"/> is mandatory here
    /// (PNG's per-chunk CRC-32; a wrong stitch survives it with probability ~2^-32), and formats without
    /// one — JPEG, whose marker chain can only say "parses", never "is the original" — are never stitched.
    ///
    /// The search is cluster-aligned because a fragment boundary is an allocation-unit boundary, and
    /// bounded on both gap distance and total attempts so a surface full of false headers cannot stall
    /// the scan. Candidates are screened with a structure walk over a <see cref="SplicedStream"/> (no
    /// copying); only a candidate that walks to completion is materialised for the checksum test.
    /// </summary>
    private static IReadOnlyList<(long, long)>? TryReassemble(
        Stream source, long headerOffset, FormatStructure.Verdict verdict, long surfaceEnd,
        CarveSignature sig, ReassemblyOptions options, ref int attempts)
    {
        long total = verdict.DeclaredTotalBytes;
        long cluster = Math.Max(options.ClusterSize, 1);
        if (total <= 0 || total > options.MaxAssembledBytes || sig.Footer is null) return null;

        // ANCHOR on the end. The last bytes of the file are the format's end marker, so every possible
        // reassembly must finish at one of the (few) places that marker actually occurs. That turns a
        // two-unknown search — where does fragment 1 stop, where does fragment 2 start — into a
        // one-unknown one: pick an end, pick fragment 1's length, and fragment 2's position follows.
        // Charge the end-marker scan against the SAME budget as the candidate tests. Without this, a
        // surface crafted with many unfinishable headers costs a full MaxGapBytes sweep each — no
        // candidate is ever tried, so nothing increments, and the scan grinds indefinitely while looking
        // perfectly bounded.
        long scanLimit = Math.Min(headerOffset + options.MaxGapBytes, surfaceEnd);
        attempts += (int)Math.Min(int.MaxValue / 2, Math.Max(0, scanLimit - headerOffset) / DefaultWindowBytes + 1);
        if (attempts > options.MaxAttempts) return null;

        // One buffer for the whole search: `total` is fixed per invocation, so re-allocating it per
        // candidate would churn up to MaxAttempts x 64 MB through the GC for no reason.
        var body = new byte[total];

        foreach (var end in FooterEnds(source, headerOffset, scanLimit, sig.Footer))
        {
            // Fragment 1 is a whole number of allocation units, because a file starts on a cluster
            // boundary and occupies whole clusters.
            for (long firstLength = cluster; firstLength < total; firstLength += cluster)
            {
                if (++attempts > options.MaxAttempts) return null;

                long secondLength = total - firstLength;
                long second = end - secondLength;
                if (second <= headerOffset + firstLength) continue; // fragment 2 must follow, with a gap
                if (second + secondLength > surfaceEnd) continue;

                using var spliced = new SplicedStream(source, (headerOffset, firstLength), (second, secondLength));
                spliced.Seek(0, SeekOrigin.Begin);
                if (!ReadFully(spliced, body)) continue;

                // The checksum is the whole verdict. Nothing is emitted on "it parsed" alone.
                if (!sig.ConfirmAssembled!(body)) continue;

                return new[] { (headerOffset, firstLength), (second, secondLength) };
            }
        }
        return null;
    }

    /// <summary>Absolute end-offsets of every occurrence of the format's end marker in (start, limit) —
    /// the only positions a complete file could finish at.</summary>
    private static IEnumerable<long> FooterEnds(Stream source, long start, long limit, byte[] footer)
    {
        var buf = new byte[DefaultWindowBytes];
        long pos = start;
        int carry = 0;
        while (pos < limit)
        {
            int want = (int)Math.Min(buf.Length - carry, limit - pos);
            if (want <= 0) yield break;
            int n = ReadInto(source, pos, buf.AsSpan(carry, want));
            if (n == 0) yield break;

            int have = carry + n;
            int from = 0;
            while (true)
            {
                int idx = IndexOf(buf.AsSpan(from, have - from), footer);
                if (idx < 0) break;
                yield return pos - carry + from + idx + footer.Length;
                from += idx + 1;
            }
            pos += n;
            carry = Math.Min(footer.Length - 1, have);
            Array.Copy(buf, have - carry, buf, 0, carry);
        }
    }

    private static bool ReadFully(Stream s, byte[] dest)
    {
        int read = 0;
        while (read < dest.Length)
        {
            int n = s.Read(dest, read, dest.Length - read);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    /// <summary>Whether a carved length is a CONFIRMED end (footer found, size read from the header, or a
    /// structure walk) rather than the MaxBytes guess <see cref="DetermineLength"/> falls back to.</summary>
    internal static bool EndIsConfirmed(CarveSignature sig) =>
        sig.Structure is not null || sig.LengthFromHeader is not null || sig.Footer is not null;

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
            if (fp < 0) return 0;
            long end = fp + sig.Footer.Length + sig.FooterTrailerBytes;
            if (sig.IncludeTrailingEol)
                end += EolBytesAt(Prefix(s, buf, windowStart, filled, end, 2));
            return end - offset <= max ? (int)(end - offset) : 0;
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

    /// <summary>0, 1 or 2 — the length of a REAL end-of-line sequence (\r\n, \n or \r) starting at
    /// <paramref name="peek"/>, or 0 when what follows isn't one. Never guesses: a short/empty peek (the
    /// footer was the last thing on the surface) is 0 bytes, exactly like "no EOL there".</summary>
    private static int EolBytesAt(ReadOnlyMemory<byte> peek)
    {
        var span = peek.Span;
        if (span.Length >= 2 && span[0] == (byte)'\r' && span[1] == (byte)'\n') return 2;
        if (span.Length >= 1 && (span[0] == (byte)'\r' || span[0] == (byte)'\n')) return 1;
        return 0;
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
