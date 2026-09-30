namespace ForenSight.Modules.Common;

/// <summary>
/// Cluster-stride signature carving engine (Gateway #12, docs/gateways/unallocated-carving.md; redesigned per
/// docs/PLAN-CARVING-PRECISION.md Option B). Streaming, seek-based, OS-agnostic: probes for known file
/// signatures ONLY at cluster starts (512-byte sector steps when no allocation map exists), and reports a
/// candidate only when its format's own structure validator accepts the whole object. There is no length
/// guessing: a format without a full validator is not carved.
///
/// Concurrency invariant: EVERY read here seeks first (<see cref="Fill"/> / <see cref="ReadInto"/>), so the
/// caller may share the same stream handle for extraction between yields without corrupting the scan.
/// </summary>
internal static class SignatureCarver
{
    /// <summary>Sliding scan window — also the read granularity of the streaming footer search.</summary>
    internal const int DefaultWindowBytes = 8 * 1024 * 1024;

    /// <summary>Probe step when no allocation map gives a cluster size (X-Ways' sector-aligned default).</summary>
    internal const int SectorBytes = 512;

    /// <summary>One located object. <see cref="Fragments"/> is null for the normal contiguous case; when
    /// non-null the object was REASSEMBLED from those byte ranges in order and <see cref="Offset"/> is the
    /// first fragment's start. <see cref="Verdict"/> carries what the validator learned (dimensions, detail).</summary>
    internal readonly record struct CarveHit(
        CarveSignature Signature, long Offset, int Length,
        IReadOnlyList<(long Offset, long Length)>? Fragments = null,
        FormatStructure.Verdict Verdict = default)
    {
        /// <summary>True when this body was stitched from more than one non-adjacent range.</summary>
        public bool IsReassembled => Fragments is { Count: > 1 };
    }

    /// <summary>Bounds for bifragment reassembly. Reassembly is attempted ONLY for signatures carrying a
    /// <see cref="CarveSignature.ConfirmAssembled"/> test — see the fabrication note on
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

    /// <summary>A format: its magic bytes and the validator that must accept the whole object. The validator
    /// is handed (surface, absolute offset, byte budget) and answers with a <see cref="FormatStructure.Verdict"/>.
    /// <see cref="Footer"/> exists only as the PNG end marker that anchors bifragment reassembly.</summary>
    internal sealed record CarveSignature(
        string Name,
        string Extension,
        byte[] Header,
        int MaxBytes,
        Func<Stream, long, long, FormatStructure.Verdict> Structure,
        byte[]? Footer = null,
        Func<ReadOnlyMemory<byte>, bool>? ConfirmAssembled = null)
    {
        /// <summary>True when this format carries a check strong enough to CONFIRM a reassembly.</summary>
        public bool CanConfirmReassembly => ConfirmAssembled is not null && Footer is not null;
    }

    /// <summary>Mutable counter sink the module passes in; the engine fills the format and surface counters.</summary>
    internal sealed class CarveStats
    {
        internal sealed class FormatCount
        {
            public int Found, Validated;
            public readonly Dictionary<FormatStructure.DropReason, int> Drops = new();
            public int Dropped => Drops.Values.Sum();
        }

        public readonly Dictionary<string, FormatCount> Formats = new(StringComparer.Ordinal);
        public long BytesSwept, ZeroBlocks, TotalBlocks, NonZeroBytes, EntropySamples, HighEntropySamples;
        public bool StoppedAsEncrypted;

        // Early-stop thresholds (plan rule 6); fields rather than consts so the module's test seam can lower them.
        public long EarlyStopMinNonZeroBytes = 1L << 30;
        public int MinSamples = 256;
        public const double HighEntropyShare = 0.95, HighEntropyBits = 7.9;

        public int TotalValidated => Formats.Values.Sum(f => f.Validated);

        /// <summary>Ciphertext-like: enough sampled non-zero blocks, nearly all above 7.9 bits/byte.</summary>
        public bool LooksEncrypted => EntropySamples >= MinSamples && HighEntropySamples >= HighEntropyShare * EntropySamples;

        public FormatCount For(string name) => Formats.TryGetValue(name, out var f) ? f : Formats[name] = new FormatCount();
    }

    /// <summary>Formats deliberately NOT carved in phase 1 (no cheap, sound validator) — disclosed by the module.</summary>
    internal static readonly string[] DroppedFormats =
    {
        "TIFF (bare TIFF is raw-camera/scanner territory)", "RAR (no block-walk validator)",
        "progressive, lossless and arithmetic-coded JPEG (no scan validator)",
    };

    /// <summary>The curated signature set. Every entry carries a full structural validator.</summary>
    internal static IReadOnlyList<CarveSignature> DefaultSignatures() => _defaults;

    private static readonly CarveSignature[] _defaults =
    {
        new("JPEG image", "jpg", new byte[] { 0xFF, 0xD8, 0xFF }, 30_000_000, FormatStructure.Jpeg),
        new("PNG image", "png", new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, 50_000_000, FormatStructure.PngFull,
            Footer: new byte[] { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 }, ConfirmAssembled: FormatStructure.ConfirmPng),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF89a"), 10_000_000, FormatStructure.Gif),
        new("GIF image", "gif", System.Text.Encoding.ASCII.GetBytes("GIF87a"), 10_000_000, FormatStructure.Gif),
        new("Bitmap image", "bmp", System.Text.Encoding.ASCII.GetBytes("BM"), 20_000_000, FormatStructure.Bmp),
        new("PDF document", "pdf", System.Text.Encoding.ASCII.GetBytes("%PDF-"), 100_000_000, FormatStructure.Pdf),
        new("ZIP/OOXML archive", "zip", new byte[] { 0x50, 0x4B, 0x03, 0x04 }, 200_000_000, FormatStructure.Zip),
        new("GZIP archive", "gz", new byte[] { 0x1F, 0x8B, 0x08 }, 50_000_000, FormatStructure.Gzip),
        new("SQLite database", "sqlite", System.Text.Encoding.ASCII.GetBytes("SQLite format 3\0"), 500_000_000, FormatStructure.Sqlite),
        new("WAV audio", "wav", System.Text.Encoding.ASCII.GetBytes("RIFF"), 100_000_000, FormatStructure.Wav),
        new("7-Zip archive", "7z", new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, 200_000_000, FormatStructure.SevenZip),
    };

    /// <summary>In-memory convenience overload — used by tests and small targets.</summary>
    internal static IEnumerable<CarveHit> Carve(
        byte[] data, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes,
        int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null,
        long strideBytes = SectorBytes, CarveStats? stats = null)
        => Carve(new MemoryStream(data, writable: false), data.Length, signatures, maxFiles, maxTotalBytes,
                 windowBytes, reassembly, strideBytes: strideBytes, stats: stats);

    /// <summary>Scan a seekable <paramref name="source"/> for signature matches at <paramref name="strideBytes"/>
    /// steps. Yields non-overlapping hits in offset order: after an accepted object the scan resumes at the
    /// next stride boundary past it. <paramref name="length"/> is the surface size, or &lt;= 0 when unknown (a raw
    /// device that won't report one) — the scan then runs until the first short read. Bounded by
    /// <paramref name="maxFiles"/> and <paramref name="maxTotalBytes"/> so a run can't grow unbounded.</summary>
    internal static IEnumerable<CarveHit> Carve(
        Stream source, long length, IReadOnlyList<CarveSignature> signatures, int maxFiles, long maxTotalBytes,
        int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null,
        Action<long>? onScanned = null, CancellationToken ct = default,
        long strideBytes = SectorBytes, CarveStats? stats = null)
        => CarveRange(source, 0, length, signatures, maxFiles, maxTotalBytes, windowBytes, reassembly, onScanned, ct, strideBytes, stats);

    /// <summary>Scan only the given byte ranges — the free extents of a volume, per
    /// <see cref="AllocationMap"/>. Each extent is probed from its own start at <paramref name="strideBytes"/>
    /// steps (an extent whose length is not a multiple of the stride falls back to 512-byte sectors), and a
    /// hit's length is bounded by its extent. <paramref name="maxFiles"/>/<paramref name="maxTotalBytes"/>
    /// bound the run as a whole, not each extent.</summary>
    internal static IEnumerable<CarveHit> Carve(
        Stream source, IReadOnlyList<(long Offset, long Length)> extents, IReadOnlyList<CarveSignature> signatures,
        int maxFiles, long maxTotalBytes, int windowBytes = DefaultWindowBytes, ReassemblyOptions? reassembly = null,
        Action<long>? onScanned = null, CancellationToken ct = default,
        long strideBytes = SectorBytes, CarveStats? stats = null)
    {
        long total = 0;
        int count = 0;
        foreach (var (offset, len) in extents)
        {
            if (len <= 0) continue;
            long stride = len % strideBytes == 0 ? strideBytes : SectorBytes;
            foreach (var hit in CarveRange(source, offset, offset + len, signatures,
                                           maxFiles - count, maxTotalBytes - total, windowBytes, reassembly, onScanned, ct, stride, stats))
            {
                yield return hit;
                count++;
                total += hit.Length;
                if (count >= maxFiles || total >= maxTotalBytes) yield break;
            }
            if (stats is { StoppedAsEncrypted: true }) yield break;
        }
    }

    /// <summary>The scan core: [<paramref name="start"/>, <paramref name="end"/>). <paramref name="end"/>
    /// &lt;= 0 means "unknown surface" — run until the first short read.</summary>
    /// <param name="onScanned">Called with the absolute offset the scan has reached, once per window refill.</param>
    /// <param name="ct">Checked once per window refill, so Cancel takes effect within a window.</param>
    private static IEnumerable<CarveHit> CarveRange(
        Stream source, long start, long end, IReadOnlyList<CarveSignature> signatures, int maxFiles,
        long maxTotalBytes, int windowBytes, ReassemblyOptions? reassembly,
        Action<long>? onScanned, CancellationToken ct, long strideBytes, CarveStats? stats)
    {
        if (end <= 0) end = long.MaxValue; // unknown surface — Fill's short read ends the scan
        long length = end;                 // every bound below is an absolute end-of-range
        if (maxFiles <= 0 || maxTotalBytes <= 0) yield break;
        long stride = Math.Max(strideBytes, 1);
        int attempts = 0;

        // Index signatures by first header byte so a probe costs one array lookup.
        var byFirstByte = new List<CarveSignature>?[256];
        int maxHeader = 1;
        foreach (var sig in signatures)
        {
            (byFirstByte[sig.Header[0]] ??= new()).Add(sig);
            maxHeader = Math.Max(maxHeader, sig.Header.Length);
        }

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
                ct.ThrowIfCancellationRequested();
                // Rule 6: a surface that is ciphertext and validated nothing is not worth sweeping further.
                if (stats is { StoppedAsEncrypted: false } && stats.NonZeroBytes >= stats.EarlyStopMinNonZeroBytes
                    && stats.LooksEncrypted && stats.TotalValidated == 0)
                {
                    stats.StoppedAsEncrypted = true;
                    onScanned?.Invoke(pos);
                    yield break;
                }
                if (stats is { StoppedAsEncrypted: true }) yield break;
                onScanned?.Invoke(pos);
                windowStart = pos;
                filled = Fill(source, windowStart, buf);
                if (filled <= 0) yield break;
                eof = filled < buf.Length;
                windowEnd = windowStart + filled;
            }

            int i = (int)(pos - windowStart);
            if (stats is not null) SampleBlock(buf, i, filled, stride, stats);
            var candidates = byFirstByte[buf[i]];
            long before = pos;
            bool matched = false;
            if (candidates is not null)
            {
                foreach (var sig in candidates)
                {
                    if (i + sig.Header.Length > filled) continue;
                    if (!buf.AsSpan(i, sig.Header.Length).SequenceEqual(sig.Header)) continue;

                    var fc = stats?.For(sig.Name);
                    if (fc is not null) fc.Found++;
                    long budget = Math.Min(sig.MaxBytes, length - pos);
                    var verdict = sig.Structure(source, pos, budget);
                    IReadOnlyList<(long, long)>? fragments = null;
                    int len;

                    if (verdict.Complete)
                    {
                        len = (int)verdict.TotalBytes;
                    }
                    else if (reassembly is not null && sig.CanConfirmReassembly && verdict.DeclaredTotalBytes > 0)
                    {
                        var stitched = TryReassemble(source, pos, verdict, length, sig, reassembly, ref attempts);
                        if (stitched is null) { Drop(fc, verdict.Reason); continue; }
                        using var spliced = new SplicedStream(source, stitched.ToArray());
                        var rv = sig.Structure(spliced, 0, spliced.Length);
                        if (!rv.Complete) { Drop(fc, rv.Reason); continue; }
                        verdict = rv; fragments = stitched;
                        len = (int)stitched.Sum(f => f.Item2);
                    }
                    else
                    {
                        Drop(fc, verdict.Reason); // structurally not a real file of this type — reject, don't guess
                        continue;
                    }
                    if (len <= 0) { Drop(fc, FormatStructure.DropReason.Corrupt); continue; }

                    if (fc is not null) fc.Validated++;
                    yield return new CarveHit(sig, pos, len, fragments, verdict);
                    total += len;
                    if (++count >= maxFiles || total >= maxTotalBytes) yield break;
                    // Resume at the next stride boundary past the FIRST fragment (fragment 2 can be far
                    // downstream and the space between is ordinary free space that may hold other files),
                    // or past the whole contiguous object — so a stored JPEG inside a ZIP is never re-carved.
                    long endPos = fragments is not null ? fragments[0].Item1 + fragments[0].Item2 : pos + len;
                    pos = start + (endPos - start + stride - 1) / stride * stride;
                    matched = true;
                    break;
                }
            }
            if (!matched) pos += stride;
            if (stats is not null) stats.BytesSwept += pos - before;
        }
    }

    private static void Drop(CarveStats.FormatCount? fc, FormatStructure.DropReason r)
    {
        if (fc is not null) fc.Drops[r] = fc.Drops.GetValueOrDefault(r) + 1;
    }

    /// <summary>Rule 6 counters: zero-block fraction exactly, byte entropy on every 16th non-zero block.</summary>
    private static void SampleBlock(byte[] buf, int i, int filled, long stride, CarveStats stats)
    {
        int blk = (int)Math.Min(Math.Min(stride, 4096), filled - i);
        if (blk <= 0) return;
        stats.TotalBlocks++;
        if (buf.AsSpan(i, blk).IndexOfAnyExcept((byte)0) < 0) { stats.ZeroBlocks++; return; }
        stats.NonZeroBytes += blk;
        if ((stats.TotalBlocks - stats.ZeroBlocks) % 16 != 1 || filled - i < 4096) return;
        Span<int> hist = stackalloc int[256];
        foreach (var b in buf.AsSpan(i, 4096)) hist[b]++;
        double h = 0;
        foreach (var c in hist) if (c > 0) { double p = c / 4096.0; h -= p * Math.Log2(p); }
        stats.EntropySamples++;
        if (h > CarveStats.HighEntropyBits) stats.HighEntropySamples++;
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
                int idx = buf.AsSpan(from, have - from).IndexOf(footer);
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
