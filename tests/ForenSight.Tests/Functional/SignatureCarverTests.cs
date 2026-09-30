using System.Buffers.Binary;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Signature-carving engine (Gateway #12, docs/gateways/unallocated-carving.md). Carves embedded file
/// signatures out of a synthetic byte surface — the tested core of the Lab carver. Verifies header/footer
/// extraction, size-from-header, validators, non-overlapping resumption, and the bound caps.
///
/// Fixtures come from <see cref="CarveFixtures"/> and are structurally REAL files. They have to be: the
/// engine now walks each format's own length fields, so the old "magic + filler + footer" blobs are
/// correctly rejected as false positives rather than carved.
/// </summary>
public sealed class SignatureCarverTests
{
    private static readonly byte[] JpegHeader = { 0xFF, 0xD8, 0xFF };
    private static readonly byte[] JpegFooter = { 0xFF, 0xD9 };
    private static readonly byte[] PngHeader = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
    private static readonly byte[] PngFooter = { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 };

    [Fact]
    public void Carves_jpeg_by_header_and_footer_out_of_surrounding_noise()
    {
        var jpeg = CarveFixtures.Jpeg(200);
        var data = Concat(Noise(64), jpeg, Noise(128));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        var jhit = Assert.Single(hits, h => h.Signature.Extension == "jpg");
        Assert.Equal(64, jhit.Offset);
        Assert.Equal(jpeg.Length, jhit.Length);
        // The carved slice starts with SOI and ends with EOI.
        Assert.True(data.AsSpan((int)jhit.Offset, jhit.Length).StartsWith(JpegHeader));
        Assert.True(data.AsSpan((int)jhit.Offset, jhit.Length).EndsWith(JpegFooter));
    }

    [Fact]
    public void Carves_two_adjacent_objects_without_overlap()
    {
        var png = CarveFixtures.Png(100);
        var jpeg = CarveFixtures.Jpeg(100);
        var data = Concat(png, jpeg);

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        Assert.Contains(hits, h => h.Signature.Extension == "png" && h.Offset == 0);
        Assert.Contains(hits, h => h.Signature.Extension == "jpg" && h.Offset == png.Length);
    }

    [Fact]
    public void Uses_size_from_header_for_bmp()
    {
        // "BM" + u32 total size (54) + padding to that size.
        var bmp = new byte[54];
        bmp[0] = (byte)'B'; bmp[1] = (byte)'M';
        BinaryPrimitives.WriteUInt32LittleEndian(bmp.AsSpan(2), 54);
        var data = Concat(Noise(16), bmp, Noise(16));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        var hit = Assert.Single(hits, h => h.Signature.Extension == "bmp");
        Assert.Equal(54, hit.Length); // length taken from the header field, not a footer
    }

    [Fact]
    public void MaxFiles_cap_bounds_the_run()
    {
        // Three JPEGs back-to-back; cap at 2 → only 2 emitted.
        var jpeg = CarveFixtures.Jpeg(50);
        var data = Concat(jpeg, jpeg, jpeg);
        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), maxFiles: 2, long.MaxValue).ToList();
        Assert.Equal(2, hits.Count);
    }

    [Fact]
    public void Header_with_no_valid_structure_after_it_is_not_carved()
    {
        // A bare JPEG SOI followed by filler is a FALSE POSITIVE, and the marker walk is what rejects it:
        // there is no frame header, no scan, and no EOI. This is the check that stops a chance 3-byte
        // match from swallowing whatever real evidence follows it on disk.
        var data = Concat(JpegHeader, Noise(500)); // no FF D9
        Assert.Empty(SignatureCarver.Carve(data, new[] { SignatureCarver.DefaultSignatures()[0] }, 100, long.MaxValue));
    }

    [Fact]
    public void Headerless_footerless_format_is_clamped_to_signature_maxbytes_not_over_carved()
    {
        // A signature family with neither a footer nor a LengthFromHeader (e.g. the real GZIP/RAR/7z
        // defaults) falls to DetermineLength's last branch: "headerless format — bounded chunk
        // (round-1 over-carve, disclosed)". Pin that clamp with a small MaxBytes so the test doesn't
        // need a multi-MB buffer: with plenty of trailing bytes available, the carved length must be
        // exactly MaxBytes, never "everything to end of buffer".
        var sig = new SignatureCarver.CarveSignature("Test Headerless", "bin",
            new byte[] { 0xAB, 0xCD }, Footer: null, MaxBytes: 20);
        var data = Concat(new byte[] { 0xAB, 0xCD }, Noise(500)); // header + far more than MaxBytes trailing

        var hit = Assert.Single(SignatureCarver.Carve(data, new[] { sig }, 100, long.MaxValue));
        Assert.Equal(20, hit.Length); // clamped to MaxBytes, not the full 502-byte buffer
    }

    [Fact]
    public void Headerless_footerless_format_clamps_to_remaining_buffer_when_shorter_than_maxbytes()
    {
        // Same headerless/footerless family, but the buffer ends before MaxBytes is reached — the
        // clamp must fall back to "rest of the buffer", never read/report past the end of the data.
        var sig = new SignatureCarver.CarveSignature("Test Headerless", "bin",
            new byte[] { 0xAB, 0xCD }, Footer: null, MaxBytes: 1000);
        var data = Concat(new byte[] { 0xAB, 0xCD }, Noise(10)); // only 10 trailing bytes, far under MaxBytes

        var hit = Assert.Single(SignatureCarver.Carve(data, new[] { sig }, 100, long.MaxValue));
        Assert.Equal(12, hit.Length); // header(2) + remaining 10 bytes, not MaxBytes
    }

    // ---- streaming / chunk-boundary ---------------------------------------------------------------
    // The failure mode this whole streaming rewrite risks: a header landing near a window edge, or a body
    // outrunning the window, silently carving a TRUNCATED file that still looks like a legitimate partial
    // recovery. These tests hash-compare against the planted original, so truncation cannot pass.

    [Theory]
    // Header exactly at / straddling / just past the window edge, plus mid-window as the control.
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(7)]
    [InlineData(8)] [InlineData(100)] [InlineData(204)] [InlineData(205)] [InlineData(512)]
    public void Carves_whole_object_when_its_header_lands_N_bytes_before_a_window_boundary(int bytesBeforeBoundary)
    {
        const int window = 1024;
        var jpeg = CarveFixtures.Jpeg(178); // 205 bytes
        int start = window - bytesBeforeBoundary;
        var data = Concat(Noise(start), jpeg, Noise(window));

        var hit = Assert.Single(
            SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, windowBytes: window),
            h => h.Signature.Extension == "jpg");

        Assert.Equal(start, hit.Offset);
        Assert.Equal(jpeg.Length, hit.Length);
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray()); // byte-exact, not just "a plausible length"
    }

    [Fact]
    public void Carves_object_whose_body_outruns_the_window_via_the_targeted_forward_footer_search()
    {
        // Body is ~5x the window, so the footer is nowhere near the detection window — the carver must
        // stream forward to find it rather than give up (0 hits) or stop at the window edge (truncation).
        const int window = 1024;
        var jpeg = CarveFixtures.Jpeg(5000);
        var data = Concat(Noise(300), jpeg, Noise(300));

        var hit = Assert.Single(
            SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, windowBytes: window),
            h => h.Signature.Extension == "jpg");

        Assert.Equal(300, hit.Offset);
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    [Fact]
    public void Footer_straddling_a_forward_read_boundary_is_still_found()
    {
        // Uses a FOOTER-based signature on purpose: JPEG and PNG are now length-resolved by their own
        // structure walkers, so they no longer exercise FindFooter at all — but GIF/PDF/ZIP still do.
        // Detection window is [0,1024), so the forward search starts at 1023 and read #1 covers
        // [1023,2047). A footer at 2046..2047 straddles that seam — only the overlap carry finds it.
        const int window = 1024;
        var header = new byte[] { 0xAB, 0xCD };
        var footer = new byte[] { 0xBE, 0xEF };
        var sig = new SignatureCarver.CarveSignature("Test Footered", "bin", header, footer, MaxBytes: 1 << 20);

        int bodyLen = 2046 - header.Length;
        var blob = MakeBlob(header, bodyLen, footer);
        var data = Concat(blob, Noise(window * 2));

        var hit = Assert.Single(
            SignatureCarver.Carve(data, new[] { sig }, 100, long.MaxValue, windowBytes: window));
        Assert.Equal(blob, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    [Fact]
    public void Objects_spread_across_many_windows_are_all_found()
    {
        const int window = 512;
        var jpeg = CarveFixtures.Jpeg(40);
        var parts = new List<byte[]>();
        for (int i = 0; i < 12; i++) { parts.Add(Noise(300 + i * 37)); parts.Add(jpeg); } // drifting alignment
        var data = Concat(parts.ToArray());

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, windowBytes: window)
            .Where(h => h.Signature.Extension == "jpg").ToList();

        Assert.Equal(12, hits.Count);
        Assert.All(hits, h => Assert.Equal(jpeg, data.AsSpan((int)h.Offset, h.Length).ToArray()));
    }

    [Fact]
    public void Unknown_surface_length_streams_until_eof_instead_of_scanning_nothing()
    {
        // A raw character device reports no length; the carver is handed 0 and must still carve.
        var jpeg = CarveFixtures.Jpeg(100);
        var data = Concat(Noise(64), jpeg, Noise(64));

        var hit = Assert.Single(
            SignatureCarver.Carve(new MemoryStream(data), 0, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, windowBytes: 128),
            h => h.Signature.Extension == "jpg");
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    // ---- extent-scoped carving (free-space-only) --------------------------------------------------

    [Fact]
    public void Extent_scoped_carve_finds_objects_inside_the_extents_and_ignores_everything_outside()
    {
        var jpeg = CarveFixtures.Jpeg(100);
        // Two objects; only the second is inside a supplied extent.
        var data = Concat(Noise(64), jpeg, Noise(500), jpeg, Noise(64));
        int skipped = 64, wanted = 64 + jpeg.Length + 500;

        var extents = new[] { ((long)wanted - 20, (long)jpeg.Length + 40) };
        var hits = SignatureCarver.Carve(new MemoryStream(data), extents,
            SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();

        var hit = Assert.Single(hits, h => h.Signature.Extension == "jpg");
        Assert.Equal(wanted, hit.Offset);
        Assert.DoesNotContain(hits, h => h.Offset == skipped); // the allocated copy stays unread
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    [Fact]
    public void An_object_is_never_carved_past_the_end_of_its_extent()
    {
        // The footer sits OUTSIDE the extent — carving to it would read allocated data and report a
        // length the free-space claim cannot justify. No footer inside the extent means no hit.
        var jpeg = CarveFixtures.Jpeg(400);
        var data = Concat(Noise(32), jpeg, Noise(32));

        var extents = new[] { (32L, 100L) }; // covers the header, cuts off long before the footer
        Assert.Empty(SignatureCarver.Carve(new MemoryStream(data), extents,
            SignatureCarver.DefaultSignatures(), 100, long.MaxValue));
    }

    [Fact]
    public void Caps_apply_across_the_whole_extent_list_not_per_extent()
    {
        var jpeg = CarveFixtures.Jpeg(50);
        var data = Concat(jpeg, jpeg, jpeg, jpeg);
        var extents = Enumerable.Range(0, 4).Select(i => ((long)(i * jpeg.Length), (long)jpeg.Length)).ToArray();

        var hits = SignatureCarver.Carve(new MemoryStream(data), extents,
            SignatureCarver.DefaultSignatures(), maxFiles: 2, long.MaxValue).ToList();
        Assert.Equal(2, hits.Count); // not 2-per-extent
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static byte[] MakeBlob(byte[] header, int bodyLen, byte[] footer)
    {
        var blob = new byte[header.Length + bodyLen + footer.Length];
        header.CopyTo(blob, 0);
        for (int i = 0; i < bodyLen; i++) blob[header.Length + i] = (byte)(i % 251 + 1); // non-zero body
        footer.CopyTo(blob, header.Length + bodyLen);
        return blob;
    }

    // ---- the three defects the FIRST real-host carve exposed (macOS, 2026-09-12) -----------------

    /// <summary>A footer-less family's length is the MaxBytes GUESS, so advancing past it discards surface
    /// nobody looked at. On the real host one genuine 3-byte GZIP header in .fseventsd over-carved 41 MB of a
    /// 48 MB volume and hid BOTH files on it. Everything downstream of a guessed end must still be scanned.</summary>
    [Fact]
    public void A_guessed_end_does_not_skip_the_surface_after_it()
    {
        var gzipHeader = new byte[] { 0x1F, 0x8B, 0x08 };
        var jpeg = CarveFixtures.Jpeg(4096);
        var data = Concat(gzipHeader, Noise(64), jpeg, Noise(64));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();

        Assert.Contains(hits, h => h.Signature.Name == "GZIP archive" && h.Offset == 0);
        var jpegHit = Assert.Single(hits, h => h.Signature.Name == "JPEG image");
        Assert.Equal(3 + 64, jpegHit.Offset);
        Assert.Equal(jpeg.Length, jpegHit.Length);
    }

    /// <summary>A CONFIRMED end still resumes past the whole object — the guessed-end fix must not turn every
    /// carve into overlapping duplicates of itself.</summary>
    [Fact]
    public void A_confirmed_end_still_resumes_past_the_carved_object()
    {
        var jpeg = CarveFixtures.Jpeg(2048);
        var hits = SignatureCarver.Carve(Concat(jpeg, jpeg), SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();

        Assert.Equal(2, hits.Count);
        Assert.Equal(0, hits[0].Offset);
        Assert.Equal(jpeg.Length, hits[1].Offset);
    }

    /// <summary>ZIP's EOCD is a 22-BYTE RECORD; its PK\x05\x06 signature is only the first 4. Carving to the
    /// signature left every archive 18 bytes short and unopenable — a real 136-byte ZIP came out at 118.</summary>
    [Fact]
    public void Zip_carve_includes_the_whole_eocd_record_not_just_its_signature()
    {
        using var ms = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, true))
        using (var entry = new StreamWriter(zip.CreateEntry("plan.txt").Open()))
            entry.Write("meet at the docks 0300");
        var real = ms.ToArray();

        var hit = Assert.Single(SignatureCarver.Carve(Concat(Noise(512), real, Noise(512)),
            SignatureCarver.DefaultSignatures(), 100, long.MaxValue));

        Assert.Equal(real.Length, hit.Length);
        var carved = Concat(Noise(512), real, Noise(512)).AsSpan((int)hit.Offset, hit.Length).ToArray();
        using var reopened = new System.IO.Compression.ZipArchive(new MemoryStream(carved));
        Assert.Equal("plan.txt", Assert.Single(reopened.Entries).FullName);
    }

    /// <summary>A raw device rejects any read whose offset OR length is off a block boundary (macOS
    /// /dev/rdiskN → EINVAL, verified on the host). The aligning wrapper has to serve arbitrary offsets and
    /// lengths anyway, because the scan resumes wherever a header happens to sit.</summary>
    [Fact]
    public void Aligned_device_stream_serves_unaligned_reads_a_raw_device_would_refuse()
    {
        var surface = Noise(8192);
        var device = new BlockAlignedOnlyStream(surface, 512);
        var s = AlignedDeviceStream.TryWrap(device);
        Assert.NotNull(s);
        // TryWrap probes LARGEST-first (4,096 down to 512) since a real-host bug (2026-09-29) showed a
        // smallest-first probe at offset 0 cannot tell "needs 512" apart from "needs 4,096 and offset 0
        // happens to satisfy both" — see AlignedDeviceStream.TryWrap's own doc. A fake that only requires
        // 512-alignment (this one) still gets 4,096 here, which is a correct, safe superset — 4,096 is
        // itself a multiple of 512, so every read this test makes below is unaffected either way.
        Assert.Equal(4096, s!.BlockSize);

        foreach (var (offset, count) in new[] { (3, 100), (511, 2), (1000, 1000), (8190, 10) })
        {
            var buf = new byte[count];
            s.Seek(offset, SeekOrigin.Begin);
            int read = s.Read(buf, 0, count);
            int expected = Math.Min(count, surface.Length - offset);
            Assert.Equal(expected, read);
            Assert.Equal(surface.AsSpan(offset, expected).ToArray(), buf.AsSpan(0, expected).ToArray());
        }
    }

    /// <summary>Stands in for a raw character device: reads off a block boundary throw, exactly as
    /// /dev/rdiskN does, so the test fails if the aligning layer is bypassed.</summary>
    private sealed class BlockAlignedOnlyStream : MemoryStream
    {
        private readonly int _block;
        public BlockAlignedOnlyStream(byte[] data, int block) : base(data, false) { _block = block; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Position % _block != 0 || count % _block != 0)
                throw new IOException("Invalid argument");
            return base.Read(buffer, offset, count);
        }
    }

    // ---- W-CARVE-BUDGET: a candidate that is never written must never be billed to the byte budget ---

    /// <summary>Measured on the real Windows 11 host, 2026-09-21: 85 bare GZIP/7-Zip magic matches — each
    /// one a three-byte header with no footer, each one DROPPED by CarvingModule before a byte was written —
    /// were charged their full guessed size cap against the 5 GiB budget, spending 98.1% of it and ending
    /// the carve at 0.0625% of a 256 GB volume. Everything past that offset was never looked at, and the
    /// run reported success. The fixture is that shape in miniature: several at-cap unvalidated hits
    /// standing between the scan start and one REAL, validated object, with a budget far too small to pay
    /// for the junk. The real object is what must still be found.</summary>
    [Fact]
    public void An_unvalidated_at_cap_carve_does_not_spend_the_byte_budget_and_the_scan_continues_past_it()
    {
        // Headerless + footerless + no validator: DetermineLength clamps to MaxBytes, so every hit of this
        // family is at-cap by construction — the exact GZIP/7-Zip shape.
        var junk = new SignatureCarver.CarveSignature("Test Junk", "bin",
            new byte[] { 0xAB, 0xCD }, Footer: null, MaxBytes: 100);
        // Footered AND validated: its length is confirmed, not guessed, so it is kept and written.
        var real = new SignatureCarver.CarveSignature("Test Real", "bin",
            new byte[] { 0x11, 0x22 }, Footer: new byte[] { 0x33, 0x44 }, MaxBytes: 1000,
            Validator: (_, _) => true);

        var parts = new List<byte[]>();
        for (var i = 0; i < 5; i++)
            parts.Add(Concat(new byte[] { 0xAB, 0xCD }, Noise(200))); // 5 at-cap junk hits, 100 bytes "each"
        parts.Add(Concat(new byte[] { 0x11, 0x22 }, Noise(50), new byte[] { 0x33, 0x44 }));
        var data = Concat(parts.ToArray());

        // A budget that 3 junk hits alone would exhaust under the old accounting (3 x 100 >= 300).
        var hits = SignatureCarver.Carve(data, new[] { junk, real }, maxFiles: 100, maxTotalBytes: 300).ToList();

        Assert.Equal(5, hits.Count(h => h.Signature.Name == "Test Junk"));
        Assert.All(hits.Where(h => h.Signature.Name == "Test Junk"), h => Assert.True(h.IsUnvalidatedAtCap));
        // The one that matters: the scan reached the real object instead of stopping on junk it discards.
        var kept = Assert.Single(hits, h => h.Signature.Name == "Test Real");
        Assert.False(kept.IsUnvalidatedAtCap);
    }

    /// <summary>The other half, so the fix cannot become "the budget never applies": a body that IS written
    /// is still billed, and the budget still ends the scan.</summary>
    [Fact]
    public void A_written_body_is_still_billed_to_the_byte_budget()
    {
        var real = new SignatureCarver.CarveSignature("Test Real", "bin",
            new byte[] { 0x11, 0x22 }, Footer: new byte[] { 0x33, 0x44 }, MaxBytes: 1000,
            Validator: (_, _) => true);
        var one = Concat(new byte[] { 0x11, 0x22 }, Noise(50), new byte[] { 0x33, 0x44 }); // 54 bytes
        var data = Concat(one, one, one, one);

        var hits = SignatureCarver.Carve(data, new[] { real }, maxFiles: 100, maxTotalBytes: 100).ToList();

        // 54 + 54 >= 100 ends the scan: two carved, the remaining two never reached.
        Assert.Equal(2, hits.Count);
    }

    // ---- PDF trailing EOL (real-host bug, 2026-09-29): a real PDF writer's own newline after "%%EOF"
    // is part of the file — a pdflatex-produced PDF measured at 74,061 bytes ending "%%EOF\n" carved one
    // byte short at 74,060, so its hash never matched the original. Must be included when genuinely
    // present, and NEVER guessed/padded when it isn't (that would corrupt a file whose last byte really
    // is "F", or swallow unrelated bytes after a two-EOL gap as if they were part of the object).

    [Theory]
    [InlineData("", 0)]        // no trailing EOL at all — the carve must not invent one
    [InlineData("\n", 1)]
    [InlineData("\r", 1)]
    [InlineData("\r\n", 2)]
    [InlineData("\n\n", 1)]    // only the FIRST newline is the file's own — the second is surface noise
    public void Pdf_includes_a_genuine_trailing_eol_after_percent_percent_EOF_but_never_guesses_one(
        string trailerText, int expectedExtraBytes)
    {
        var pdfBody = System.Text.Encoding.ASCII.GetBytes("%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF");
        var trailer = System.Text.Encoding.ASCII.GetBytes(trailerText);
        var data = Concat(Noise(16), pdfBody, trailer, Noise(16));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();

        var hit = Assert.Single(hits, h => h.Signature.Extension == "pdf");
        Assert.Equal(pdfBody.Length + expectedExtraBytes, hit.Length);
    }

    private static byte[] Noise(int n) => CarveFixtures.Noise(n);
    private static byte[] Concat(params byte[][] parts) => CarveFixtures.Concat(parts);
}
