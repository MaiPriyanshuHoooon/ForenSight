using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using ForenSight.Modules.Common;
using SixLabors.ImageSharp;
using Xunit;
using static ForenSight.Modules.Common.FormatStructure;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Per-format structural validators (docs/PLAN-CARVING-PRECISION.md §4.1 rule 3). For every phase-1 format:
/// valid → accepted at the exact length; truncated → Truncated; corrupt → Corrupt; magic-only → dropped;
/// and a decompression bomb → BombCap within seconds. Synthetic artifacts only.
/// </summary>
public sealed class CarveValidatorTests
{
    private static Verdict Run(Func<Stream, long, long, Verdict> v, byte[] data, long? budget = null)
        => v(new MemoryStream(data, writable: false), 0, budget ?? data.Length);

    private static byte[] Half(byte[] d) => d[..(d.Length / 2)];
    private static byte[] Noise(int n) => CarveFixtures.Noise(n);

    // ---- JPEG ---------------------------------------------------------------------------------------

    [Fact]
    public void Jpeg_valid_is_accepted_at_its_exact_length_with_dimensions()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        var v = Run(Jpeg, CarveFixtures.Concat(jpeg, Noise(100)), jpeg.Length + 100);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(jpeg.Length, v.TotalBytes);
        Assert.Equal((48, 48, "48 × 48"), (v.Width, v.Height, v.Detail));
    }

    [Fact]
    public void Jpeg_truncated_corrupt_magic_only_and_progressive_are_dropped()
    {
        var jpeg = CarveFixtures.Jpeg(64);
        Assert.Equal(DropReason.Truncated, Run(Jpeg, Half(jpeg)).Reason);

        var bad = (byte[])jpeg.Clone();
        for (int i = jpeg.Length / 2; i < jpeg.Length / 2 + 24; i++) bad[i] = 0x5A;
        Assert.Equal(DropReason.Corrupt, Run(Jpeg, bad).Reason);

        Assert.False(Run(Jpeg, CarveFixtures.Concat(new byte[] { 0xFF, 0xD8, 0xFF }, Noise(500))).Complete);
        Assert.Equal(DropReason.Unsupported, Run(Jpeg, CarveFixtures.ProgressiveJpeg()).Reason);
    }

    [Fact]
    public void Jpeg_with_an_embedded_thumbnail_is_one_object()
    {
        // An EXIF APP1 segment carrying a whole JPEG is skipped by length, so there is one object, not two.
        var thumb = CarveFixtures.Jpeg(16, seed: 5);
        var main = CarveFixtures.Jpeg(48);
        var app1Len = 2 + 6 + thumb.Length;
        var withThumb = CarveFixtures.Concat(main[..2], new byte[] { 0xFF, 0xE1, (byte)(app1Len >> 8), (byte)app1Len },
            "Exif\0\0"u8.ToArray(), thumb, main[2..]);
        var v = Run(Jpeg, withThumb);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(withThumb.Length, v.TotalBytes);
    }

    [Fact]
    public void Jpeg_bomb_dimensions_hit_the_pixel_cap()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        int sof = jpeg.AsSpan().IndexOf(new byte[] { 0xFF, 0xC0 }) + 1;
        BinaryPrimitives.WriteUInt16BigEndian(jpeg.AsSpan(sof + 4), 65535);
        BinaryPrimitives.WriteUInt16BigEndian(jpeg.AsSpan(sof + 6), 65535);
        Assert.Equal(DropReason.BombCap, Run(Jpeg, jpeg).Reason);
    }

    // ---- PNG ----------------------------------------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Png_valid_is_accepted_with_dimensions_and_alpha(bool alpha)
    {
        var png = CarveFixtures.Png(40, alpha);
        var v = Run(PngFull, CarveFixtures.Concat(png, Noise(64)), png.Length + 64);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(png.Length, v.TotalBytes);
        Assert.Equal((40, 40, alpha), (v.Width, v.Height, v.Alpha));
    }

    [Fact]
    public void Png_truncated_bad_crc_bad_deflate_and_magic_only_are_dropped()
    {
        var png = CarveFixtures.Png(40);
        Assert.Equal(DropReason.Truncated, Run(PngFull, Half(png)).Reason);

        var badCrc = (byte[])png.Clone();
        badCrc[png.Length / 2] ^= 0x10;
        Assert.Equal(DropReason.Corrupt, Run(PngFull, badCrc).Reason);

        // Every chunk CRC is right, but the IDAT is not a zlib stream: only the inflate check can see it.
        Assert.Equal(DropReason.Corrupt, Run(PngFull, CarveFixtures.PngWithBadDeflate()).Reason);

        Assert.False(Run(PngFull, CarveFixtures.Concat(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, Noise(200))).Complete);
    }

    [Fact]
    public void Png_bomb_dimensions_are_refused_without_inflating()
    {
        var sw = Stopwatch.StartNew();
        var v = Run(PngFull, CarveFixtures.HandPng(100_000, 100_000, new byte[] { 0x78, 0x9C, 0x03, 0x00, 0, 0, 0, 1 }));
        Assert.Equal(DropReason.BombCap, v.Reason);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void Png_interlaced_is_checked_against_the_adam7_size()
    {
        using var img = new SixLabors.ImageSharp.Image<SixLabors.ImageSharp.PixelFormats.Rgb24>(21, 13);
        var ms = new MemoryStream();
        img.SaveAsPng(ms, new SixLabors.ImageSharp.Formats.Png.PngEncoder { InterlaceMethod = SixLabors.ImageSharp.Formats.Png.PngInterlaceMode.Adam7 });
        var v = Run(PngFull, ms.ToArray());
        Assert.True(v.Complete, v.Note);
    }

    // ---- GIF ----------------------------------------------------------------------------------------

    [Fact]
    public void Gif_valid_truncated_corrupt_and_magic_only()
    {
        var gif = CarveFixtures.Gif(16);
        var v = Run(Gif, gif);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(gif.Length, v.TotalBytes);
        Assert.Equal("16 × 16", v.Detail);

        Assert.Equal(DropReason.Truncated, Run(Gif, Half(gif)).Reason);

        var bad = (byte[])gif.Clone();
        int gce = bad.AsSpan().IndexOf(new byte[] { 0x21, 0xF9, 0x04 });
        int desc = bad.AsSpan(gce).IndexOf(new byte[] { 0x00, 0x2C }) + gce + 2;
        bad[desc + 4] = 0xFF; bad[desc + 5] = 0xFF;   // frame width past the logical screen
        Assert.Equal(DropReason.Corrupt, Run(Gif, bad).Reason);

        Assert.False(Run(Gif, CarveFixtures.Concat("GIF89a"u8.ToArray(), Noise(300))).Complete);
    }

    // ---- BMP ----------------------------------------------------------------------------------------

    [Fact]
    public void Bmp_valid_truncated_corrupt_and_magic_only()
    {
        var bmp = CarveFixtures.Bmp(16);
        var surface = CarveFixtures.Concat(bmp, Noise(2000));
        var v = Run(Bmp, surface);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(bmp.Length, v.TotalBytes);
        Assert.Equal("16 × 16", v.Detail);

        Assert.Equal(DropReason.Truncated, Run(Bmp, Half(bmp)).Reason);

        var bad = (byte[])surface.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(bad.AsSpan(2), (uint)bmp.Length + 1000);
        Assert.Equal(DropReason.Corrupt, Run(Bmp, bad).Reason);

        Assert.False(Run(Bmp, CarveFixtures.Concat("BM"u8.ToArray(), Noise(300))).Complete);
    }

    // ---- PDF ----------------------------------------------------------------------------------------

    [Theory]
    [InlineData("", 0)]
    [InlineData("\n", 1)]
    [InlineData("\r", 1)]
    [InlineData("\r\n", 2)]
    [InlineData("\n\n", 1)]
    public void Pdf_includes_only_a_genuine_trailing_eol(string trailer, int extra)
    {
        var bare = CarveFixtures.Pdf("");
        var data = CarveFixtures.Concat(bare, System.Text.Encoding.ASCII.GetBytes(trailer), Noise(32));
        var v = Run(Pdf, data);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(bare.Length + extra, v.TotalBytes);
    }

    [Fact]
    public void Pdf_truncated_corrupt_and_magic_only()
    {
        var pdf = CarveFixtures.Pdf();
        Assert.Equal(DropReason.Truncated, Run(Pdf, Half(pdf)).Reason);

        var bad = System.Text.Encoding.ASCII.GetString(pdf).Replace("startxref\n", "startxref\n9").Select(c => (byte)c).ToArray();
        Assert.Equal(DropReason.Corrupt, Run(Pdf, bad).Reason);

        Assert.False(Run(Pdf, CarveFixtures.Concat("%PDF-1.4\n"u8.ToArray(), Noise(300))).Complete);
    }

    [Fact]
    public void Pdf_incremental_update_takes_the_last_eof()
    {
        var pdf = CarveFixtures.Pdf("\n", incremental: true);
        var v = Run(Pdf, CarveFixtures.Concat(pdf, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(pdf.Length, v.TotalBytes);
    }

    [Fact]
    public void Pdf_later_unrelated_eof_does_not_extend_the_carve()
    {
        var pdf = CarveFixtures.Pdf();
        var stray = System.Text.Encoding.ASCII.GetBytes("7 0 obj\nnot ours\nendobj\nstartxref\n999999\n%%EOF\n");
        var v = Run(Pdf, CarveFixtures.Concat(pdf, stray, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(pdf.Length, v.TotalBytes);
    }

    // ---- ZIP / OOXML --------------------------------------------------------------------------------

    [Fact]
    public void Zip_docx_is_accepted_and_named_docx()
    {
        var docx = CarveFixtures.Docx();
        var v = Run(Zip, CarveFixtures.Concat(docx, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(docx.Length, v.TotalBytes);
        Assert.Equal("docx", v.Extension);
        Assert.Contains("Word document, 2 entries", v.Detail);
    }

    [Fact]
    public void Zip_truncated_corrupt_and_magic_only()
    {
        var zip = CarveFixtures.Zip(new[] { ("a.txt", System.Text.Encoding.ASCII.GetBytes("hello hello hello hello hello")) }, stored: true);
        Assert.Equal("zip", Run(Zip, zip).Extension);
        Assert.Equal(DropReason.Truncated, Run(Zip, Half(zip)).Reason);

        var bad = (byte[])zip.Clone();
        bad[bad.AsSpan().IndexOf("hello"u8)] ^= 0x01;
        Assert.Equal(DropReason.Corrupt, Run(Zip, bad).Reason);

        Assert.False(Run(Zip, CarveFixtures.Concat(new byte[] { 0x50, 0x4B, 3, 4 }, Noise(400))).Complete);
    }

    [Fact]
    public void Zip_bomb_ratio_is_refused_quickly()
    {
        var zeros = new byte[150 << 20];
        var zip = CarveFixtures.Zip(new[] { ("z.bin", zeros) });
        var sw = Stopwatch.StartNew();
        var v = Run(Zip, zip);
        Assert.Equal(DropReason.BombCap, v.Reason);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
    }

    // ---- GZIP ---------------------------------------------------------------------------------------

    [Fact]
    public void Gzip_valid_carries_name_date_and_contents()
    {
        var gz = CarveFixtures.Gzip(System.Text.Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("log line\n", 200))), "app.log", 1_700_000_000);
        var v = Run(Gzip, CarveFixtures.Concat(gz, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(gz.Length, v.TotalBytes);
        Assert.Equal("app.log", v.OriginalName);
        Assert.Equal(DateTime.UnixEpoch.AddSeconds(1_700_000_000), v.ModifiedUtc);
        Assert.Equal("text", v.Detail);
    }

    [Fact]
    public void Gzip_truncated_corrupt_and_magic_only()
    {
        var gz = CarveFixtures.Gzip(Enumerable.Range(0, 5000).Select(i => (byte)(i * 31)).ToArray());
        Assert.Equal(DropReason.Truncated, Run(Gzip, Half(gz)).Reason);

        var bad = (byte[])gz.Clone();
        bad[^6] ^= 0xFF;   // CRC-32 in the trailer
        Assert.Equal(DropReason.Corrupt, Run(Gzip, bad).Reason);

        Assert.False(Run(Gzip, CarveFixtures.Concat(new byte[] { 0x1F, 0x8B, 0x08 }, Noise(500))).Complete);
    }

    [Fact]
    public void Gzip_bomb_is_capped_quickly()
    {
        var ms = new MemoryStream();
        using (var g = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            var chunk = new byte[1 << 20];
            for (int i = 0; i < 300; i++) g.Write(chunk);
        }
        var sw = Stopwatch.StartNew();
        var v = Run(Gzip, ms.ToArray());
        Assert.Equal(DropReason.BombCap, v.Reason);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}"); // ~1 s alone; generous for full-suite parallel load
    }

    // ---- SQLite -------------------------------------------------------------------------------------

    [Fact]
    public void Sqlite_valid_truncated_corrupt_and_magic_only()
    {
        var db = CarveFixtures.Sqlite();
        var v = Run(Sqlite, CarveFixtures.Concat(db, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(db.Length, v.TotalBytes);
        Assert.Contains("pages", v.Detail);

        Assert.Equal(DropReason.Truncated, Run(Sqlite, Half(db)).Reason);

        var bad = (byte[])db.Clone();
        int ps = BinaryPrimitives.ReadUInt16BigEndian(db.AsSpan(16));
        bad[2 * ps] = 0x33;                      // an impossible b-tree page type
        Assert.Equal(DropReason.Corrupt, Run(Sqlite, bad).Reason);

        Assert.False(Run(Sqlite, CarveFixtures.Concat("SQLite format 3\0"u8.ToArray(), Noise(200))).Complete);
    }

    // ---- 7z -----------------------------------------------------------------------------------------

    [Fact]
    public void SevenZip_valid_truncated_corrupt_and_magic_only()
    {
        var z = CarveFixtures.SevenZip();
        var v = Run(SevenZip, CarveFixtures.Concat(z, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(z.Length, v.TotalBytes);

        Assert.Equal(DropReason.Truncated, Run(SevenZip, z[..40]).Reason);

        var bad = (byte[])z.Clone();
        bad[40] ^= 0x01;                          // inside the next header: NextHeaderCRC
        Assert.Equal(DropReason.Corrupt, Run(SevenZip, bad).Reason);

        Assert.False(Run(SevenZip, CarveFixtures.Concat(new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, Noise(100))).Complete);
    }

    // ---- WAV ----------------------------------------------------------------------------------------

    [Fact]
    public void Wav_valid_truncated_corrupt_and_magic_only()
    {
        var wav = CarveFixtures.Wav(16000);
        var v = Run(Wav, CarveFixtures.Concat(wav, Noise(64)));
        Assert.True(v.Complete, v.Note);
        Assert.Equal(wav.Length, v.TotalBytes);
        Assert.Equal("8,000 Hz, 1 ch, 0 m 1 s", v.Detail);

        Assert.Equal(DropReason.Truncated, Run(Wav, Half(wav)).Reason);

        var bad = (byte[])wav.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(bad.AsSpan(40), 16100);   // data chunk overruns the RIFF size
        Assert.Equal(DropReason.Corrupt, Run(Wav, bad).Reason);

        Assert.False(Run(Wav, CarveFixtures.Concat("RIFF"u8.ToArray(), Noise(200))).Complete);
    }

    [Fact]
    public void Pdf_eof_flood_finishes_fast_and_discloses_the_candidate_cap()
    {
        // 4 MiB of back-to-back %%EOF used to cost a full-buffer scan per marker (quadratic).
        var flood = new byte[4 << 20];
        for (int i = 0; i + 5 <= flood.Length; i += 5) "%%EOF"u8.CopyTo(flood.AsSpan(i));
        var data = CarveFixtures.Concat("%PDF-1.4\n"u8.ToArray(), flood);
        var sw = Stopwatch.StartNew();
        var v = Run(Pdf, data);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}"); // ~1 s alone; generous for full-suite parallel load
        Assert.False(v.Complete);
        Assert.Contains("4,096", v.Note);
    }

    [Fact]
    public void Jpeg_height_zero_is_unsupported_not_a_bomb()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        int sof = jpeg.AsSpan().IndexOf(new byte[] { 0xFF, 0xC0 }) + 1;
        BinaryPrimitives.WriteUInt16BigEndian(jpeg.AsSpan(sof + 4), 0);
        var v = Run(Jpeg, jpeg);
        Assert.Equal(DropReason.Unsupported, v.Reason);
        Assert.Contains("DNL", v.Note);
    }

    [Fact]
    public void Zip_with_overlapping_central_directory_entries_is_corrupt_not_inflated_repeatedly()
    {
        var zip = CarveFixtures.Zip(new[] { ("a.bin", new byte[4000]) });
        int eocd = zip.AsSpan().LastIndexOf(new byte[] { 0x50, 0x4B, 5, 6 });
        uint cdOff = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(eocd + 16)), cdSize = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(eocd + 12));
        var cd = zip[(int)cdOff..(int)(cdOff + cdSize)];
        var tail = zip[eocd..];
        BinaryPrimitives.WriteUInt16LittleEndian(tail.AsSpan(8), 2); BinaryPrimitives.WriteUInt16LittleEndian(tail.AsSpan(10), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(tail.AsSpan(12), cdSize * 2);
        var doubled = CarveFixtures.Concat(zip[..(int)cdOff], cd, cd, tail);

        var v = Run(Zip, doubled);
        Assert.Equal(DropReason.Corrupt, v.Reason);
        Assert.Contains("overlap", v.Note);
    }

    [Fact]
    public void Zip_magic_with_no_following_record_is_rejected_before_any_eocd_search()
    {
        // Sized first entry (no data descriptor) whose next four bytes are not a zip record.
        var lh = new byte[30]; new byte[] { 0x50, 0x4B, 3, 4 }.CopyTo(lh, 0);
        var v = Run(Zip, CarveFixtures.Concat(lh, Noise(600)));
        Assert.Equal(DropReason.NotThisFormat, v.Reason);
        Assert.Contains("not followed by a zip record", v.Note);
    }

    [Fact]
    public void SevenZip_next_header_must_start_with_a_header_id_before_any_crc_work()
    {
        var sz = CarveFixtures.SevenZip();
        sz[32] = 0x7F;
        var v = Run(SevenZip, sz);
        Assert.Equal(DropReason.Corrupt, v.Reason);
        Assert.Contains("header id", v.Note);
    }

    [Fact]
    public void Png_rows_are_streamed_not_allocated_per_candidate()
    {
        // 10M px wide RGB: one row is ~30 MB, which the old validator allocated per candidate.
        var zeros = new byte[30_000_001];
        var z = new MemoryStream();
        using (var zs = new System.IO.Compression.ZLibStream(z, System.IO.Compression.CompressionLevel.SmallestSize, leaveOpen: true)) zs.Write(zeros);
        var png = CarveFixtures.HandPng(10_000_000, 1, z.ToArray());

        long before = GC.GetAllocatedBytesForCurrentThread();
        var v = Run(PngFull, png);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(v.Complete, v.Note);
        Assert.True(allocated < 8_000_000, $"allocated {allocated:N0} bytes");
    }

    [Fact]
    public void A_validator_that_runs_out_of_memory_drops_that_candidate_and_the_scan_continues()
    {
        int calls = 0;
        var sig = new SignatureCarver.CarveSignature("Boom", "bin", new byte[] { 0xAB, 0xCD }, 1000,
            (s, off, budget) => ++calls == 1 ? throw new OutOfMemoryException() : FormatStructure.Verdict.Ok(16, "ok"));
        var data = CarveFixtures.Concat(new byte[] { 0xAB, 0xCD }, new byte[510], new byte[] { 0xAB, 0xCD }, new byte[510]);
        var stats = new SignatureCarver.CarveStats();

        var hits = SignatureCarver.Carve(data, new[] { sig }, 10, 1 << 20, stats: stats).ToList();

        Assert.Single(hits);
        Assert.Equal(512, hits[0].Offset);
        Assert.Equal(1, stats.ValidatorFailures);
    }

    [Fact]
    public void The_validator_read_budget_stops_the_engine_and_is_recorded()
    {
        var data = CarveFixtures.Concat(Enumerable.Range(1, 6).Select(i => CarveFixtures.Concat(CarveFixtures.Jpeg(120, i), CarveFixtures.PadTo(CarveFixtures.Jpeg(120, i).Length, 512))).ToArray());
        var stats = new SignatureCarver.CarveStats { ValidatorBudgetBytes = 3_000 };

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, 1 << 30, stats: stats).ToList();

        Assert.True(stats.StoppedOnBudget);
        Assert.True(hits.Count < 6);
    }
}
