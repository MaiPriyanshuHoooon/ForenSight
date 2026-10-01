using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Cluster-stride carving engine (Gateway #12; docs/PLAN-CARVING-PRECISION.md §4.1 rule 2). Headers are probed
/// only at stride boundaries and accepted only when the format validator passes, so these tests plant real
/// fixtures on (and off) boundaries and assert what is, and is not, found. Window-edge tests use a byte stride
/// as a test seam: the module never ships one.
/// </summary>
public sealed class SignatureCarverTests
{
    private const int Cluster = 4096;

    private static List<SignatureCarver.CarveHit> Carve(byte[] data, int maxFiles = 100, long maxBytes = long.MaxValue,
        int window = SignatureCarver.DefaultWindowBytes, long stride = 512, SignatureCarver.CarveStats? stats = null)
        => SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), maxFiles, maxBytes, window, strideBytes: stride, stats: stats).ToList();

    // ---- alignment -----------------------------------------------------------------------------------

    [Fact]
    public void A_valid_jpeg_off_the_cluster_boundary_is_not_found_and_on_it_is()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        var off = CarveFixtures.Concat(CarveFixtures.Noise(Cluster + 17), jpeg, CarveFixtures.Noise(Cluster * 2));
        Assert.Empty(Carve(off, stride: Cluster));

        var on = CarveFixtures.Concat(CarveFixtures.Noise(Cluster), jpeg, CarveFixtures.Noise(Cluster * 2));
        var hit = Assert.Single(Carve(on, stride: Cluster));
        Assert.Equal(Cluster, hit.Offset);
        Assert.Equal(jpeg.Length, hit.Length);
        Assert.Equal((48, 48), (hit.Verdict.Width, hit.Verdict.Height));
    }

    [Fact]
    public void With_no_map_a_512_byte_stride_finds_a_file_at_a_sector_multiple_and_not_one_byte_off()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        Assert.Equal(1024, Assert.Single(Carve(CarveFixtures.Concat(CarveFixtures.Noise(1024), jpeg, CarveFixtures.Noise(600)))).Offset);
        Assert.Empty(Carve(CarveFixtures.Concat(CarveFixtures.Noise(1025), jpeg, CarveFixtures.Noise(600))));
    }

    [Fact]
    public void An_extent_whose_length_is_not_a_cluster_multiple_falls_back_to_sector_steps()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        var data = CarveFixtures.Concat(CarveFixtures.Noise(512), jpeg, CarveFixtures.Noise(Cluster * 4));
        var sigs = SignatureCarver.DefaultSignatures();

        var clusterExtent = new[] { (0L, (long)Cluster * 4) };
        Assert.Empty(SignatureCarver.Carve(new MemoryStream(data), clusterExtent, sigs, 10, long.MaxValue, strideBytes: Cluster));

        var oddExtent = new[] { (0L, (long)Cluster * 4 + 512) };
        var hit = Assert.Single(SignatureCarver.Carve(new MemoryStream(data), oddExtent, sigs, 10, long.MaxValue, strideBytes: Cluster));
        Assert.Equal(512, hit.Offset);
    }

    [Fact]
    public void Scanning_resumes_past_a_kept_object_and_a_jpeg_stored_inside_a_zip_is_not_carved_separately()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        // A stored entry whose data begins exactly on a sector boundary, so the stride WOULD probe it.
        var name = new string('n', 512 - 30);
        var zip = CarveFixtures.Zip(new[] { (name, jpeg) }, stored: true);
        Assert.Equal(0xFF, zip[512]);
        var data = CarveFixtures.Concat(zip, CarveFixtures.PadTo(zip.Length, 512), CarveFixtures.Noise(1024));

        var hits = Carve(data);
        var hit = Assert.Single(hits);
        Assert.Equal("ZIP/OOXML archive", hit.Signature.Name);
    }

    [Fact]
    public void Two_adjacent_objects_on_boundaries_are_both_found_without_overlap()
    {
        var png = CarveFixtures.Png(24);
        var jpeg = CarveFixtures.Jpeg(24);
        var data = CarveFixtures.Concat(png, CarveFixtures.PadTo(png.Length, 512), jpeg, CarveFixtures.Noise(512));
        var hits = Carve(data);
        Assert.Equal(new[] { "png", "jpg" }, hits.Select(h => h.Signature.Extension));
        Assert.Equal(0, hits[0].Offset);
        Assert.Equal((png.Length + 511) / 512 * 512, hits[1].Offset);
    }

    // ---- stats ---------------------------------------------------------------------------------------

    [Fact]
    public void Stats_count_found_validated_and_dropped_per_format_and_sample_the_surface()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        var fake = CarveFixtures.Concat(new byte[] { 0xFF, 0xD8, 0xFF }, CarveFixtures.Noise(500));
        var data = CarveFixtures.Concat(jpeg, CarveFixtures.PadTo(jpeg.Length, 512), fake, CarveFixtures.PadTo(fake.Length, 512),
            new byte[4096], CarveFixtures.Noise(512));
        var stats = new SignatureCarver.CarveStats();
        Carve(data, stats: stats);

        var f = stats.Formats["JPEG image"];
        Assert.Equal((2, 1, 1), (f.Found, f.Validated, f.Dropped));
        Assert.Equal(1, f.Drops[FormatStructure.DropReason.Truncated]);
        Assert.True(stats.TotalBlocks > 0 && stats.ZeroBlocks > 0 && stats.BytesSwept > 0);
    }

    // ---- caps ----------------------------------------------------------------------------------------

    [Fact]
    public void MaxFiles_cap_bounds_the_run()
    {
        var jpeg = CarveFixtures.Jpeg(24);
        var parts = Enumerable.Range(0, 3).SelectMany(_ => new[] { jpeg, CarveFixtures.PadTo(jpeg.Length, 512) }).ToArray();
        Assert.Equal(2, Carve(CarveFixtures.Concat(parts), maxFiles: 2).Count);
    }

    [Fact]
    public void A_written_body_is_billed_to_the_byte_budget_and_the_budget_ends_the_scan()
    {
        var jpeg = CarveFixtures.Jpeg(24);
        var parts = Enumerable.Range(0, 4).SelectMany(_ => new[] { jpeg, CarveFixtures.PadTo(jpeg.Length, 512) }).ToArray();
        Assert.Equal(2, Carve(CarveFixtures.Concat(parts), maxBytes: jpeg.Length * 2).Count);
    }

    [Fact]
    public void Caps_apply_across_the_whole_extent_list_not_per_extent()
    {
        var jpeg = CarveFixtures.Jpeg(24);
        long cl = (jpeg.Length + 511) / 512 * 512;
        var data = CarveFixtures.Concat(Enumerable.Range(0, 4).SelectMany(_ => new[] { jpeg, CarveFixtures.PadTo(jpeg.Length, 512) }).ToArray());
        var extents = Enumerable.Range(0, 4).Select(i => (i * cl, cl)).ToArray();
        var hits = SignatureCarver.Carve(new MemoryStream(data), extents, SignatureCarver.DefaultSignatures(), 2, long.MaxValue).ToList();
        Assert.Equal(2, hits.Count);
    }

    // ---- extents -------------------------------------------------------------------------------------

    [Fact]
    public void Extent_scoped_carve_ignores_everything_outside_and_never_reads_past_the_extent_end()
    {
        var jpeg = CarveFixtures.Jpeg(32);
        long pad = (jpeg.Length + 511) / 512 * 512;
        var data = CarveFixtures.Concat(jpeg, CarveFixtures.PadTo(jpeg.Length, 512), CarveFixtures.Noise(512), jpeg, CarveFixtures.PadTo(jpeg.Length, 512));
        var second = pad + 512;

        var hit = Assert.Single(SignatureCarver.Carve(new MemoryStream(data), new[] { (second, pad) },
            SignatureCarver.DefaultSignatures(), 100, long.MaxValue));
        Assert.Equal(second, hit.Offset);

        // The extent ends before the object does: no hit, and no carve out of the allocated data after it.
        Assert.Empty(SignatureCarver.Carve(new MemoryStream(data), new[] { (second, (long)jpeg.Length / 2 / 512 * 512) },
            SignatureCarver.DefaultSignatures(), 100, long.MaxValue));
    }

    // ---- streaming / window boundary (byte stride is a test seam) -------------------------------------

    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(7)]
    [InlineData(8)] [InlineData(100)] [InlineData(204)] [InlineData(205)] [InlineData(512)]
    public void Carves_whole_object_when_its_header_lands_N_bytes_before_a_window_boundary(int bytesBeforeBoundary)
    {
        const int window = 1024;
        var jpeg = CarveFixtures.Jpeg(24);
        int start = window - bytesBeforeBoundary;
        var data = CarveFixtures.Concat(CarveFixtures.Noise(start), jpeg, CarveFixtures.Noise(window));

        var hit = Assert.Single(Carve(data, window: window, stride: 1));
        Assert.Equal(start, hit.Offset);
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    [Fact]
    public void Carves_an_object_whose_body_outruns_the_window()
    {
        var jpeg = CarveFixtures.Jpeg(96);
        Assert.True(jpeg.Length > 4096);
        var data = CarveFixtures.Concat(CarveFixtures.Noise(512), jpeg, CarveFixtures.Noise(512));
        var hit = Assert.Single(Carve(data, window: 1024));
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    [Fact]
    public void Unknown_surface_length_streams_until_eof_instead_of_scanning_nothing()
    {
        var jpeg = CarveFixtures.Jpeg(32);
        var data = CarveFixtures.Concat(CarveFixtures.Noise(512), jpeg, CarveFixtures.Noise(512));
        var hit = Assert.Single(SignatureCarver.Carve(new MemoryStream(data), 0, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, windowBytes: 1024));
        Assert.Equal(jpeg, data.AsSpan((int)hit.Offset, hit.Length).ToArray());
    }

    // ---- format behaviour through the engine ---------------------------------------------------------

    [Fact]
    public void Zip_carve_includes_the_whole_eocd_record_and_reopens()
    {
        var real = CarveFixtures.Zip(new[] { ("plan.txt", System.Text.Encoding.ASCII.GetBytes("meet at the docks 0300")) });
        var data = CarveFixtures.Concat(CarveFixtures.Noise(512), real, CarveFixtures.Noise(512));
        var hit = Assert.Single(Carve(data));
        Assert.Equal(real.Length, hit.Length);
        using var reopened = new System.IO.Compression.ZipArchive(new MemoryStream(data.AsSpan((int)hit.Offset, hit.Length).ToArray()));
        Assert.Equal("plan.txt", Assert.Single(reopened.Entries).FullName);
    }

    [Fact]
    public void Pdf_carve_uses_the_last_eof_of_an_incremental_save()
    {
        var pdf = CarveFixtures.Pdf("\n", incremental: true);
        var hit = Assert.Single(Carve(CarveFixtures.Concat(pdf, CarveFixtures.Noise(512))));
        Assert.Equal(pdf.Length, hit.Length);
    }

    [Fact]
    public void Dropped_formats_progressive_jpeg_tiff_and_rar_are_never_carved()
    {
        var tiff = CarveFixtures.Concat(new byte[] { 0x49, 0x49, 0x2A, 0x00 }, CarveFixtures.Noise(200));
        var rar = CarveFixtures.Concat(new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07 }, CarveFixtures.Noise(200));
        var data = CarveFixtures.Concat(CarveFixtures.ProgressiveJpeg(32), CarveFixtures.Noise(512), tiff, CarveFixtures.Noise(512), rar, CarveFixtures.Noise(512));
        Assert.Empty(Carve(data));
    }

    [Fact]
    public void Every_default_signature_has_a_structure_validator()
        => Assert.All(SignatureCarver.DefaultSignatures(), s => Assert.NotNull(s.Structure));

    // ---- raw-device alignment ------------------------------------------------------------------------

    [Fact]
    public void Aligned_device_stream_serves_unaligned_reads_a_raw_device_would_refuse()
    {
        var surface = CarveFixtures.Noise(8192);
        var s = AlignedDeviceStream.TryWrap(new BlockAlignedOnlyStream(surface, 512));
        Assert.NotNull(s);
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

    /// <summary>Stands in for a raw character device: reads off a block boundary throw, as /dev/rdiskN does.</summary>
    private sealed class BlockAlignedOnlyStream : MemoryStream
    {
        private readonly int _block;
        public BlockAlignedOnlyStream(byte[] data, int block) : base(data, false) { _block = block; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Position % _block != 0 || count % _block != 0) throw new IOException("Invalid argument");
            return base.Read(buffer, offset, count);
        }
    }
}
