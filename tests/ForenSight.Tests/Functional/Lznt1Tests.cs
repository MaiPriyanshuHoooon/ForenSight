using System.Text;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// LZNT1 vectors hand-encoded from the format definition, byte by byte, so a decoder that merely
/// "looks like it works" fails here. CLAUDE.md's Gateway #22 lesson is the reason these are built by
/// hand rather than captured from the implementation: a compression parser derived from a plausible
/// reading of the literature decoded nothing while looking like an empty result.
/// </summary>
public sealed class Lznt1Tests
{
    [Fact]
    public void Uncompressed_chunk_is_copied_verbatim()
    {
        // header 0x3004 = signature 0b011, bit15 clear (stored), body length 4+1 = 5.
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O' };
        var outBytes = Lznt1.Decompress(input, 5);
        Assert.Equal("HELLO", Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void Compressed_chunk_resolves_an_overlapping_back_reference()
    {
        // Body: flag byte 0x08 = items 0,1,2 literal and item 3 a back-reference.
        //   'A','B','C' literals, then token for length 6 / displacement 3.
        //   At the token, 3 bytes are out, so position = 2 (< 0x10) => lengthMask 0xFFF, shift 12.
        //   length 6      => (token & 0xFFF) = 3
        //   displacement 3 => (token >> 12)  = 2      => token = 0x2003, little-endian 03 20.
        // Header 0xB005 = signature 0b011 | bit15 set (compressed), body length 5+1 = 6.
        var input = new byte[] { 0x05, 0xB0, 0x08, (byte)'A', (byte)'B', (byte)'C', 0x03, 0x20 };

        // The copy source and destination OVERLAP: only a byte-at-a-time copy yields ABCABCABC.
        var outBytes = Lznt1.Decompress(input, 9);
        Assert.Equal("ABCABCABC", Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void A_run_of_one_repeated_byte_uses_displacement_one()
    {
        // 'X' literal, then length 10 / displacement 1 — the pathological overlap a block copy breaks.
        // length 10 => (token & 0xFFF) = 7 ; displacement 1 => (token >> 12) = 0 => token = 0x0007.
        var input = new byte[] { 0x03, 0xB0, 0x02, (byte)'X', 0x07, 0x00 };
        var outBytes = Lznt1.Decompress(input, 11);
        Assert.Equal(new string('X', 11), Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void A_short_stream_is_zero_padded_to_the_compression_unit_length()
    {
        // NTFS stores only what it needs; the unit's tail is implicitly zeros.
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O' };
        var outBytes = Lznt1.Decompress(input, 16);
        Assert.Equal(16, outBytes!.Length);
        Assert.Equal("HELLO", Encoding.ASCII.GetString(outBytes, 0, 5));
        Assert.All(outBytes.Skip(5), b => Assert.Equal(0, b));
    }

    [Fact]
    public void A_zero_header_ends_the_stream()
    {
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O', 0x00, 0x00,
                                 0xFF, 0xFF, 0xFF }; // trailing garbage after the terminator is ignored
        Assert.Equal("HELLO", Encoding.ASCII.GetString(Lznt1.Decompress(input, 5)!));
    }

    [Theory]
    // A header claiming more body than exists, and a back-reference pointing before the output start,
    // must both be refused outright — a partial buffer would be silently wrong bytes, which is the
    // exact failure the raw reader's Compressed refusal existed to prevent.
    [InlineData(new byte[] { 0xFF, 0xBF, 0x00 })]                       // body length 4096, 1 byte present
    [InlineData(new byte[] { 0x02, 0xB0, 0x01, 0xFF, 0xFF })]           // back-reference with nothing decoded yet
    public void Malformed_input_returns_null_rather_than_partial_bytes(byte[] input) =>
        Assert.Null(Lznt1.Decompress(input, 4096));
}

/// <summary>
/// The compression-unit PLAN — the half of the compressed-$DATA route that LZNT1 vectors cannot
/// cover. Every silent-wrongness mode lives here: reading a hole as data, decoding a stored unit as
/// compressed, or decoding at all when the assumed 16-cluster window does not describe the file.
/// </summary>
public sealed class CompressionUnitPlanTests
{
    private const int Cluster = 4096;
    private const int Unit = 16 * Cluster;

    [Fact]
    public void Compressed_stored_and_hole_units_are_told_apart_by_their_allocated_prefix()
    {
        // 12 allocated + 4 hole (compressed), 16 allocated (stored verbatim), 16 hole — 3 units.
        var runs = new List<(long, long)> { (12, 100), (4, -1), (16, 200), (16, -1) };

        var plan = WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: 3L * Unit);

        Assert.Equal(3, plan!.Count);
        Assert.Equal(new WindowsRawVolumeReader.CompressionUnit(0, 12 * Cluster, Unit, Stored: false), plan[0]);
        Assert.Equal(new WindowsRawVolumeReader.CompressionUnit(Unit, Unit, Unit, Stored: true), plan[1]);
        Assert.Equal(new WindowsRawVolumeReader.CompressionUnit(2L * Unit, 0, Unit, Stored: false), plan[2]);
    }

    [Fact]
    public void Final_unit_plaintext_is_clipped_to_the_files_real_size()
    {
        var runs = new List<(long, long)> { (2, 100), (14, -1) };

        var plan = WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: 5000);

        Assert.Equal(5000, Assert.Single(plan!).PlainBytes);
    }

    [Fact]
    public void A_one_cluster_tail_unit_is_compressed_even_though_it_saves_nothing()
    {
        // 69,632 bytes = 16 clusters + a 1-cluster tail padded to the unit boundary with holes. NTFS
        // writes the COMPRESSED form whenever it fits in fewer than the unit's 16 clusters, so a tail
        // that saves nothing is still LZNT1. Real-host bytes (2026-09-02): that cluster starts 0x36
        // 0xB5 — a chunk header — and reading it as plaintext puts the header into the artifact.
        var runs = new List<(long, long)> { (16, 100), (1, 200), (15, -1) };

        var plan = WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: 69632);

        Assert.Equal(new WindowsRawVolumeReader.CompressionUnit(Unit, Cluster, Cluster, Stored: false), plan![1]);
    }

    [Fact]
    public void Units_beyond_the_initialized_size_are_not_planned_at_all()
    {
        // Allocated but never written: the OS reads zeros there, and those clusters still hold the
        // previous file's data. Decoding them would splice unrelated evidence into this artifact.
        var runs = new List<(long, long)> { (16, 100), (16, 200) };

        var plan = WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: 2 * Unit, initializedSize: Unit);

        Assert.Equal(0, Assert.Single(plan!).Offset);
    }

    [Fact]
    public void An_allocated_cluster_after_a_hole_inside_a_unit_is_refused()
    {
        // Not a shape a 16-cluster unit can produce — so the assumed window is wrong for this file
        // and decoding it would silently misalign every unit after it.
        var runs = new List<(long, long)> { (4, 100), (4, -1), (8, 200) };

        Assert.Null(WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: Unit));
    }

    [Fact]
    public void Runs_that_do_not_cover_the_declared_size_are_refused()
    {
        var runs = new List<(long, long)> { (16, 100) };

        Assert.Null(WindowsRawVolumeReader.PlanCompressionUnits(runs, Cluster, actualSize: Unit + 1));
    }

    [Fact]
    public void Compression_is_refused_on_a_volume_whose_clusters_exceed_4KiB()
    {
        // NTFS never enables compression there, so the unit geometry would be a pure guess.
        var runs = new List<(long, long)> { (16, 100) };

        Assert.Null(WindowsRawVolumeReader.PlanCompressionUnits(runs, clusterSize: 8192, actualSize: 8192));
    }
}
