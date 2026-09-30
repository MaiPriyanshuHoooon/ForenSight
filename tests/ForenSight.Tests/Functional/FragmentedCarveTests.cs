using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Bifragment reassembly (Gateway #12 "fragmentation-aware carve"). The risk here is not missing a file —
/// it is EMITTING one that never existed. A carver that stitches fragments on a "looks plausible" basis
/// hands an investigator a file assembled by the tool and labelled recovered evidence, which is worse
/// than recovering nothing.
///
/// So the tests below are weighted towards refusal: most of them assert that a reassembly is NOT
/// produced. The rule they pin is that a join is only ever emitted when the format's own checksum
/// verifies it, and that a format without such a checksum is never stitched at all.
/// </summary>
public sealed class FragmentedCarveTests
{
    private static readonly SignatureCarver.ReassemblyOptions Opts = new(
        ClusterSize: 512, MaxGapBytes: 1 << 20, MaxAttempts: 50_000, MaxAssembledBytes: 8 << 20);

    /// <summary>Split <paramref name="file"/> across a gap so no contiguous copy exists anywhere.</summary>
    private static byte[] Fragment(byte[] file, int firstLength, int gapBytes, int leadIn)
    {
        var surface = CarveFixtures.Concat(
            CarveFixtures.Noise(leadIn),
            file[..firstLength],
            CarveFixtures.Noise(gapBytes),
            file[firstLength..],
            CarveFixtures.Noise(600));
        Assert.Equal(-1, IndexOf(surface, file)); // the whole point: only reassembly can recover it
        return surface;
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
        => haystack.AsSpan().IndexOf(needle);

    [Fact]
    public void Reassembles_a_split_png_and_the_bytes_are_identical_to_the_original()
    {
        var png = CarveFixtures.Png(48);
        var surface = Fragment(png, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        var hit = Assert.Single(SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts));

        Assert.True(hit.IsReassembled);
        Assert.Equal(2, hit.Fragments!.Count);
        Assert.Equal(png.Length, hit.Length);

        // Rebuild from the reported ranges — the fact's fragment_offsets must be independently usable.
        var rebuilt = hit.Fragments
            .SelectMany(f => surface.Skip((int)f.Offset).Take((int)f.Length))
            .ToArray();
        Assert.Equal(png, rebuilt);
    }

    [Fact]
    public void A_contiguous_png_is_never_reported_as_reassembled()
    {
        var png = CarveFixtures.Png(40);
        var surface = CarveFixtures.Concat(CarveFixtures.Noise(512), png, CarveFixtures.Noise(256));

        var hit = Assert.Single(SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts));

        Assert.False(hit.IsReassembled);
        Assert.Null(hit.Fragments);
    }

    [Fact]
    public void A_file_sitting_in_the_gap_between_two_fragments_is_still_found()
    {
        // REGRESSION (self-review): the scan used to resume past the LAST fragment after a reassembly.
        // Fragment 2 can be far downstream — 22 MB away on the real FAT32 host image — and the space
        // between the fragments is ordinary unallocated data that may hold other deleted files. Jumping
        // to the end of fragment 2 skipped all of it silently: no error, no warning, just fewer results.
        var png = CarveFixtures.Png(48);
        var buried = CarveFixtures.Jpeg(24);

        var surface = CarveFixtures.Concat(
            CarveFixtures.Noise(512),
            png[..1024],                    // fragment 1
            CarveFixtures.Noise(512),
            buried,                         // a whole separate file, living in the gap
            CarveFixtures.PadTo(buried.Length, 512),
            CarveFixtures.Noise(512),
            png[1024..],                    // fragment 2
            CarveFixtures.Noise(600));

        var hits = SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts).ToList();

        Assert.Contains(hits, h => h.Signature.Extension == "png" && h.IsReassembled);
        var jpg = Assert.Single(hits, h => h.Signature.Extension == "jpg");
        Assert.Equal(buried, surface.AsSpan((int)jpg.Offset, jpg.Length).ToArray());
    }

    // ---- refusals ----------------------------------------------------------------------------------

    [Fact]
    public void A_corrupted_second_fragment_is_REFUSED_not_emitted_as_a_recovered_file()
    {
        // Everything is in place for a reassembly — header, a plausible split, and a real IEND at the end
        // — except that one byte of the payload is wrong. The CRC-32 is the only thing that can notice.
        // If this test ever fails, the carver is fabricating evidence.
        var png = CarveFixtures.Png(48);
        var surface = Fragment(png, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        int secondFragmentStart = 512 + 1024 + 2048;
        surface[secondFragmentStart + 100] ^= 0xFF; // a single flipped byte, deep in the IDAT payload

        Assert.Empty(SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts));
    }

    [Fact]
    public void A_split_jpeg_is_never_stitched_because_a_marker_chain_cannot_confirm_the_join()
    {
        // JPEG carries no checksum over its payload, so a reassembly could only ever be a guess that
        // happens to parse. The engine must decline rather than produce a plausible-looking image.
        var jpeg = CarveFixtures.Jpeg(96);
        var surface = Fragment(jpeg, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        var hits = SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts).ToList();

        Assert.DoesNotContain(hits, h => h.IsReassembled);
        Assert.False(SignatureCarver.DefaultSignatures()
            .Single(s => s.Extension == "jpg").CanConfirmReassembly);
    }

    [Fact]
    public void Reassembly_is_not_attempted_at_all_unless_the_caller_supplies_options()
    {
        // Reassembly is a deliberate, bounded extra pass — never something a plain carve wanders into.
        var png = CarveFixtures.Png(48);
        var surface = Fragment(png, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        Assert.Empty(SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: null));
    }

    [Fact]
    public void The_attempt_budget_bounds_a_surface_engineered_to_be_expensive()
    {
        // Many PNG headers that go nowhere, so every one drives a full reassembly search. The cap is what
        // stops a crafted image from stalling a scan indefinitely.
        var parts = new List<byte[]>();
        for (int i = 0; i < 40; i++)
        {
            parts.Add(CarveFixtures.Png(16)[..60]); // header + a truncated chunk chain, never completed
            parts.Add(CarveFixtures.Noise(452));
        }
        var surface = CarveFixtures.Concat(parts.ToArray());

        var tight = Opts with { MaxAttempts = 100 };
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var hits = SignatureCarver.Carve(surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue,
            reassembly: tight).ToList();
        sw.Stop();

        Assert.DoesNotContain(hits, h => h.IsReassembled);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"bounded search took {sw.Elapsed}");
    }

    // ---- structure walkers -------------------------------------------------------------------------

    [Fact]
    public void Png_skeleton_reports_the_declared_total_when_the_bytes_stop_matching()
    {
        // The walk HOPS over IDAT using its declared length, so on a fragmented file it lands past the
        // break in unrelated data. What it can still report is the size the file itself declared — which
        // is what makes the reassembly search one-dimensional. Regression: this used to be reported on
        // only ONE of the two truncation branches, so whichever check happened to trip first decided
        // whether reassembly was possible at all.
        var png = CarveFixtures.Png(48);
        var surface = Fragment(png, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        var v = FormatStructure.PngSkeleton(new MemoryStream(surface), 512, surface.Length - 512);
        Assert.False(v.Complete);
        Assert.Equal(png.Length, v.DeclaredTotalBytes);
    }

    [Fact]
    public void Png_confirmation_accepts_the_real_file_and_rejects_a_one_byte_change()
    {
        var png = CarveFixtures.Png(32);
        Assert.True(FormatStructure.ConfirmPng(png));

        var tampered = (byte[])png.Clone();
        tampered[^20] ^= 0x01;
        Assert.False(FormatStructure.ConfirmPng(tampered));
    }

    [Fact]
    public void A_reassembly_whose_crcs_pass_but_whose_deflate_fails_is_rejected()
    {
        // Every chunk CRC is correct, so a CRC-only check would accept the join; the inflate check must not.
        var png = CarveFixtures.PngWithBadDeflate(w: 8, h: 8, idatBytes: 3000);
        var surface = Fragment(png, firstLength: 1024, gapBytes: 2048, leadIn: 512);

        Assert.Empty(SignatureCarver.Carve(
            surface, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, reassembly: Opts));
    }

    [Fact]
    public void Jpeg_validator_completes_at_EOI_even_when_the_file_ends_exactly_at_the_range_edge()
    {
        var jpeg = CarveFixtures.Jpeg(32);
        var v = FormatStructure.Jpeg(new MemoryStream(jpeg), 0, jpeg.Length);

        Assert.True(v.Complete, v.Note);
        Assert.Equal(jpeg.Length, v.TotalBytes);
    }

    [Fact]
    public async Task Jpeg_validator_terminates_on_a_truncated_scan_instead_of_looping_forever()
    {
        var jpeg = CarveFixtures.Jpeg(48);
        var truncated = jpeg[..(jpeg.Length / 2)];

        var walk = Task.Run(() => FormatStructure.Jpeg(new MemoryStream(truncated), 0, truncated.Length));
        var finished = await Task.WhenAny(walk, Task.Delay(TimeSpan.FromSeconds(5)));

        Assert.Same(walk, finished); // a timeout here means the parser is spinning on hostile input
        Assert.False((await walk).Complete);
    }
}
