using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Real ext4 images, built with the real e2fsprogs (mkfs.ext4/debugfs/dumpe2fs/e2freefrag/e2fsck) when
/// that toolchain is present on the host, cross-checking <see cref="AllocationMap"/> against the
/// filesystem's OWN tools rather than against our own parser (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §2.5,
/// §4.8). No mount and no sudo anywhere — every fixture is a loopback IMAGE FILE, read directly.
///
/// Skips cleanly (not a failure) when e2fsprogs isn't on the host — same posture as the APFS
/// hdiutil-integration tests being macOS-only. Measured numbers from an actual run are recorded in
/// docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.
/// </summary>
public sealed class AllocationMapExt4RealFsTests
{
    private readonly ITestOutputHelper _output;
    public AllocationMapExt4RealFsTests(ITestOutputHelper output) => _output = output;

    private sealed record Tools(string Mkfs, string Debugfs, string Dumpe2fs, string E2freefrag, string E2fsck);

    /// <summary>Homebrew installs e2fsprogs keg-only (it shadows the BSD tools of the same name), so it is
    /// never on PATH by default — checked explicitly in addition to PATH itself.</summary>
    private static readonly string[] ExtraSearchDirs =
    {
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/usr/local/opt/e2fsprogs/sbin",
    };

    private static string? FindTool(string name)
    {
        foreach (var dir in ExtraSearchDirs)
        {
            var p = Path.Combine(dir, name);
            if (File.Exists(p)) return p;
        }
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathEnv.Split(Path.PathSeparator))
        {
            if (string.IsNullOrEmpty(dir)) continue;
            var p = Path.Combine(dir, name);
            if (File.Exists(p)) return p;
        }
        return null;
    }

    private static Tools? FindTools()
    {
        var mkfs = FindTool("mkfs.ext4");
        var debugfs = FindTool("debugfs");
        var dumpe2fs = FindTool("dumpe2fs");
        var e2freefrag = FindTool("e2freefrag");
        var e2fsck = FindTool("e2fsck");
        return mkfs is null || debugfs is null || dumpe2fs is null || e2freefrag is null || e2fsck is null
            ? null
            : new Tools(mkfs, debugfs, dumpe2fs, e2freefrag, e2fsck);
    }

    private static Task<(int ExitCode, string StdOut, string StdErr)> Run(string exe, params string[] args) =>
        ProcessRunner.RunAsync(exe, args, "test", "e2fsprogs", new FootprintLog(), CancellationToken.None, TimeSpan.FromMinutes(3));

    private static long ParseNumber(string text, string pattern)
    {
        var m = Regex.Match(text, pattern);
        if (!m.Success) throw new InvalidOperationException($"pattern '{pattern}' not found in:\n{text}");
        return long.Parse(m.Groups[1].Value);
    }

    // ---- 1: real free-total and extent-count cross-check (populate + delete half) --------------------

    [Fact]
    public async Task RealExt4Image_free_total_and_extent_count_match_dumpe2fs_and_e2freefrag()
    {
        var tools = FindTools();
        if (tools is null) { _output.WriteLine("e2fsprogs not found on this host — skipped."); return; }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "img.raw");
        using (var fs = File.Create(img)) fs.SetLength(256L * 1024 * 1024);

        // Default features (includes 64bit, flex_bg, metadata_csum — a realistic modern ext4), 4 KiB blocks.
        Assert.Equal(0, (await Run(tools.Mkfs, "-F", "-q", "-b", "4096", img)).ExitCode);

        var rnd = new Random(20260929);
        for (int i = 1; i <= 10; i++)
        {
            var src = Path.Combine(dir.Path, $"f{i}.bin");
            var bytes = new byte[(rnd.Next(150) + 10) * 1024];
            rnd.NextBytes(bytes);
            await File.WriteAllBytesAsync(src, bytes);
            Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", $"write {src} f{i}.bin", img)).ExitCode);
        }
        for (int i = 1; i <= 10; i += 2) // delete half
            Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", $"rm f{i}.bin", img)).ExitCode);

        var fsck = await Run(tools.E2fsck, "-fy", img);
        Assert.True(fsck.ExitCode is 0 or 1, $"e2fsck reported unexpected damage:\n{fsck.StdOut}{fsck.StdErr}");

        var hdr = await Run(tools.Dumpe2fs, "-h", img);
        int blockSize = (int)ParseNumber(hdr.StdOut, @"Block size:\s+(\d+)");
        long freeBlocks = ParseNumber(hdr.StdOut, @"Free blocks:\s+(\d+)");

        var frag = await Run(tools.E2freefrag, img);
        long numExtents = ParseNumber(frag.StdOut, @"Num\. free extent:\s+(\d+)");

        using var stream = File.OpenRead(img);
        var map = AllocationMap.Read(stream, stream.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("ext4", map.Reason);
        Assert.Equal(blockSize, map.ClusterBytes);
        Assert.Equal(freeBlocks * blockSize, map.TotalBytes);
        Assert.Equal(numExtents, map.Extents.Count);

        _output.WriteLine("[measured] 256 MiB image (4 KiB blocks, 64bit+flex_bg+metadata_csum, 10 files " +
            $"written / 5 deleted): dumpe2fs free={freeBlocks:N0} blocks ({freeBlocks * blockSize:N0} B), " +
            $"e2freefrag extents={numExtents}; AllocationMap.Read: reason='{map.Reason}', " +
            $"TotalBytes={map.TotalBytes:N0}, Extents={map.Extents.Count}.");
    }

    // ---- 2: 1 KiB blocks (s_first_data_block=1) + explicit 32-byte (non-64BIT) descriptors ------------

    [Fact]
    public async Task RealExt4Image_1k_block_and_32byte_descriptor_variant_is_read_correctly()
    {
        var tools = FindTools();
        if (tools is null) { _output.WriteLine("e2fsprogs not found on this host — skipped."); return; }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "img.raw");
        using (var fs = File.Create(img)) fs.SetLength(16L * 1024 * 1024);

        Assert.Equal(0, (await Run(tools.Mkfs, "-F", "-q", "-b", "1024", "-O", "^64bit", img)).ExitCode);

        for (int i = 1; i <= 4; i++)
        {
            var src = Path.Combine(dir.Path, $"g{i}.bin");
            await File.WriteAllBytesAsync(src, new byte[3000]);
            Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", $"write {src} g{i}.bin", img)).ExitCode);
        }
        Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", "rm g2.bin", img)).ExitCode);
        Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", "rm g4.bin", img)).ExitCode);

        var fsck = await Run(tools.E2fsck, "-fy", img);
        Assert.True(fsck.ExitCode is 0 or 1, $"e2fsck reported unexpected damage:\n{fsck.StdOut}{fsck.StdErr}");

        var hdr = await Run(tools.Dumpe2fs, "-h", img);
        Assert.Equal(1, ParseNumber(hdr.StdOut, @"First block:\s+(\d+)")); // s_first_data_block=1 for 1 KiB blocks
        int blockSize = (int)ParseNumber(hdr.StdOut, @"Block size:\s+(\d+)");
        Assert.Equal(1024, blockSize);
        long freeBlocks = ParseNumber(hdr.StdOut, @"Free blocks:\s+(\d+)");

        using var stream = File.OpenRead(img);
        var map = AllocationMap.Read(stream, stream.Length);

        // If the 32-byte (non-64BIT) descriptor stride were wrong, this would either misread the bitmap
        // address entirely (a named refusal) or silently disagree with dumpe2fs's own count.
        Assert.True(map.Recognised, map.Reason);
        Assert.Equal(blockSize, map.ClusterBytes);
        Assert.Equal(freeBlocks * blockSize, map.TotalBytes);

        _output.WriteLine($"[measured] 16 MiB image (1 KiB blocks, s_first_data_block=1, 32-byte descriptors, " +
            $"^64bit): dumpe2fs free={freeBlocks:N0} blocks ({freeBlocks * blockSize:N0} B); " +
            $"AllocationMap.Read: reason='{map.Reason}', TotalBytes={map.TotalBytes:N0}.");
    }

    // ---- 3: BLOCK_UNINIT groups on a large sparse image ------------------------------------------------

    [Fact]
    public async Task RealExt4Image_block_uninit_groups_on_a_large_sparse_image_are_wholly_free()
    {
        var tools = FindTools();
        if (tools is null) { _output.WriteLine("e2fsprogs not found on this host — skipped."); return; }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "big.raw");
        // A sparse 4 GiB file — .NET's SetLength on a fresh file is a bare ftruncate on macOS/Linux (verified:
        // `du` on the result reports 0 bytes before mkfs), so this costs no real disk beyond what mkfs writes.
        using (var fs = File.Create(img)) fs.SetLength(4L * 1024 * 1024 * 1024);

        Assert.Equal(0, (await Run(tools.Mkfs, "-F", "-q", img)).ExitCode);

        var groups = await Run(tools.Dumpe2fs, img);
        int uninitGroups = Regex.Matches(groups.StdOut, "BLOCK_UNINIT").Count;
        Assert.True(uninitGroups > 0, "fixture produced no BLOCK_UNINIT groups — mkfs.ext4 defaults changed?");

        var hdr = await Run(tools.Dumpe2fs, "-h", img);
        int blockSize = (int)ParseNumber(hdr.StdOut, @"Block size:\s+(\d+)");
        long freeBlocks = ParseNumber(hdr.StdOut, @"Free blocks:\s+(\d+)");

        using var stream = File.OpenRead(img);
        var map = AllocationMap.Read(stream, stream.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains($"{uninitGroups:N0} uninitialised", map.Reason);
        // BLOCK_UNINIT groups with sb/GDT backups (newer e2fsprogs) hold metadata the map deliberately over-includes as free, never omits.
        long expectedFree = freeBlocks * blockSize;
        Assert.InRange(map.TotalBytes, expectedFree, expectedFree + expectedFree / 100);

        _output.WriteLine($"[measured] 4 GiB sparse image, fresh mkfs.ext4 defaults: {uninitGroups} BLOCK_UNINIT " +
            $"group(s); dumpe2fs free={freeBlocks:N0} blocks ({freeBlocks * blockSize:N0} B); " +
            $"AllocationMap.Read: reason='{map.Reason}', TotalBytes={map.TotalBytes:N0}.");
    }

    // ---- 4: N2 — a filesystem smaller than its image leaves volume slack, which must read as free --------

    [Fact]
    public async Task RealExt4Image_filesystem_smaller_than_its_image_reports_volume_slack_as_free()
    {
        var tools = FindTools();
        if (tools is null) { _output.WriteLine("e2fsprogs not found on this host — skipped."); return; }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "img.raw");
        using (var fs = File.Create(img)) fs.SetLength(256L * 1024 * 1024);

        // mkfs.ext4 takes an explicit block-count argument smaller than the underlying image, building the
        // filesystem genuinely smaller than its surface in one step — the real-world shape N2 covers. This
        // is deliberately NOT built via resize2fs: on this host (e2fsprogs 1.47.4) resize2fs SHRINKING a
        // plain regular-file target also ftruncate()s the file itself down to the new filesystem size (measured:
        // a 256 MiB file became exactly 64 MiB after `resize2fs img.raw 64M`), which destroys the volume
        // slack the test exists to create rather than producing it.
        Assert.Equal(0, (await Run(tools.Mkfs, "-F", "-q", "-b", "4096", img, "16384")).ExitCode); // 16384 * 4096 = 64 MiB fs

        var fsck = await Run(tools.E2fsck, "-fy", img);
        Assert.True(fsck.ExitCode is 0 or 1, $"e2fsck reported unexpected damage:\n{fsck.StdOut}{fsck.StdErr}");

        var hdr = await Run(tools.Dumpe2fs, "-h", img);
        int blockSize = (int)ParseNumber(hdr.StdOut, @"Block size:\s+(\d+)");
        long blockCount = ParseNumber(hdr.StdOut, @"Block count:\s+(\d+)");
        long freeBlocks = ParseNumber(hdr.StdOut, @"Free blocks:\s+(\d+)");

        using var stream = File.OpenRead(img);
        Assert.Equal(256L * 1024 * 1024, stream.Length); // the image file itself is untouched by mkfs's block-count arg
        long fsEnd = blockCount * blockSize;
        long expectedSlack = stream.Length - fsEnd;
        Assert.True(expectedSlack > 0, "the filesystem wasn't actually built smaller than the image");

        var map = AllocationMap.Read(stream, stream.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("volume slack", map.Reason);
        // The filesystem's own free space PLUS the slack past its declared end — the whole surface this
        // reader now accounts for, matching what a hostile-superblock N2 scenario would otherwise hide.
        Assert.Equal(freeBlocks * blockSize + expectedSlack, map.TotalBytes);

        _output.WriteLine($"[measured] real mkfs.ext4 built at 64 MiB inside a 256 MiB image: " +
            $"dumpe2fs free={freeBlocks:N0} blocks ({freeBlocks * blockSize:N0} B), volume slack past fsEnd=" +
            $"{expectedSlack:N0} B; AllocationMap.Read: reason='{map.Reason}', TotalBytes={map.TotalBytes:N0}.");
    }

    // ---- 5: carve-both-ways — free-space-only must miss what full-surface finds in file slack ---------

    [Fact]
    public async Task RealExt4Image_free_space_only_carve_misses_slack_that_full_surface_finds()
    {
        var tools = FindTools();
        if (tools is null) { _output.WriteLine("e2fsprogs not found on this host — skipped."); return; }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "img.raw");
        using (var fs = File.Create(img)) fs.SetLength(8L * 1024 * 1024);
        Assert.Equal(0, (await Run(tools.Mkfs, "-F", "-q", "-b", "4096", img)).ExitCode);

        // A one-block carrier: filler, then a CRC-valid PNG at the very tail of the block.
        var png = CarveFixtures.Png(8);
        Assert.True(png.Length <= 512);
        var carrier = new byte[4096];
        Array.Fill(carrier, (byte)0x41);
        png.CopyTo(carrier, carrier.Length - 512);   // sector-aligned tail: the carver probes headers only on boundaries
        var carrierPath = Path.Combine(dir.Path, "carrier.bin");
        await File.WriteAllBytesAsync(carrierPath, carrier);

        Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", $"write {carrierPath} live.bin", img)).ExitCode);
        // Shrink the file's LOGICAL size to 100 bytes without touching the allocated block's physical
        // bytes — this IS file slack: the block stays allocated (so free-space-only must skip it), and
        // its tail past the new i_size still holds the PNG.
        Assert.Equal(0, (await Run(tools.Debugfs, "-w", "-R", "sif live.bin size 100", img)).ExitCode);

        var fsck = await Run(tools.E2fsck, "-fy", img);
        Assert.True(fsck.ExitCode is 0 or 1, $"e2fsck reported unexpected damage:\n{fsck.StdOut}{fsck.StdErr}");

        using var fullOutput = new TempDirectory();
        var fullFacts = await new CarvingModule().CollectAsync(
            NewCarveContext(img, fullOutput.Path, freeSpaceOnly: false), CancellationToken.None);

        using var freeOutput = new TempDirectory();
        var freeFacts = await new CarvingModule().CollectAsync(
            NewCarveContext(img, freeOutput.Path, freeSpaceOnly: true), CancellationToken.None);

        bool fullFoundPng = fullFacts.Any(f => f.Fields.GetValueOrDefault("format") == "PNG image");
        bool freeFoundPng = freeFacts.Any(f => f.Fields.GetValueOrDefault("format") == "PNG image");

        Assert.True(fullFoundPng, "full-surface carve should have recovered the PNG hidden in file slack");
        Assert.False(freeFoundPng, "free-space-only carve scans allocated space (where slack lives) and must not find it");

        _output.WriteLine($"[measured] slack-marker image: full-surface facts={fullFacts.Count} (found slack PNG=" +
            $"{fullFoundPng}), free-space-only facts={freeFacts.Count} (found slack PNG={freeFoundPng}) — " +
            "confirms §1.1's basis: free-space-only mode does not scan file slack.");
    }

    private static CollectionContext NewCarveContext(string targetPath, string outputDir, bool freeSpaceOnly) => new()
    {
        TargetPath = targetPath,
        OutputDirectory = outputDir,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Linux,
        LabMode = true,
        CarveUnallocatedOptIn = true,
        CarveWholeDisk = !freeSpaceOnly,
    };
}
