using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Unallocated-Space Carving module wrapper (Gateway #12, docs/gateways/unallocated-carving.md
/// Option D). <see cref="SignatureCarverTests"/> exercises the pure engine; this suite covers the
/// module boundary that engine sits behind — the two gates that keep carving off the default fast
/// path (Lab Mode + explicit opt-in), and the forensic-integrity invariants Planning.md §19 requires
/// of the module doing real file I/O: the target is never written to, and carved bodies land ONLY
/// under <c>--output/carved/</c>. Never real case data — synthetic bytes only.
/// </summary>
public sealed class CarvingModuleTests
{
    private static readonly byte[] JpegHeader = { 0xFF, 0xD8, 0xFF };
    private static readonly byte[] JpegFooter = { 0xFF, 0xD9 };

    [Fact]
    public async Task Lab_mode_off_returns_empty_and_discloses_skip()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        await File.WriteAllBytesAsync(targetFile, MakeJpeg());

        var ctx = NewContext(targetFile, output.Path, labMode: false, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Lab Mode is off"));
        Assert.False(Directory.Exists(Path.Combine(output.Path, "carved")));
    }

    [Fact]
    public async Task Opt_in_off_returns_empty_and_discloses_skip_even_in_lab_mode()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        await File.WriteAllBytesAsync(targetFile, MakeJpeg());

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: false);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("--carve-unallocated was not set"));
        Assert.False(Directory.Exists(Path.Combine(output.Path, "carved")));
    }

    [Fact]
    public async Task Carves_target_writes_only_to_output_carved_dir_and_leaves_target_bytes_and_timestamps_unchanged()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        var jpeg = MakeJpeg();
        var content = Concat(Noise(32), jpeg, Noise(32));
        await File.WriteAllBytesAsync(targetFile, content);

        await Task.Delay(1100); // let filesystem timestamp granularity settle before the "before" snapshot
        var beforeStat = FileStat.Capture(targetFile);
        var beforeBytes = await File.ReadAllBytesAsync(targetFile);

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        var afterStat = FileStat.Capture(targetFile);
        var afterBytes = await File.ReadAllBytesAsync(targetFile);

        // (a) never writes to the target.
        Assert.Equal(beforeBytes, afterBytes);
        Assert.Equal(beforeStat.SizeBytes, afterStat.SizeBytes);
        Assert.Equal(beforeStat.MtimeEpoch, afterStat.MtimeEpoch);
        Assert.Equal(beforeStat.CtimeEpoch, afterStat.CtimeEpoch);
        // atime is a raw FileStream read of the target — same disclosed-caveat posture as the
        // browser-SQLite/file-category Stage-2 reads; not hard-asserted here.

        // (d) carved output goes ONLY to --output/carved/.
        var fact = Assert.Single(facts);
        var carvedDir = Path.Combine(output.Path, "carved");
        Assert.True(Directory.Exists(carvedDir));
        var carvedFiles = Directory.GetFiles(carvedDir);
        var carvedFile = Assert.Single(carvedFiles);
        Assert.Equal(Path.GetRelativePath(output.Path, carvedFile), fact.Fields["relative_path"]);

        // Nothing else was written into --output outside carved/.
        Assert.Equal(new[] { "carved" }, Directory.GetFileSystemEntries(output.Path).Select(Path.GetFileName));

        // Hashes in the fact match the carved bytes on disk (and the source JPEG).
        var carvedBytes = await File.ReadAllBytesAsync(carvedFile);
        Assert.Equal(jpeg, carvedBytes);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(jpeg)).ToLowerInvariant(), fact.Fields["sha256"]);
        Assert.Equal(Convert.ToHexString(MD5.HashData(jpeg)).ToLowerInvariant(), fact.Fields["md5"]);
    }

    /// <summary>
    /// REGRESSION (code-review gate MUST-FIX #1): a target at/over the in-memory read cap must degrade
    /// gracefully — truncate to the cap window and carve it — never overflow. The cap used to be
    /// <c>2L*1024*1024*1024</c> (exactly 2^31, i.e. <c>int.MaxValue + 1</c>), so <c>(int)Math.Min(...)</c>
    /// wrapped negative and <c>new byte[toRead]</c> threw <see cref="OverflowException"/> for every image
    /// &gt;= 2 GiB and every raw device (unknown length). The cap is now &lt; int.MaxValue; this pins the
    /// no-throw contract at the old boundary.
    /// </summary>
    [Fact]
    public async Task Target_over_cap_truncates_without_overflow()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "huge.img");

        // Sparse file: SetLength reports a 2 GiB length without writing 2 GiB of real bytes.
        await using (var fs = new FileStream(targetFile, FileMode.Create, FileAccess.Write))
            fs.SetLength(2L * 1024 * 1024 * 1024); // over the cap — the old overflow boundary

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);

        // Must complete without throwing (previously threw OverflowException here).
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);
        Assert.NotNull(facts); // all-zero sparse bytes carve nothing, but the module returns cleanly
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static CollectionContext NewContext(string targetPath, string outputDir, bool labMode, bool carveOptIn) => new()
    {
        TargetPath = targetPath,
        OutputDirectory = outputDir,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Linux, // module logic does no real platform-specific I/O; any supported OS works
        LabMode = labMode,
        CarveUnallocatedOptIn = carveOptIn,
    };

    private static byte[] MakeJpeg()
    {
        var body = new byte[200];
        for (int i = 0; i < body.Length; i++) body[i] = (byte)(i % 251 + 1); // non-zero body
        return Concat(JpegHeader, body, JpegFooter);
    }

    private static byte[] Noise(int n)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = 0x2A;
        return b;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var result = new byte[total];
        int o = 0;
        foreach (var p in parts) { p.CopyTo(result, o); o += p.Length; }
        return result;
    }
}
