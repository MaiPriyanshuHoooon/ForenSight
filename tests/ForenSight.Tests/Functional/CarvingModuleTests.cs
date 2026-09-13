using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;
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
    /// REGRESSION: a target at/past 2 GiB must carve cleanly. The module used to read the target into one
    /// <c>byte[]</c> capped at <c>2L*1024*1024*1024</c> (exactly <c>int.MaxValue + 1</c>), so
    /// <c>(int)Math.Min(...)</c> wrapped negative and the allocation threw <see cref="OverflowException"/>
    /// for every image &gt;= 2 GiB and every raw device. Carving now streams, so no int-sized buffer of the
    /// target exists at all — and a planted object PAST the old 2 GiB cap must be found, not silently
    /// dropped as "truncated to the round-1 window".
    /// </summary>
    [Fact]
    public async Task Target_past_the_old_two_gib_cap_is_streamed_and_carved_not_truncated()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "huge.img");

        var jpeg = MakeJpeg();
        const long plantAt = 2L * 1024 * 1024 * 1024 + 4096; // past the old cap AND past int.MaxValue
        // Sparse file: SetLength reserves the range without writing real bytes, so this costs no disk.
        await using (var fs = new FileStream(targetFile, FileMode.Create, FileAccess.Write))
        {
            fs.SetLength(plantAt + jpeg.Length);
            fs.Seek(plantAt, SeekOrigin.Begin);
            await fs.WriteAsync(jpeg);
        }

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("0x" + plantAt.ToString("x"), fact.Fields["offset"]);
        var carvedFile = Assert.Single(Directory.GetFiles(Path.Combine(output.Path, "carved")));
        Assert.Equal(jpeg, await File.ReadAllBytesAsync(carvedFile));
    }

    /// <summary>carve-1 TRIPWIRE, real host. Every recorded sweep passed a mount point ('/' or 'C:\') and
    /// this module used to reject one before reading a byte — carving had therefore never run, and the
    /// failure is INVISIBLE (a carve that reads nothing reports nothing, which is a legitimate result).
    /// Fails if this host's own volume root stops resolving to a raw device. Skips on an unknown OS only.</summary>
    [Fact]
    public async Task Volume_root_target_resolves_to_a_raw_device_on_this_host()
    {
        HostOs host;
        if (OperatingSystem.IsWindows()) host = HostOs.Windows;
        else if (OperatingSystem.IsMacOS()) host = HostOs.MacOS;
        else if (OperatingSystem.IsLinux()) host = HostOs.Linux;
        else return;

        var root = OperatingSystem.IsWindows() ? Path.GetPathRoot(Environment.SystemDirectory)! : "/";
        using var output = new TempDirectory();
        var ctx = NewContext(root, output.Path, labMode: true, carveOptIn: true, hostOs: host);

        var device = await CarvingModule.ResolveDeviceAsync("crossplatform.carving", ctx, CancellationToken.None);

        Assert.False(string.IsNullOrEmpty(device),
            $"--target '{root}' resolved to NO device on this {host} host — carve-1 has regressed and carving " +
            "would skip before reading a byte, silently.");
        Assert.True(CarvingModule.IsRawDevicePath(device!),
            $"--target '{root}' resolved to '{device}', which is not a raw device path the carver can open.");
    }

    // ---- L5-R2: an unvalidated carve that ran to its format's size cap is dropped, never written ---

    [Fact]
    public void IsUnvalidatedAtCap_is_true_only_for_an_unvalidated_hit_whose_length_equals_the_cap()
    {
        var noValidator = new SignatureCarver.CarveSignature("Test", "bin", new byte[] { 0xAB }, null, MaxBytes: 100);
        var withValidator = noValidator with { Validator = (_, _) => true };

        Assert.True(CarvingModule.IsUnvalidatedAtCap(new SignatureCarver.CarveHit(noValidator, 0, 100)));
        Assert.False(CarvingModule.IsUnvalidatedAtCap(new SignatureCarver.CarveHit(noValidator, 0, 99))); // short of the cap — a truncated real file
        Assert.False(CarvingModule.IsUnvalidatedAtCap(new SignatureCarver.CarveHit(withValidator, 0, 100))); // validated — the length was confirmed, not guessed
    }

    /// <summary>End to end via the real module: a bare GZIP header (no footer, no validator — the exact
    /// measured shape) with nothing but zero bytes after it out to EXACTLY the format's real 50,000,000-byte
    /// cap must never be written to '--output/carved/' and must never appear in facts.json. The sparse file
    /// costs no real disk (matches the existing >2GiB test's technique) despite the 50MB nominal size.</summary>
    [Fact]
    public async Task Unvalidated_carve_that_hits_its_format_cap_is_dropped_before_a_byte_is_written()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        const long gzipCap = 50_000_000; // SignatureCarver's real "GZIP archive" MaxBytes

        await using (var fs = new FileStream(targetFile, FileMode.Create, FileAccess.Write))
        {
            fs.Write(new byte[] { 0x1F, 0x8B, 0x08 }); // GZIP magic, no footer/LengthFromHeader/validator
            fs.SetLength(gzipCap); // sparse — the rest reads as zero, never a candidate first byte
        }

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts); // not reported
        Assert.False(Directory.Exists(Path.Combine(output.Path, "carved"))
            && Directory.EnumerateFileSystemEntries(Path.Combine(output.Path, "carved")).Any()); // not written
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.StartsWith("Carved File:")
            && e.Detail.Contains("1 unvalidated carve") && e.Detail.Contains(gzipCap.ToString("N0")));
    }

    /// <summary>The other half of the rule: an unvalidated carve that stops SHORT of its format's cap
    /// (the surface simply ended, or a genuinely short object) is a truncated real file and is KEPT.</summary>
    [Fact]
    public async Task Unvalidated_carve_short_of_its_format_cap_is_kept()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        var content = Concat(new byte[] { 0x1F, 0x8B, 0x08 }, Noise(1000)); // far under the 50,000,000-byte cap
        await File.WriteAllBytesAsync(targetFile, content);

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("GZIP archive", fact.Fields["format"]);
        Assert.Equal("false", fact.Fields["validated"]);
        Assert.True(Directory.Exists(Path.Combine(output.Path, "carved")));
        Assert.Single(Directory.GetFiles(Path.Combine(output.Path, "carved")));
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static CollectionContext NewContext(string targetPath, string outputDir, bool labMode, bool carveOptIn,
        HostOs hostOs = HostOs.Linux) => new()  // default: the module's own logic does no platform-specific I/O
    {
        TargetPath = targetPath,
        OutputDirectory = outputDir,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = hostOs,
        LabMode = labMode,
        CarveUnallocatedOptIn = carveOptIn,
    };

    // Structurally REAL, because the carver walks the format's own markers now — see CarveFixtures.
    private static byte[] MakeJpeg() => CarveFixtures.Jpeg(200);
    private static byte[] Noise(int n) => CarveFixtures.Noise(n);
    private static byte[] Concat(params byte[][] parts) => CarveFixtures.Concat(parts);
}
