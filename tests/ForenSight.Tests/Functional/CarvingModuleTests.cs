using System.Buffers.Binary;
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
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("neither --carve-unallocated (free space) nor --carve-whole-disk"));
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
        var fallbacksBefore = ReadOnlyOpen.NoAtimeFallbackCount;

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        var afterStat = FileStat.Capture(targetFile);
        var afterBytes = await File.ReadAllBytesAsync(targetFile);
        var fellBackToAtimeUpdatingOpen = ReadOnlyOpen.NoAtimeFallbackCount != fallbacksBefore;

        // (a) never writes to the target.
        Assert.Equal(beforeBytes, afterBytes);
        Assert.Equal(beforeStat.SizeBytes, afterStat.SizeBytes);
        Assert.Equal(beforeStat.MtimeEpoch, afterStat.MtimeEpoch);
        Assert.Equal(beforeStat.CtimeEpoch, afterStat.CtimeEpoch);
        // N7 (security audit 2026-09-29): the image-file open now routes through ReadOnlyOpen, same as
        // every other target-file read in this codebase — on Linux that is O_NOATIME, a real guarantee,
        // hard-asserted here UNLESS the process fell back to a plain (atime-updating) open (no
        // CAP_FOWNER/ownership — disclosed via NoAtimeFallbackCount, not this codebase's problem to fix).
        // macOS/Windows have no O_NOATIME equivalent (ReadOnlyOpen's own doc), same disclosed-caveat
        // posture as the browser-SQLite/file-category Stage-2 reads — not hard-asserted there.
        if (OperatingSystem.IsLinux() && !fellBackToAtimeUpdatingOpen)
            Assert.Equal(beforeStat.AtimeEpoch, afterStat.AtimeEpoch);

        // N7 follow-up (BLOCKING, re-audit 2026-09-29): the atime posture for THIS open is disclosed,
        // not merely implied by "routed through ReadOnlyOpen" — assert the exact per-OS line fires.
        string expectedAtimeNote = OperatingSystem.IsLinux()
            ? (fellBackToAtimeUpdatingOpen ? "O_NOATIME refused (EPERM) — atime may update" : "opened O_NOATIME")
            : "no O_NOATIME equivalent — the image file's atime may update; use a write-blocked/read-only mount";
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains($"'{targetFile}' opened read-only for streaming — {expectedAtimeNote}"));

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

    // ---- A15: a mounted APFS volume node's raw-open failure must not say "re-run elevated" ---------
    // Verified on real hardware (V2, 2026-09-29): /dev/rdiskNsM refuses a raw open with EPERM even as
    // root — re-running elevated cannot fix it, and telling the operator to try anyway is actively wrong.

    [Theory]
    [InlineData("/dev/rdisk5s1", true)]   // a volume (partition) node
    [InlineData("/dev/disk5s1", true)]    // the buffered form — same shape, same wrong advice otherwise
    [InlineData("/dev/rdisk5", false)]    // a container/whole-disk node — the generic message still applies
    [InlineData("/dev/null", false)]      // N2: not a disk ref at all — must not read as a "volume node"
    [InlineData("/dev/fd/3", false)]      // N2: same — a non-disk path must never get the A15 wording
    public void IsMacVolumeNode_recognises_the_partition_suffix(string path, bool expected) =>
        Assert.Equal(expected, CarvingModule.IsMacVolumeNode(path));

    [Fact]
    public async Task Mac_volume_node_open_failure_names_the_real_cause_only_when_already_elevated()
    {
        using var output = new TempDirectory();
        // Nonexistent device path: FileStream's open throws FileNotFoundException (an IOException), the
        // same exception SHAPE a real EPERM-on-a-mounted-volume-node failure is caught alongside — this
        // test is about the DISCLOSURE TEXT built from that failure, not about reproducing EPERM itself.
        var ctx = NewContext("/dev/rdisk999999s1", output.Path, labMode: true, carveOptIn: true, hostOs: HostOs.MacOS);

        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
        var detail = Assert.Single(ctx.Footprint.Snapshot(),
            e => e.Detail.Contains("could not be opened as a carve surface")).Detail;
        // The test process itself is never elevated, so this is the "re-run elevated" branch — the "EVEN
        // AS ROOT" wording is only correct once we ALREADY know elevation didn't help, which needs a real
        // elevated run to observe (see the class doc's manual command). Both branches must still name the
        // CONTAINER-device fix, since that is true regardless of privilege.
        Assert.False(Environment.IsPrivilegedProcess, "this test asserts the NON-elevated branch");
        Assert.Contains("re-run elevated", detail);
        Assert.Contains("CONTAINER device instead", detail);
        Assert.DoesNotContain("EVEN AS ROOT", detail);
    }

    [Fact]
    public async Task Mac_container_node_open_failure_keeps_the_generic_elevated_advice()
    {
        using var output = new TempDirectory();
        var ctx = NewContext("/dev/rdisk999999", output.Path, labMode: true, carveOptIn: true, hostOs: HostOs.MacOS);

        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
        var detail = Assert.Single(ctx.Footprint.Snapshot(),
            e => e.Detail.Contains("could not be opened as a carve surface")).Detail;
        Assert.Contains("re-run elevated", detail);
        Assert.DoesNotContain("refuses raw reads EVEN AS ROOT", detail);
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

    // ---- fail-open (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §1.6): an unreadable allocation map must ----
    // NEVER shrink the carve surface silently. AllocationMapTests/Apfs.../Ext4.../Ntfs... prove AllocationMap
    // itself returns Unrecognised with a reason; this proves CarvingModule actually acts on that by
    // scanning EVERYTHING when the default free-space scope was requested but the map could not be read.

    [Fact]
    public async Task Free_space_only_on_an_unrecognisable_image_falls_open_to_the_full_surface_and_still_carves()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "evidence.img");
        // Plain random noise with a JPEG planted near the END — no FAT/exFAT/ext4/NTFS/APFS/GPT/MBR magic
        // anywhere, so AllocationMap.Read must return Unrecognised. If free-space-only silently narrowed
        // the scan to "nothing" (or to a wrong/empty guess) instead of falling open, this object — sitting
        // in what would, on a real disk, be ordinary allocated space — would never be found.
        var jpeg = CarveFixtures.Jpeg(200);
        var content = Concat(Noise(64 * 1024), jpeg, Noise(4096));
        await File.WriteAllBytesAsync(targetFile, content);

        var ctxFreeOnly = new CollectionContext
        {
            TargetPath = targetFile,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
            LabMode = true,
            CarveUnallocatedOptIn = true,
        };

        var facts = await new CarvingModule().CollectAsync(ctxFreeOnly, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(jpeg)).ToLowerInvariant(), fact.Fields["sha256"]);

        var scopeLine = Assert.Single(ctxFreeOnly.Footprint.Snapshot(), e => e.Detail.Contains("SCOPE:")).Detail;
        Assert.Contains("SCOPE: FULL surface", scopeLine);
        Assert.Contains("--carve-unallocated asks for free space only, but the allocation map", scopeLine);
        Assert.Contains("NOT be read", scopeLine);
        Assert.Contains("Nothing was skipped", scopeLine);
        Assert.DoesNotContain("SCOPE: free space ONLY", scopeLine);
    }

    // ---- forensic integrity of the default free-space carve path itself (Planning.md §19) --------------
    // The general write/timestamp integrity of CarvingModule is already covered above for the default
    // (full-surface) path; this proves the SAME guarantees hold when free-space-only is requested and the
    // map genuinely IS recognised (not the fail-open case above) — i.e. AllocationMap.Read's extra reads
    // of the target, and the narrower SignatureCarver.Carve(extents) call, are exactly as read-only.

    [Fact]
    public async Task Free_space_only_carve_of_a_genuinely_recognised_map_leaves_the_target_untouched()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = BuildFat16WithPlantedFile(target.Path, out var jpeg);

        await Task.Delay(1100); // let filesystem timestamp granularity settle before the "before" snapshot
        var beforeStat = FileStat.Capture(targetFile);
        var beforeBytes = await File.ReadAllBytesAsync(targetFile);

        var ctx = new CollectionContext
        {
            TargetPath = targetFile,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
            LabMode = true,
            CarveUnallocatedOptIn = true,
        };
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        var afterStat = FileStat.Capture(targetFile);
        var afterBytes = await File.ReadAllBytesAsync(targetFile);

        // Never writes to the target, even though this path reads it TWICE (once for AllocationMap.Read,
        // once for the carve sweep).
        Assert.Equal(beforeBytes, afterBytes);
        Assert.Equal(beforeStat.SizeBytes, afterStat.SizeBytes);
        Assert.Equal(beforeStat.MtimeEpoch, afterStat.MtimeEpoch);
        Assert.Equal(beforeStat.CtimeEpoch, afterStat.CtimeEpoch);

        // The map genuinely narrowed the scope (this is NOT the fail-open path).
        var scopeLine = Assert.Single(ctx.Footprint.Snapshot(), e => e.Detail.Contains("SCOPE:")).Detail;
        Assert.Contains("SCOPE: free space ONLY", scopeLine);
        Assert.Contains("FAT16", scopeLine);

        // Found the planted object, and carved output goes ONLY to --output/carved/ — nothing else was
        // written anywhere, on the target's own volume or elsewhere in --output.
        var fact = Assert.Single(facts);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(jpeg)).ToLowerInvariant(), fact.Fields["sha256"]);
        Assert.Equal(new[] { "carved" }, Directory.GetFileSystemEntries(output.Path).Select(Path.GetFileName));
        Assert.Single(Directory.GetFiles(Path.Combine(output.Path, "carved")));
    }

    // ---- scope selection: free space is the default, --carve-whole-disk widens it -----------------------

    [Fact]
    public async Task Default_carve_scans_free_space_only_and_misses_an_object_in_allocated_space()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = BuildFat16WithPlantedFile(target.Path, out _, plantCluster: 100); // allocated

        var ctx = NewContext(targetFile, output.Path, labMode: true, carveOptIn: true);
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
        var scopeLine = Assert.Single(ctx.Footprint.Snapshot(), e => e.Detail.Contains("SCOPE:")).Detail;
        Assert.Contains("SCOPE: free space ONLY (--carve-unallocated)", scopeLine);
    }

    [Fact]
    public async Task Whole_disk_alone_turns_carving_on_and_finds_an_object_in_allocated_space()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = BuildFat16WithPlantedFile(target.Path, out var jpeg, plantCluster: 100); // allocated
        var footprint = new FootprintLog();

        // Through ScanRunner, so the "--carve-whole-disk turns carving on by itself" fold is what's tested.
        await ScanRunner.RunAsync(new CarvingModule(), Array.Empty<IAnalyzerModule>(), targetFile,
            output.Path, labMode: true, new ProgressBroadcaster(), footprint,
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, carveWholeDisk: true);

        var scopeLine = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("SCOPE:")).Detail;
        Assert.Contains("SCOPE: full surface (--carve-whole-disk)", scopeLine);
        var carved = Directory.GetFiles(Path.Combine(output.Path, "carved"));
        Assert.Contains(carved, f => File.ReadAllBytes(f).AsSpan().SequenceEqual(jpeg));
    }

    /// <summary>A minimal, portable FAT16 image (no external tool, no OS mount) with clusters 0..3999
    /// marked allocated and 4000..4999 free in the FAT — mirroring AllocationMapTests' own fixture shape
    /// so <see cref="AllocationMap.Read"/> genuinely recognises it — with a JPEG written directly into the
    /// free region's raw bytes (AllocationMap.Fat has no notion of directory entries; free space is
    /// whatever a zero FAT entry says it is).</summary>
    private static string BuildFat16WithPlantedFile(string dir, out byte[] jpeg, int plantCluster = 4001)
    {
        const int sectorBytes = 512, reservedSectors = 32, clusters = 5000;
        long fatSectors = ((clusters + 2L) * 2 + sectorBytes - 1) / sectorBytes;
        long totalSectors = reservedSectors + fatSectors + clusters;
        var path = Path.Combine(dir, "fat16.img");

        using (var fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite))
        {
            fs.SetLength(totalSectors * sectorBytes);

            var boot = new byte[sectorBytes];
            BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0B), sectorBytes);
            boot[0x0D] = 1; // sectors per cluster
            BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0E), reservedSectors);
            boot[0x10] = 1; // one FAT
            BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x11), 0); // no fixed root dir
            BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x20), (uint)totalSectors);
            BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x16), (ushort)fatSectors);
            fs.Write(boot);

            var fat = new byte[fatSectors * sectorBytes];
            for (int n = 0; n < clusters; n++)
            {
                if (n >= 4000) continue; // clusters 4000..4999 stay free
                BinaryPrimitives.WriteUInt16LittleEndian(fat.AsSpan((n + 2) * 2), 0xFFF8);
            }
            fs.Seek(reservedSectors * sectorBytes, SeekOrigin.Begin);
            fs.Write(fat);

            jpeg = CarveFixtures.Jpeg(200);
            long dataStart = (reservedSectors + fatSectors) * sectorBytes;
            long plantOffset = dataStart + (long)plantCluster * sectorBytes; // default: inside the free run, clear of its edges
            fs.Seek(plantOffset, SeekOrigin.Begin);
            fs.Write(jpeg);
        }
        return path;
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
