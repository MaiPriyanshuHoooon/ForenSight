using System.Security.Cryptography;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// APFS allocation map, Real-Host Verification Gate (§4.8): a REAL <c>hdiutil create -fs APFS</c>
/// container, formatted and populated through the actual OS, not a hand-built synthetic byte array.
/// <see cref="ApfsAllocationMapTests"/> covers the parser's individual fail-open paths against synthetic
/// fixtures with full control; this file exists because a synthetic fixture can only ever agree with
/// whatever the author believed the layout to be — this codebase's own §0 "Real-Host Verification Gate"
/// history (FsEventsCollector reading a path that does not exist on any real Mac, undetected through
/// three review gates) is why a synthetic-only pass is never accepted as proof a collector works.
///
/// macOS only — <c>hdiutil</c> does not exist elsewhere. Every fixture is built and torn down inside the
/// test (no sudo needed for `hdiutil create`/`attach`/`detach` on a loopback image — verified on this
/// host), and nothing survives past the test: the mount is a private, in-process-only scratch resource.
/// </summary>
public sealed class ApfsHdiutilFixtureTests
{
    [Fact]
    public async Task Map_free_total_equals_the_container_space_manager()
    {
        if (!OperatingSystem.IsMacOS()) return;

        await using var fixture = await ApfsFixture.CreateAsync(sizeMb: 64);
        await fixture.WriteFileAsync("keep.bin", CarveFixtures.Noise(64 * 1024));
        await fixture.DetachAsync();

        using var stream = File.OpenRead(fixture.DmgPath);
        var map = AllocationMap.Read(stream, stream.Length);

        // AllocationMap's own A9 check already refuses the map the instant the bitmap disagrees with the
        // space manager's declared free count (Σ chunk free == sm_free_count) — so Recognised=true on a
        // REAL container's real bitmap bytes IS the cross-check this test is named for, not merely a
        // hopeful assumption.
        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("space-manager bitmap", map.Reason);
        Assert.True(map.TotalBytes > 0);
        Assert.True(map.TotalBytes < stream.Length);
    }

    [Fact]
    public async Task Free_queue_is_nonempty_after_a_fresh_delete()
    {
        if (!OperatingSystem.IsMacOS()) return;

        await using var fixture = await ApfsFixture.CreateAsync(sizeMb: 64);
        var path = await fixture.WriteFileAsync("about-to-delete.bin", CarveFixtures.Noise(512 * 1024));
        File.Delete(path);
        await fixture.SyncAsync(); // no detach — the free queue holds blocks freed WITHIN the last few
                                   // transactions specifically because the volume has not been remounted
        await fixture.DetachAsync();

        using var stream = File.OpenRead(fixture.DmgPath);
        var map = AllocationMap.Read(stream, stream.Length);

        Assert.True(map.Recognised, map.Reason);
        var match = Regex.Match(map.Reason, @"([\d,]+) recently-freed block\(s\) from the free queue");
        Assert.True(match.Success, $"label did not carry a free-queue count: {map.Reason}");
        Assert.True(long.Parse(match.Groups[1].Value.Replace(",", "")) > 0,
            "a file deleted moments before the read produced ZERO free-queue blocks — §4.4's whole premise");
    }

    [Fact]
    public async Task Free_only_carve_recovers_every_deleted_fixture_the_full_carve_does()
    {
        if (!OperatingSystem.IsMacOS()) return;

        await using var fixture = await ApfsFixture.CreateAsync(sizeMb: 96);
        var jpeg = CarveFixtures.Jpeg(96);
        var png = CarveFixtures.Png(90);
        var jpegPath = await fixture.WriteFileAsync("photo.jpg", jpeg);
        var pngPath = await fixture.WriteFileAsync("image.png", png);
        File.Delete(jpegPath);
        File.Delete(pngPath);
        await fixture.SyncAsync();
        await fixture.DetachAsync();

        using var fullOutput = new TempDirectory();
        using var freeOnlyOutput = new TempDirectory();
        var fullHashes = await RunCarveAsync(fixture.DmgPath, fullOutput.Path, freeSpaceOnly: false);
        var freeOnlyHashes = await RunCarveAsync(fixture.DmgPath, freeOnlyOutput.Path, freeSpaceOnly: true);

        Assert.Contains(Sha256(jpeg), fullHashes);
        Assert.Contains(Sha256(png), fullHashes);
        // Free-space-only must recover the SAME fixtures — every extent scanned by the full surface
        // pass that actually held one of these two deleted files was, by construction, free space.
        Assert.Contains(Sha256(jpeg), freeOnlyHashes);
        Assert.Contains(Sha256(png), freeOnlyHashes);
        Assert.True(freeOnlyHashes.IsSubsetOf(fullHashes),
            "free-space-only carved something the full-surface carve of the SAME image did not");
    }

    [Fact]
    public async Task Map_excludes_a_live_files_data_and_total_matches_diskutil()
    {
        if (!OperatingSystem.IsMacOS()) return;

        await using var fixture = await ApfsFixture.CreateAsync(sizeMb: 64);
        var jpeg = CarveFixtures.Jpeg(160);
        await fixture.WriteFileAsync("live.jpg", jpeg); // NOT deleted — this data is still allocated
        await fixture.SyncAsync();
        long notAllocated = await fixture.ContainerNotAllocatedBytesAsync();
        await fixture.DetachAsync();

        using (var stream = File.OpenRead(fixture.DmgPath))
        {
            var map = AllocationMap.Read(stream, stream.Length);
            Assert.True(map.Recognised, map.Reason);
            long block = map.ClusterBytes > 0 ? map.ClusterBytes : 4096;
            Assert.True(Math.Abs(map.TotalBytes - notAllocated) <= block,
                $"map.TotalBytes={map.TotalBytes} vs diskutil Capacity Not Allocated={notAllocated} (block={block})");
        }

        using var fullOutput = new TempDirectory();
        using var freeOnlyOutput = new TempDirectory();
        var fullHashes = await RunCarveAsync(fixture.DmgPath, fullOutput.Path, freeSpaceOnly: false);
        var freeOnlyHashes = await RunCarveAsync(fixture.DmgPath, freeOnlyOutput.Path, freeSpaceOnly: true);

        Assert.Contains(Sha256(jpeg), fullHashes); // still-live data IS on disk — the full surface pass sees it
        Assert.DoesNotContain(Sha256(jpeg), freeOnlyHashes); // but it is ALLOCATED, so free-only must skip it
    }

    private static async Task<HashSet<string>> RunCarveAsync(string dmgPath, string outputDir, bool freeSpaceOnly)
    {
        var ctx = new CollectionContext
        {
            TargetPath = dmgPath,
            OutputDirectory = outputDir,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            LabMode = true,
            CarveUnallocatedOptIn = true,
            CarveWholeDisk = !freeSpaceOnly,
        };
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);
        return facts.Where(f => f.SubArtifact.StartsWith("Recovered ")).Select(f => f.Fields["sha256"]!).ToHashSet();
    }

    private static string Sha256(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    /// <summary>A real, disposable APFS container: <c>hdiutil create -fs APFS -layout NONE</c>, attached
    /// read-write at a private mountpoint. <see cref="DisposeAsync"/> best-effort detaches (harmless if
    /// the test already called <see cref="DetachAsync"/>) and deletes the scratch directory — nothing
    /// from this fixture is left mounted or on disk once a test using it returns.</summary>
    private sealed class ApfsFixture : IAsyncDisposable
    {
        private readonly string _scratchDir;
        private bool _attached;
        public string DmgPath { get; }
        public string MountPoint { get; }

        private ApfsFixture(string scratchDir)
        {
            _scratchDir = scratchDir;
            DmgPath = Path.Combine(scratchDir, "fixture.dmg");
            MountPoint = Path.Combine(scratchDir, "mnt");
        }

        public static async Task<ApfsFixture> CreateAsync(int sizeMb)
        {
            var scratch = Path.Combine(Path.GetTempPath(), "forensight-apfs-fixture-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(scratch);
            var f = new ApfsFixture(scratch);
            Directory.CreateDirectory(f.MountPoint);
            await RunAsync("/usr/bin/hdiutil", "create", "-size", $"{sizeMb}m", "-fs", "APFS",
                "-volname", "FSFIXTURE", "-layout", "NONE", f.DmgPath);
            await RunAsync("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint", f.MountPoint, f.DmgPath);
            f._attached = true;
            return f;
        }

        public async Task<string> WriteFileAsync(string name, byte[] content)
        {
            var path = Path.Combine(MountPoint, name);
            await File.WriteAllBytesAsync(path, content);
            return path;
        }

        public Task SyncAsync() => RunAsync("/bin/sync");

        /// <summary>The container's own "Capacity Not Allocated" figure, straight from diskutil — the
        /// independent ground truth AllocationMap.TotalBytes is checked against below.</summary>
        public async Task<long> ContainerNotAllocatedBytesAsync()
        {
            var xml = await RunCapturingAsync("/usr/sbin/diskutil", "info", "-plist", MountPoint);
            var plistPath = Path.Combine(_scratchDir, "info.plist");
            await File.WriteAllTextAsync(plistPath, xml);
            var value = await RunCapturingAsync("/usr/libexec/PlistBuddy", "-c", "Print :APFSContainerFree", plistPath);
            return long.Parse(value.Trim());
        }

        public async Task DetachAsync()
        {
            if (!_attached) return;
            await RunAsync("/usr/bin/hdiutil", "detach", MountPoint);
            _attached = false;
        }

        public async ValueTask DisposeAsync()
        {
            try { await DetachAsync(); } catch { /* best-effort — never let cleanup mask the test's own result */ }
            try { Directory.Delete(_scratchDir, recursive: true); } catch { /* best-effort */ }
        }

        private static Task RunAsync(string exe, params string[] args) => RunCapturingAsync(exe, args);

        private static async Task<string> RunCapturingAsync(string exe, params string[] args)
        {
            var psi = new System.Diagnostics.ProcessStartInfo(exe)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = System.Diagnostics.Process.Start(psi)!;
            var stdout = await p.StandardOutput.ReadToEndAsync();
            var stderr = await p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            if (p.ExitCode != 0)
                throw new InvalidOperationException($"{exe} {string.Join(' ', args)} failed (exit {p.ExitCode}): {stderr}");
            return stdout;
        }
    }
}
