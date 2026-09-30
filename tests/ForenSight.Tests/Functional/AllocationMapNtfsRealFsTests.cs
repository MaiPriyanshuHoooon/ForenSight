using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A real NTFS image, built with a real <c>mkntfs</c>/<c>ntfscp</c>/<c>ntfsinfo</c> (ntfsprogs, part of the
/// ntfs-3g source tree), cross-checking <see cref="AllocationMap"/> against the filesystem's OWN tool
/// (<c>ntfsinfo -m</c>) rather than against our own parser — the NTFS counterpart of
/// <see cref="AllocationMapExt4RealFsTests"/>.
///
/// Homebrew's `ntfs-3g` formula is gated <c>depends_on :linux</c> (confirmed: even
/// <c>brew install --build-from-source ntfs-3g</c> refuses on macOS with "Linux is required for this
/// software") and every macOS NTFS driver on the Mac App analogs (paragon-ntfs, tuxera-ntfs) needs a
/// closed-source macFUSE kernel extension — explicitly out of bounds for this pass. What DOES build
/// clean on macOS with no FUSE and no kernel extension: the upstream ntfs-3g_ntfsprogs source tree
/// configured with <c>--disable-ntfs-3g</c> (skips the FUSE mount daemon entirely) and
/// <c>--enable-extras</c>, which still builds <c>mkntfs</c>/<c>ntfsinfo</c>/<c>ntfscp</c>/<c>ntfscluster</c>
/// etc. as plain command-line utilities that operate on an image FILE — no mount, no sudo, no real volume
/// touched. There is no ntfsprogs "rm"/delete utility outside the FUSE-mounted filesystem, so unlike the
/// ext4 real-fs suite this cannot do a populate-then-delete-half cross-check; it validates the identity
/// fields (record 6 genuinely named "$Bitmap", in use, correctly sized — the exact fields the B2 fix
/// checks) and the free-cluster count against a REAL on-disk volume instead.
///
/// Skips cleanly (not a failure) when the toolchain isn't on PATH — this build is not distributable via
/// Homebrew on macOS, so a future run reproduces it via (from a fresh ntfs-3g_ntfsprogs-&lt;ver&gt;.tgz,
/// https://tuxera.com/opensource/):
/// <c>./configure --disable-ntfs-3g --enable-extras --disable-mount-helper &amp;&amp; make</c>, then put
/// <c>ntfsprogs/</c> on PATH.
/// </summary>
public sealed class AllocationMapNtfsRealFsTests
{
    private readonly ITestOutputHelper _output;
    public AllocationMapNtfsRealFsTests(ITestOutputHelper output) => _output = output;

    private sealed record Tools(string Mkntfs, string Ntfscp, string Ntfsinfo);

    private static string? FindTool(string name)
    {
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
        var mkntfs = FindTool("mkntfs");
        var ntfscp = FindTool("ntfscp");
        var ntfsinfo = FindTool("ntfsinfo");
        return mkntfs is null || ntfscp is null || ntfsinfo is null ? null : new Tools(mkntfs, ntfscp, ntfsinfo);
    }

    private static Task<(int ExitCode, string StdOut, string StdErr)> Run(string exe, params string[] args) =>
        ProcessRunner.RunAsync(exe, args, "test", "ntfsprogs", new FootprintLog(), CancellationToken.None, TimeSpan.FromMinutes(2));

    private static long ParseNumber(string text, string pattern)
    {
        var m = Regex.Match(text, pattern);
        if (!m.Success) throw new InvalidOperationException($"pattern '{pattern}' not found in:\n{text}");
        return long.Parse(m.Groups[1].Value);
    }

    [Fact]
    public async Task RealNtfsImage_free_cluster_count_matches_ntfsinfo_and_record_6_is_genuinely_bitmap()
    {
        var tools = FindTools();
        if (tools is null)
        {
            _output.WriteLine("mkntfs/ntfscp/ntfsinfo not found on PATH — skipped (see class doc for how to build them).");
            return;
        }

        using var dir = new TempDirectory();
        var img = Path.Combine(dir.Path, "img.raw");
        using (var fs = File.Create(img)) fs.SetLength(64L * 1024 * 1024);

        Assert.Equal(0, (await Run(tools.Mkntfs, "-F", "-Q", "-L", "TESTVOL", img)).ExitCode);

        // Populate with a couple of real files via ntfscp (a plain userspace copy-in tool — no mount).
        // ntfsprogs ships no delete utility outside a FUSE-mounted filesystem, so unlike the ext4 real-fs
        // suite this can't do a populate-then-delete-half comparison; it still proves the free-count math
        // and the record-6 identity fields against a genuine on-disk volume.
        var rnd = new Random(20260929);
        for (int i = 1; i <= 3; i++)
        {
            var src = Path.Combine(dir.Path, $"f{i}.bin");
            var bytes = new byte[(rnd.Next(80) + 20) * 1024];
            rnd.NextBytes(bytes);
            await File.WriteAllBytesAsync(src, bytes);
            Assert.Equal(0, (await Run(tools.Ntfscp, img, src, $"/f{i}.bin")).ExitCode);
        }

        var info = await Run(tools.Ntfsinfo, "-m", img);
        Assert.Equal(0, info.ExitCode);
        long clusterSize = ParseNumber(info.StdOut, @"Cluster Size:\s+(\d+)");
        long volumeClusters = ParseNumber(info.StdOut, @"Volume Size in Clusters:\s+(\d+)");
        long freeClusters = ParseNumber(info.StdOut, @"Free Clusters:\s+(\d+)");
        Assert.Contains("FILE_Bitmap MFT Record Number: 6", info.StdOut); // ground truth: record 6 IS $Bitmap on real NTFS

        using var stream = File.OpenRead(img);
        var map = AllocationMap.Read(stream, stream.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("NTFS", map.Reason);
        Assert.Equal(clusterSize, map.ClusterBytes);

        // N2: a real mkntfs volume's OWN boot sector typically reserves its last physical sector for the
        // backup boot sector, so TotalSectors is one sector short of a cluster boundary — declaredBytes is
        // NOT cluster-aligned, and the map now reports slack on BOTH sides of that backup sector (BLOCKING
        // security re-audit finding: the backup sits at declaredBytes = TotalSectors*BytesPerSector, not
        // at fsEnd). Derive the expected total independently from the image's own raw boot sector — the
        // same bytes AllocationMap.Ntfs.cs itself reads — mirroring the precedent
        // AllocationMapExt4RealFsTests.RealExt4Image_filesystem_smaller_than_its_image_reports_volume_slack_as_free
        // sets for cross-checking N2 slack against a real image's own declared geometry.
        var bootBytes = new byte[512];
        using (var bootStream = File.OpenRead(img)) bootStream.ReadExactly(bootBytes);
        var geo = NtfsBootSector.TryParse(bootBytes);
        Assert.NotNull(geo);
        long declaredBytes = geo!.TotalSectors * (long)geo.BytesPerSector;
        long fsEnd = declaredBytes / geo.BytesPerCluster * geo.BytesPerCluster; // floor to the cluster boundary
        long backupBootSector = declaredBytes;
        long volumeEnd = stream.Length;
        long beforeBackupSlack = Math.Max(0, Math.Min(backupBootSector, volumeEnd) - fsEnd);
        long afterBackupSlack = Math.Max(0, volumeEnd - (backupBootSector + geo.BytesPerSector));
        long expectedSlack = geo.TotalSectors > 0 ? beforeBackupSlack + afterBackupSlack : 0;

        // ntfsinfo's "Volume Size in Clusters" already excludes any partial trailing cluster (matches
        // fsEnd's own floor division), so the two free-cluster counts agree exactly once the slack this
        // image's own geometry produces is added in.
        Assert.Equal(freeClusters * clusterSize + expectedSlack, map.TotalBytes);

        _output.WriteLine($"[measured] real mkntfs 64 MiB image (3 files written via ntfscp): ntfsinfo -m free=" +
            $"{freeClusters:N0} clusters of {clusterSize:N0} B (volume {volumeClusters:N0} clusters); " +
            $"TotalSectors={geo.TotalSectors:N0}, declaredBytes={declaredBytes:N0}, expectedSlack={expectedSlack:N0}; " +
            $"AllocationMap.Read: reason='{map.Reason}', TotalBytes={map.TotalBytes:N0}.");
    }
}
