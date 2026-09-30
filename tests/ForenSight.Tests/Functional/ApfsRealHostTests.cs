using ForenSight.Modules.Common;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Real-Host Verification Gate tripwire for APFS (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4.8,
/// "Real-Host Verification Gate on this Mac"). A full carve of a real multi-hundred-GB container is
/// hours; this answers the actual gate question — did the map reach real data? — in seconds.
///
/// SKIPPED unless the operator sets <c>FORENSIGHT_REAL_APFS_DEVICE</c> and runs elevated (a raw device
/// read needs root). This is deliberate: the agent that wrote this test has no sudo on this host and
/// therefore CANNOT claim the real device path works — only the operator, running the command below, can
/// close that gap. Nothing here is a substitute for that run.
///
/// <code>
/// sudo FORENSIGHT_REAL_APFS_DEVICE=/dev/rdisk5 dotnet test tests/ForenSight.Tests -c Release \
///     --filter "FullyQualifiedName~Apfs_map_on_the_real_host"
/// diskutil apfs list | grep -E "Container disk|Not Allocated"
/// </code>
/// </summary>
public sealed class ApfsRealHostTests
{
    private readonly ITestOutputHelper _out;
    public ApfsRealHostTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public void Apfs_map_on_the_real_host_container_matches_its_space_manager()
    {
        var device = Environment.GetEnvironmentVariable("FORENSIGHT_REAL_APFS_DEVICE");
        if (string.IsNullOrEmpty(device))
        {
            _out.WriteLine("SKIPPED — set FORENSIGHT_REAL_APFS_DEVICE=/dev/rdiskN and run elevated to " +
                            "exercise this against a real container (see the class doc for the exact command).");
            return;
        }

        using var raw = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        // The same alignment layer CarvingModule uses in production — a raw device rejects any
        // unaligned read, and the very first probe AllocationMap makes is a 512-byte read that may not
        // be a multiple of this device's actual block size.
        using var aligned = AlignedDeviceStream.TryWrap(raw);
        Assert.True(aligned is not null, $"'{device}' would not serve a block-aligned read at offset 0 — " +
            "not readable at all (re-run elevated; confirm the path names the CONTAINER device, e.g. " +
            "/dev/rdiskN, not a volume node like /dev/rdiskNsM).");

        // The production path, not a private copy: this is the exact call CarvingModule.OpenTargetAsync
        // makes, so this test cannot silently drift from what actually ships (the bug this test itself
        // caught on the real V5 run — a raw device answers neither Length nor Seek(End) on any OS this
        // ships to, and the old test-local copy stopped at those two, same as the pre-fix production code).
        long length = DeviceLength.Probe(aligned!);
        var map = AllocationMap.Read(aligned!, length);

        // AllocationMap.Apfs.cs's own A9 check already refuses the map the instant the summed chunk-bitmap
        // free count disagrees with the space manager's declared sm_free_count — so Recognised=true here
        // IS "Σ bitmap free == sm_free_count", not a separate claim this test re-derives.
        Assert.True(map.Recognised, map.Reason);

        _out.WriteLine($"Device: {device}");
        _out.WriteLine($"Surface length: {length:N0} bytes");
        _out.WriteLine($"Map reason: {map.Reason}");
        _out.WriteLine($"Extent count: {map.Extents.Count:N0}");
        _out.WriteLine($"Total free (bitmap + free queue): {map.TotalBytes:N0} bytes");
        _out.WriteLine($"Caveat: {map.Caveat ?? "(none — every resolvable volume is unencrypted, no keylocker)"}");
        _out.WriteLine("");
        _out.WriteLine("Compare 'Total free' above to: diskutil apfs list | grep -E \"Container disk|Not Allocated\"");
        _out.WriteLine("Exact match expected on an idle container; a busy one may differ by the free-queue " +
                        "blocks diskutil does not count the same way (record the delta, do not assume a mismatch is a bug).");
    }
}
