using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

public class FullDiskAccessTests
{
    [Fact]
    public void Check_is_Unknown_off_macOS()
    {
        if (OperatingSystem.IsMacOS()) return;
        Assert.Equal(FullDiskAccessStatus.Unknown, FullDiskAccess.Check());
    }

    [Fact]
    public void Map_translates_read_outcomes()
    {
        Assert.Equal(FullDiskAccessStatus.Granted, FullDiskAccess.Map(() => { }));
        Assert.Equal(FullDiskAccessStatus.Denied, FullDiskAccess.Map(() => throw new UnauthorizedAccessException()));
        Assert.Equal(FullDiskAccessStatus.Unknown, FullDiskAccess.Map(() => throw new IOException()));
    }

    [Fact]
    public void Probe_lists_a_readable_Safari_folder_as_Granted()
    {
        var home = Directory.CreateTempSubdirectory().FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(home, "Library", "Safari"));
            Assert.Equal((FullDiskAccessStatus.Granted, Path.Combine(home, "Library", "Safari")), FullDiskAccess.Probe(home));
        }
        finally { Directory.Delete(home, true); }
    }

    [Fact]
    public void Disclosures_drain_into_the_footprint_once()
    {
        FullDiskAccess.Disclose("probe read of /x -> Granted");
        var log = new FootprintLog();
        FullDiskAccess.DrainInto(log);
        Assert.Contains(log.Snapshot(), e => e.Detail == "probe read of /x -> Granted");
        var again = new FootprintLog();
        FullDiskAccess.DrainInto(again);
        Assert.Empty(again.Snapshot());
    }

    [Fact]
    public void Check_off_macOS_reads_and_discloses_nothing()
    {
        if (OperatingSystem.IsMacOS()) return;
        FullDiskAccess.Check();
        var log = new FootprintLog();
        FullDiskAccess.DrainInto(log);
        Assert.DoesNotContain(log.Snapshot(), e => e.Detail.Contains("Full Disk Access preflight"));
    }
}
