using ForenSight.Core;
using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

// D1: audit.log.1 held ~90% of a real host's audit history and was never read; these pin the fix at the reader.
public class LinuxRotatedLogTests
{
    private static CollectionContext Context(FootprintLog footprint, string dir) => new()
    {
        TargetPath = dir, OutputDirectory = dir, Footprint = footprint, Progress = new ProgressBroadcaster(),
    };

    [Xunit.Fact]
    public void Reads_the_rotated_sibling_first_and_each_file_keeps_its_own_path()
    {
        using var temp = new TempDirectory();
        var active = Path.Combine(temp.Path, "audit.log");
        File.WriteAllText(active + ".1", "old-a\nold-b");
        File.WriteAllText(active, "new-a");
        var footprint = new FootprintLog();

        var files = LinuxTextLogReader.ReadWithRotatedSibling("m", Context(footprint, temp.Path), active, "Audit", 1000);

        Assert.Equal(new[] { active + ".1", active }, files.Select(f => f.Path));
        Assert.Equal(new[] { "old-a", "old-b" }, files[0].Lines);
        Assert.Equal(new[] { "new-a" }, files[1].Lines);
    }

    [Xunit.Fact]
    public void Older_plain_text_and_gzipped_rotations_are_counted_not_silently_ignored()
    {
        // auditd keeps audit.log.2/.3 as PLAIN text (num_logs); a gz-only count told the examiner none existed.
        using var temp = new TempDirectory();
        var active = Path.Combine(temp.Path, "audit.log");
        File.WriteAllText(active, "x");
        File.WriteAllText(active + ".1", "y");
        File.WriteAllText(active + ".2", "z");
        File.WriteAllText(active + ".3", "z");
        File.WriteAllText(active + ".4.gz", "z");
        var footprint = new FootprintLog();

        LinuxTextLogReader.ReadWithRotatedSibling("m", Context(footprint, temp.Path), active, "Audit", 1000);

        var line = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("OLDER rotated"));
        Assert.Contains("3 OLDER rotated file(s) were NOT read (2 plain-text, 1 gzipped)", line.Detail);
    }

    [Xunit.Fact]
    public void A_host_with_no_rotation_still_reads_the_active_file()
    {
        using var temp = new TempDirectory();
        var active = Path.Combine(temp.Path, "syslog");
        File.WriteAllText(active, "only");

        var files = LinuxTextLogReader.ReadWithRotatedSibling("m", Context(new FootprintLog(), temp.Path), active, "Syslog", 1000);

        Assert.Equal(active, Assert.Single(files).Path);
    }
}
