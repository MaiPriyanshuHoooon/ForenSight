using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Finder's Trash merges each volume's .Trashes/&lt;uid&gt;; the output volume and AppleDouble sidecars are skipped.</summary>
public sealed class VolumeTrashTests
{
    [Fact]
    public void Reads_other_volumes_trash_skips_the_output_volume_symlinks_and_sidecars()
    {
        if (!OperatingSystem.IsMacOS()) return; // /Volumes/.Trashes is a macOS layout; symlinks need privilege on Windows runners
        using var root = new TempDirectory();
        var usb = Path.Combine(root.Path, "USB", ".Trashes", "501");
        Directory.CreateDirectory(usb);
        File.WriteAllText(Path.Combine(usb, "plans.docx"), "x");
        File.WriteAllText(Path.Combine(usb, "._plans.docx"), "appledouble");
        var evidence = Path.Combine(root.Path, "Evidence", ".Trashes", "501");
        Directory.CreateDirectory(evidence);
        File.WriteAllText(Path.Combine(evidence, "examiner.txt"), "x");
        Directory.CreateSymbolicLink(Path.Combine(root.Path, "Macintosh HD"), Path.Combine(root.Path, "USB"));

        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.Combine(root.Path, "Evidence", "cases", "c1"),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.MacOS,
        };
        var facts = new List<Fact>();

        RecycleTrashCollector.CollectVolumeTrashes("crossplatform.deletedfiles", context, facts, CancellationToken.None, root.Path);

        var item = Assert.Single(facts);
        Assert.Equal("plans.docx", item.Fields["deleted_name"]);
        Assert.Equal($"uid 501 on {Path.Combine(root.Path, "USB")}", item.Fields["user_home"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("holds this scan's output folder"));
    }
}
