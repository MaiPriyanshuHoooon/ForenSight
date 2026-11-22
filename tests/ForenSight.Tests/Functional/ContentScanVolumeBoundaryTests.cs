using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Round 5 (2026-11-13): a `--target /` walk read /Volumes/exFAT, including our own earlier
/// reports. The walk now stays on the selected volume(s), skips prior ForenSight run folders, and a
/// path outside every home is never labelled a user document. Synthetic mount tables and folders only.</summary>
public sealed class ContentScanVolumeBoundaryTests
{
    private static readonly (string, string)[] MacMounts =
    {
        ("/", "apfs"), ("/dev", "devfs"), ("/System/Volumes/Data", "apfs"), ("/System/Volumes/VM", "apfs"),
        ("/Volumes/exFAT", "exfat"), ("/Volumes/Sample", "apfs"), ("/System/Volumes/Data/home", "autofs"),
    };

    private static readonly Dictionary<string, string[]> MacTree = new()
    {
        ["/"] = new[] { "/Users", "/Volumes", "/System", "/dev" },
        ["/Volumes"] = new[] { "/Volumes/exFAT", "/Volumes/Sample" },
        ["/System"] = new[] { "/System/Volumes" },
        ["/System/Volumes"] = new[] { "/System/Volumes/Data", "/System/Volumes/VM" },
        ["/System/Volumes/Data"] = new[] { "/System/Volumes/Data/home", "/System/Volumes/Data/Volumes" },
        ["/System/Volumes/Data/Volumes"] = new[] { "/System/Volumes/Data/Volumes/exFAT" },   // the same exFAT mount, reached through the Data volume (real-host find)
    };

    private static IEnumerable<string> Dirs(Dictionary<string, string[]> tree, string d) => tree.GetValueOrDefault(d, Array.Empty<string>());

    [Fact]
    public void Mac_root_walk_skips_foreign_volumes_but_enters_the_system_volume_group()
    {
        var footprint = new FootprintLog();
        IEnumerable<string> Files(string d) => d switch
        {
            "/Users" => new[] { "/Users/x-doc.txt" },
            "/Volumes/exFAT" or "/System/Volumes/Data/Volumes/exFAT" or "/Volumes/Sample" or "/dev" or "/System/Volumes/Data/home" => throw new InvalidOperationException($"walked foreign mount {d}"),
            _ => Array.Empty<string>(),
        };

        var results = ContentExtractionModule.EnumerateCandidates("/", footprint, "test", HostOs.MacOS, Files, d => Dirs(MacTree, d), mounts: MacMounts);

        Assert.Contains("/Users/x-doc.txt", results);
        var line = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("Volume boundary")).Detail;
        Assert.Contains("4 other volumes were not entered", line);
        Assert.Contains("/Volumes/exFAT (exfat)", line);
        Assert.Contains("/Volumes/Sample (apfs)", line);
        Assert.Contains("/System/Volumes/Data/home (autofs)", line);
        Assert.Contains("2 mount points entered", line);
        Assert.Contains("/System/Volumes/Data (apfs)", line);
        Assert.Contains("firmlinks", line);
    }

    [Fact]
    public void A_volume_named_as_the_target_is_walked()
    {
        // The target must exist on the host running the test, so a real folder stands in for /Volumes/exFAT.
        using var dir = new TempDirectory();
        var footprint = new FootprintLog();
        var evidence = Path.Combine(dir.Path, "evidence.txt");
        var results = ContentExtractionModule.EnumerateCandidates(dir.Path, footprint, "test", HostOs.MacOS,
            d => d == dir.Path ? new[] { evidence } : Array.Empty<string>(), _ => Array.Empty<string>(), mounts: new[] { ("/", "apfs"), (dir.Path, "exfat") });

        Assert.Equal(new[] { evidence }, results);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("Volume boundary"));
    }

    [Fact]
    public void Linux_root_walk_keeps_system_partitions_and_skips_removable_network_and_fuse()
    {
        var mounts = new[]
        {
            ("/", "ext4"), ("/home", "ext4"), ("/boot/efi", "vfat"), ("/tmp", "tmpfs"),
            ("/media/u/USB", "vfat"), ("/mnt/share", "cifs"), ("/srv/nfs", "nfs4"), ("/opt/gdrive", "fuse.rclone"), ("/snap/core/1", "squashfs"),
        };
        var tree = new Dictionary<string, string[]>
        {
            ["/"] = new[] { "/home", "/boot", "/tmp", "/media", "/mnt", "/srv", "/opt", "/snap" },
            ["/boot"] = new[] { "/boot/efi" }, ["/media"] = new[] { "/media/u" }, ["/media/u"] = new[] { "/media/u/USB" },
            ["/mnt"] = new[] { "/mnt/share" }, ["/srv"] = new[] { "/srv/nfs" }, ["/opt"] = new[] { "/opt/gdrive" },
            ["/snap"] = new[] { "/snap/core" }, ["/snap/core"] = new[] { "/snap/core/1" },
        };
        var foreign = new[] { "/media/u/USB", "/mnt/share", "/srv/nfs", "/opt/gdrive", "/snap/core/1" };
        var footprint = new FootprintLog();
        IEnumerable<string> Files(string d) =>
            foreign.Contains(d) ? throw new InvalidOperationException($"walked foreign mount {d}")
            : d == "/home" ? new[] { "/home/alice-notes.txt" } : Array.Empty<string>();

        var results = ContentExtractionModule.EnumerateCandidates("/", footprint, "test", HostOs.Linux, Files, d => Dirs(tree, d), mounts: mounts);

        Assert.Contains("/home/alice-notes.txt", results);
        var line = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("Volume boundary")).Detail;
        Assert.Contains("5 other volumes were not entered", line);
        Assert.Contains("3 mount points entered", line);
        Assert.Contains("/home (ext4)", line);
    }

    [Fact]
    public void An_earlier_ForenSight_run_folder_is_never_walked_but_can_be_targeted_directly()
    {
        using var dir = new TempDirectory();
        var run = Directory.CreateDirectory(Path.Combine(dir.Path, "runs", "CF-1")).FullName;
        foreach (var m in new[] { "facts.json", "footprint.json", "SHA256SUMS.txt" })
            File.WriteAllText(Path.Combine(run, m), "{}");
        File.WriteAllText(Path.Combine(run, "api-key.txt"), "synthetic");
        var keep = Directory.CreateDirectory(Path.Combine(dir.Path, "docs")).FullName;
        File.WriteAllText(Path.Combine(keep, "note.txt"), "synthetic");
        var footprint = new FootprintLog();

        var results = ContentExtractionModule.EnumerateCandidates(dir.Path, footprint, "test", HostOs.Linux, mounts: Array.Empty<(string, string)>());

        Assert.Contains(Path.Combine(keep, "note.txt"), results);
        Assert.DoesNotContain(results, r => r.StartsWith(run, StringComparison.Ordinal));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("earlier ForenSight output folder(s)") && e.Detail.Contains(run));
        Assert.Contains(Path.Combine(run, "api-key.txt"),
            ContentExtractionModule.EnumerateCandidates(run, new FootprintLog(), "test", HostOs.Linux, mounts: Array.Empty<(string, string)>()));
    }

    [Theory]
    [InlineData("/Volumes/exFAT/runs/x.txt", true)]
    [InlineData("/mnt/usb/x.txt", true)]
    [InlineData(@"C:\stash\x.txt", true)]
    [InlineData("/Users/x/Documents/x.txt", false)]
    [InlineData("/System/Volumes/Data/Users/x/Desktop/x.txt", false)]
    [InlineData("/home/alice/x.txt", false)]
    [InlineData(@"C:\Users\bob\Desktop\x.txt", false)]
    [InlineData("Media/DCIM/x.jpg", false)]
    public void IsOutsideHome(string path, bool outside) => Assert.Equal(outside, UserFilePaths.IsOutsideHome(path));

    [Fact]
    public async Task A_hit_outside_every_home_is_not_labelled_a_user_document()
    {
        var facts = new List<Fact> { new("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/Volumes/exFAT/notes.txt", ["text_content"] = "card 4539578763621486 charged" }) };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        var hit = Assert.Single(await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None), x => x.SubArtifact == "PII Hit");

        Assert.Equal("financial identifier · confirmed · file outside a home folder", hit.Fields["severity_basis"]);
        Assert.DoesNotContain("user document", hit.Fields["severity_basis"]);
    }
}
