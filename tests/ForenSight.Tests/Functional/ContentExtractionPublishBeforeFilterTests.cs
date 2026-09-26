using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// THE DEFECT THIS PINS, measured on the W11 real-host sweep 2026-09-21.
///
/// ContentExtractionModule published every fact to the store DURING its walk (for live progress and
/// so a late failure could not lose the whole module), then filtered afterwards. ScanRunner
/// de-duplicates published facts by REFERENCE, and both filters produce new instances — a stamped
/// fact is <c>fact with { Fields = ... }</c>, and a dropped fact simply never comes back. So the
/// unstamped original stayed in the store, the noise drop removed only the stamped copy, and the
/// rule was inert.
///
/// What that cost: W-VENDORROOT stamped 5,454 Document Content records, and 1,019 rows under
/// Program Files / ProgramData shipped anyway — 72% of the whole artifact was vendor payload. 286
/// paths appeared TWICE in one exhibit, every one of them once stamped and once not.
///
/// The invariant that makes it impossible to reintroduce: EVERY published fact must be
/// reference-identical to one the module returns. Publish a fact and rewrite it later and this
/// fails, which is exactly the shape of the bug.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class ContentExtractionPublishBeforeFilterTests
{
    private static CollectionContext NewContext(string targetPath, List<Fact> published) => new()
    {
        TargetPath = targetPath,
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOsDetector.Current,
        LabMode = true,
        ContentExtractionEnabled = true,
        SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
        PublishFacts = batch => { lock (published) published.AddRange(batch); },
    };

    [Fact]
    public async Task Every_published_fact_is_one_the_module_also_returns_by_reference()
    {
        using var dir = new TempDirectory();
        // A readable document, and a file that yields no text at all — the second is the one the
        // textless filter withholds, and the one that used to be published before being dropped.
        File.WriteAllText(Path.Combine(dir.Path, "note.txt"), "the quick brown fox jumps over the lazy dog");
        File.WriteAllText(Path.Combine(dir.Path, "empty.txt"), "   ");
        File.WriteAllText(Path.Combine(dir.Path, "blank.txt"), string.Empty);

        var published = new List<Fact>();
        var returned = await new ContentExtractionModule()
            .CollectAsync(NewContext(dir.Path, published), CancellationToken.None);

        var orphans = published.Where(p => !returned.Any(r => ReferenceEquals(r, p))).ToList();

        Assert.True(orphans.Count == 0,
            $"{orphans.Count} fact(s) were published but are not among the {returned.Count} the module "
            + "returned. A published fact that the module later filtered or rewrote stays in the store "
            + "forever: ScanRunner de-duplicates by reference. Paths: "
            + string.Join(", ", orphans.Take(5).Select(o => o.Fields.GetValueOrDefault("path"))));
        Assert.NotEmpty(returned);
    }

    /// <summary>The same invariant stated from the other side: a file yielding no text must never be
    /// published at all, rather than published and then dropped from the returned list.</summary>
    [Fact]
    public async Task A_textless_file_is_never_published_in_the_first_place()
    {
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, "keep.txt"), "actual readable content here");
        File.WriteAllText(Path.Combine(dir.Path, "nothing.txt"), "    \n\t  ");

        var published = new List<Fact>();
        await new ContentExtractionModule().CollectAsync(NewContext(dir.Path, published), CancellationToken.None);

        Assert.DoesNotContain(published, f =>
            (f.Fields.GetValueOrDefault("path") ?? string.Empty).EndsWith("nothing.txt", StringComparison.Ordinal));
    }
}
