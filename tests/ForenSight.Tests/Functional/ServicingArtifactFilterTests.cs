using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The filter that keeps Windows component-store churn out of the three whole-volume NTFS walks.
/// Every "suppressed" name here is a real one taken from the 2026-09-01 Windows sweep's facts.json;
/// every "kept" name is the kind of user artifact the deleted-record walk exists to recover and must
/// never lose.
/// </summary>
public sealed class ServicingArtifactFilterTests
{
    [Theory]
    // Real names from the measured sweep — .cat/.manifest/.mum were 99.97% of the deleted walk.
    [InlineData("Microsoft-NXT-Infrastructure-Desktop-merged-Package~31bf3856ad364e35~arm64~~10.0.26100.1742.cat")]
    [InlineData("Microsoft-Windows-Foo.manifest")]
    [InlineData("Package_1_for_KB5034123~31bf3856ad364e35~amd64~~10.0.1.2.mum")]
    [InlineData("comctl32.dll.mui")]
    [InlineData("something.cdf-ms")]
    // Vendor component identities, which carry the publisher's strong-name key token.
    [InlineData("amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_abc")]
    [InlineData("wow64_microsoft-windows-shell_31bf3856ad364e35_10.0.1.0_none_x")]
    public void Servicing_artifacts_are_recognised(string name) =>
        Assert.True(ServicingArtifactFilter.IsServicingArtifact(name), name);

    [Theory]
    // The evidence this module exists for. If any of these ever suppress, the filter has eaten a case.
    [InlineData("statement.pdf")]
    [InlineData("passwords.txt")]
    [InlineData("wallet.dat")]
    [InlineData("IMG_20260101_120000.jpg")]
    [InlineData("ransom_note.html")]
    [InlineData("mimikatz.exe")]
    [InlineData("notes")]                       // extension-less user file
    [InlineData("my.manifest.destiny.docx")]    // "manifest" inside the name, but a .docx
    [InlineData("catalogue.xlsx")]              // starts with "cat", is not a .cat
    [InlineData("report.cat.pdf")]              // .cat mid-name, real extension is .pdf
    public void User_content_is_never_suppressed(string name) =>
        Assert.False(ServicingArtifactFilter.IsServicingArtifact(name), name);

    [Fact]
    public void The_tools_own_scratch_is_suppressed_even_with_the_opt_out()
    {
        // Self-contamination: this appeared in the measured sweep's deleted-record walk as recovered
        // "evidence". It is ours, so it is never reportable, opt-out or not.
        const string ours = "forensight-content-scratch-f0f598a1a44a4c839c401935ef234c8a";
        var run = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase) { [ours] = 0 };
        Assert.True(ServicingArtifactFilter.IsOwnArtifact(ours, run));

        var tally = new ServicingArtifactFilter.Tally(run);
        Assert.True(tally.ShouldSuppress(ours, filterServicing: false));
        Assert.Equal(1, tally.OwnArtifacts);
    }

    /// <summary>Step 18 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7: the tool's own CLI binary leaves
    /// USN journal churn on itself once extracted/executed on a target — 17 rows on the measured host,
    /// always paired 1:1 with createdump.exe. Only the exact own-binary name is excluded;
    /// createdump.exe is generic .NET crash-dump evidence that could point at any managed process,
    /// including a malicious one, and must never be swept up by this rule.</summary>
    [Fact]
    public void The_tools_own_cli_binary_is_suppressed_but_createdump_is_not()
    {
        Assert.True(ServicingArtifactFilter.IsOwnArtifact("triage.exe"));
        Assert.True(ServicingArtifactFilter.IsOwnArtifact("TRIAGE.EXE"));
        Assert.False(ServicingArtifactFilter.IsOwnArtifact("createdump.exe"));
        Assert.False(ServicingArtifactFilter.IsOwnArtifact("triage.exe.config"));

        var tally = new ServicingArtifactFilter.Tally();
        Assert.True(tally.ShouldSuppress("triage.exe", filterServicing: false));
        Assert.False(tally.ShouldSuppress("createdump.exe", filterServicing: false));
    }

    [Fact]
    public void The_opt_out_keeps_servicing_artifacts_and_the_disclosure_states_the_count()
    {
        const string servicing = "Package~31bf3856ad364e35~arm64~~10.0.26100.1742.cat";

        var off = new ServicingArtifactFilter.Tally();
        Assert.False(off.ShouldSuppress(servicing, filterServicing: false));
        Assert.Null(off.Describe("NTFS $MFT (Deleted)", kept: 1));

        var on = new ServicingArtifactFilter.Tally();
        Assert.True(on.ShouldSuppress(servicing, filterServicing: true));
        var disclosure = on.Describe("NTFS $MFT (Deleted)", kept: 42);
        Assert.NotNull(disclosure);
        Assert.Contains("1 Windows component-store", disclosure);
        Assert.Contains("42", disclosure);
        Assert.Contains("--keep-servicing-artifacts", disclosure);
    }

    [Fact]
    public void Nothing_suppressed_means_no_disclosure_so_its_absence_is_meaningful()
    {
        // Gateway #19 Q6: a report where nothing was hidden must say nothing, so silence is a signal.
        var tally = new ServicingArtifactFilter.Tally();
        Assert.False(tally.ShouldSuppress("statement.pdf", filterServicing: true));
        Assert.Null(tally.Describe("NTFS $MFT (Deleted)", kept: 1));
    }

    [Fact]
    public void Only_scratch_this_run_created_is_ours_never_a_look_alike()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/", OutputDirectory = "/o", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        };
        var ours = Path.GetFileName(ctx.NewScratchPath("forensight-browser-scratch"));
        var run = (ctx with { LabMode = true }).ScratchNamesCreated; // per-module copies share the registry
        const string other = "forensight-browser-scratch-f0f598a1a44a4c839c401935ef234c8a"; // right shape, not this run's

        Assert.True(ServicingArtifactFilter.IsOwnArtifact(ours, run));
        Assert.False(ServicingArtifactFilter.IsOwnArtifact(other, run));
        Assert.False(ServicingArtifactFilter.IsOwnArtifact(ours)); // no registry, no suppression
        Assert.True(ServicingArtifactFilter.IsInOwnScratch($@"cases\X\.forensight-scratch\{ours}\0a_History", run));
        Assert.True(ServicingArtifactFilter.IsInOwnScratch($"Volumes/USB/X/.forensight-scratch/{ours}/x", run));
        Assert.False(ServicingArtifactFilter.IsInOwnScratch($"Users/x/.forensight-scratch/{other}/secret.docx", run));
        Assert.False(ServicingArtifactFilter.IsInOwnScratch($"Users/x/{ours}/secret.docx", run)); // not under a scratch root

        var tally = new ServicingArtifactFilter.Tally(run);
        Assert.True(tally.ShouldSuppressAsset("0a_History", $"/o/.forensight-scratch/{ours}/0a_History", filterServicing: false));
        Assert.False(tally.ShouldSuppressAsset("secret.docx", $"/u/.forensight-scratch/{other}/secret.docx", filterServicing: false));
        Assert.Equal(1, tally.OwnArtifacts);
    }
}
