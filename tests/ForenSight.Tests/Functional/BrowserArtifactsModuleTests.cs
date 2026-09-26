using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Parent-module contract tests for Browser Artifacts (docs/gateways/browser-artifacts.md):
/// the ephemeral scratch-directory lifecycle (§5 #2 — copies live only in scratch, deleted
/// before the module returns) and the runtime-OS-gating contract (§4) that every sub-collector
/// and the parent must honor.
/// </summary>
public sealed class BrowserArtifactsModuleTests
{
    [Fact]
    public async Task CollectAsync_returns_empty_and_creates_no_scratch_directory_on_an_unsupported_host()
    {
        var context = NewContext(HostOs.Unknown);
        var before = BrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(BrowserScratchDirs().Except(before)); // never even created a scratch dir for an unsupported OS
    }

    [Fact]
    public async Task CollectAsync_deletes_its_scratch_directory_after_completion_even_though_it_ran()
    {
        // Off-Windows only: the forced-Windows probe path $HOME/AppData/... does not exist here, so the scratch create-then-delete runs for real while no personal browser data is touched.
        // On a real Windows host that path IS the live user profile, so this would read actual Edge/Chrome data — banned by the no-real-user-data rule; Windows scratch lifecycle is covered by the CLI integrity fixtures' synthetic HOME instead.
        if (OperatingSystem.IsWindows())
            return;

        var context = NewContext(HostOs.Windows);
        var before = BrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts); // no matching profiles found under this host's real (non-Windows-shaped) home
        Assert.Empty(BrowserScratchDirs().Except(before)); // the scratch dir it DID create was fully removed
    }

    // ---- Safari sub-collector: runtime OS gating (§4) --------------------------------------
    [Theory]
    [InlineData(HostOs.Windows)]
    [InlineData(HostOs.Linux)]
    public async Task Safari_subcollector_returns_empty_and_clean_on_a_non_macOS_host(HostOs hostOs)
    {
        using var scratch = new TempDirectory();
        var context = NewContext(hostOs);

        var facts = await SafariBrowserCollector.CollectAsync("test.browser", scratch.Path, context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(context.Footprint.Snapshot()); // clean skip — no probing, no logged side effect, no throw
    }

    private static CollectionContext NewContext(HostOs hostOs)
    {
        // Browser Artifacts never reads TargetPath (it discovers browser profile homes itself)
        // and never writes to OutputDirectory directly (the report generator does, later) — a
        // shared placeholder path is fine here, nothing under it is actually touched.
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = hostOs,
        };
    }

    // A set, not a count: temp is shared with every test running in parallel, and another test's own
    // scratch dir vanishing mid-assertion made a count comparison fail on win-x64 with nothing wrong.
    private static HashSet<string> BrowserScratchDirs() =>
        Directory.GetDirectories(Path.GetTempPath(), "forensight-browser-scratch-*").ToHashSet(StringComparer.Ordinal);
}
