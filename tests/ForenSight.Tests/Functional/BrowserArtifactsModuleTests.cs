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
        var before = CountBrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Equal(before, CountBrowserScratchDirs()); // never even created a scratch dir for an unsupported OS
    }

    [Fact]
    public async Task CollectAsync_deletes_its_scratch_directory_after_completion_even_though_it_ran()
    {
        // Force HostOs.Windows while running on this macOS test host: BrowserArtifactsModule
        // supports Windows (so the module-level scratch-dir create/run/delete lifecycle
        // actually executes), but every Chrome/Edge/Brave/Vivaldi/Opera/Firefox profile path
        // it will probe is built from $HOME/AppData/... — a path shape that does not exist on
        // this Mac's real home directory — and SafariBrowserCollector gates itself off on any
        // non-macOS HostOs before touching anything. Net effect: the real scratch-dir
        // create-then-delete code path runs for real, while zero real personal browser data on
        // this dev/CI machine is ever touched (test-engineer mandate: no real case/user data).
        var context = NewContext(HostOs.Windows);
        var before = CountBrowserScratchDirs();

        var facts = await new BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts); // no matching profiles found under this host's real (non-Windows-shaped) home
        Assert.Equal(before, CountBrowserScratchDirs()); // the scratch dir it DID create was fully removed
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

    private static int CountBrowserScratchDirs() =>
        Directory.GetDirectories(Path.GetTempPath(), "forensight-browser-scratch-*").Length;
}
