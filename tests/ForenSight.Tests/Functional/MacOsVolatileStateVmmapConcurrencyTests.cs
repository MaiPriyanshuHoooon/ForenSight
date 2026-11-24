using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/manual/13-architecture.md §13.7a — vmmap over the top-RSS pids now runs concurrently
/// (<see cref="MacOsVolatileStateCollector.VmmapRunner"/> test seam, no real process spawned).
/// Proves the RSS-descending output order survives even when a LATER pid's vmmap finishes first.
/// </summary>
public sealed class MacOsVolatileStateVmmapConcurrencyTests
{
    private static string VmmapOutput(string virt, string res, string dirty, string swap) =>
        $"TOTAL    {virt}    {res}    {dirty}    {swap}\n";

    [Fact]
    public async Task Result_order_matches_pid_input_order_even_when_a_later_pid_finishes_first()
    {
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "",
            OutputDirectory = "",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = "",
        };

        // pid 100 is first (heaviest RSS) but its vmmap is held back until pid 200 (second, lighter)
        // has already returned — the buggy serial-order assumption would put 200 first in output.
        var pid200Finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<(int, string, string)> Runner(int pid, CancellationToken ct)
        {
            if (pid == 100)
            {
                // Bounded: a serial regression fails with a timeout instead of hanging the suite.
                await pid200Finished.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
                return (0, VmmapOutput("1G", "500M", "10M", "0"), "");
            }

            var result = (0, VmmapOutput("2G", "300M", "5M", "0"), "");
            pid200Finished.SetResult();
            return result;
        }

        var pids = new List<int> { 100, 200 };
        var facts = await MacOsVolatileStateCollector.CollectVmmapAsync(
            "test.module", context, pids, CancellationToken.None, Runner);

        Assert.Equal(2, facts.Count);
        Assert.Equal("100", facts[0].Fields["pid"]);
        Assert.Equal("200", facts[1].Fields["pid"]);
    }

    [Fact]
    public async Task A_denied_pid_is_skipped_without_disturbing_the_others_slot()
    {
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "",
            OutputDirectory = "",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = "",
        };

        Task<(int, string, string)> Runner(int pid, CancellationToken ct) => pid == 100
            ? Task.FromResult((1, "", "operation not permitted"))
            : Task.FromResult((0, VmmapOutput("2G", "300M", "5M", "0"), ""));

        var pids = new List<int> { 100, 200 };
        var facts = await MacOsVolatileStateCollector.CollectVmmapAsync(
            "test.module", context, pids, CancellationToken.None, Runner);

        var fact = Assert.Single(facts);
        Assert.Equal("200", fact.Fields["pid"]);
    }
}
