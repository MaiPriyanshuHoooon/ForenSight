using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The GUI end of live telemetry, driven through the real <see cref="LiveScanViewModel"/> and the
/// real <see cref="ScanRunner"/> — not the broadcaster in isolation.
///
/// A collector's facts used to reach the store only when CollectAsync returned, and the log only
/// carried phase transitions, so a module that ran for an hour left the fact grid, the counters and
/// the status line frozen for an hour and then jumped. This asserts all three MOVE WHILE THE
/// COLLECTOR IS STILL RUNNING, which is the only form of the claim worth making.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class LiveScanStreamingTests
{
    public LiveScanStreamingTests() => HeadlessAvaloniaBoot.Ensure();

    /// <summary>Emits facts in batches and blocks until the test releases it, so the assertions run
    /// at a moment when CollectAsync provably has not returned.</summary>
    private sealed class SlowStreamingCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "OS Artifacts";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public readonly ManualResetEventSlim Emitted = new();
        public readonly ManualResetEventSlim MayFinish = new();

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var all = new List<Fact>();
            for (var i = 0; i < 5; i++)
            {
                var fact = new Fact(Id, "Streamed Sub-Artifact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["n"] = i.ToString() });
                all.Add(fact);
                context.PublishFacts(new[] { fact });
                context.Progress.SetActivity($"streaming item {i}");
                context.Progress.ReportItems(1);
            }
            Emitted.Set();
            MayFinish.Wait(TimeSpan.FromSeconds(30), cancellationToken);
            return Task.FromResult<IReadOnlyList<Fact>>(all);
        }
    }

    [Fact]
    public async Task Facts_counters_status_and_log_all_move_while_the_collector_is_still_running()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var licenseDir = Path.Combine(scratch.Path, "licence");
        Directory.CreateDirectory(licenseDir);

        var collector = new SlowStreamingCollector();
        var session = new ScanSession
        {
            SelectedModules = new ICollectorModule[] { collector },
            TargetPath = target,
            OutputDirectory = Path.Combine(scratch.Path, "output"),
            CaseNumber = "2026-CF-0001",
        };
        session.SetLicensePath(await DevLicense.IssueAsync(Path.Combine(licenseDir, "valid.forensight")));

        var vm = new LiveScanViewModel(session);
        Avalonia.Threading.Dispatcher.UIThread.Invoke(vm.Start); // Start touches UI-affine command subscribers

        // The collector has emitted everything it is going to and is now parked inside CollectAsync.
        Assert.True(collector.Emitted.Wait(TimeSpan.FromSeconds(60)), "the collector never ran");

        try
        {
            // Every one of these is asserted with the collector still inside CollectAsync.
            PumpUntil(vm, () => vm.Activity.Sum(a => a.Count) >= 5,
                "the live fact grid never showed the facts the collector published");
            PumpUntil(vm, () => vm.ItemsProcessed >= 5, "the items counter never moved");
            PumpUntil(vm, () => vm.ActivityDetail.StartsWith("streaming item", StringComparison.Ordinal),
                "the status line never showed what the collector was doing");
            PumpUntil(vm, () => vm.LogLines.Any(l => l.Contains("streaming item", StringComparison.Ordinal)),
                "the log never received an activity line");

            Assert.True(vm.IsRunning, "the collector should still be running — the assertions above are worthless otherwise");
            Assert.Contains("OS Artifacts", vm.StatusHeadline);
        }
        finally
        {
            collector.MayFinish.Set();
        }

        PumpUntil(vm, () => !vm.IsRunning, "the scan never finished");
        vm.Shutdown();
    }

    /// <summary>Waits for a condition, driving the view model's real poll tick each time round.
    /// The tick is normally fired by a DispatcherTimer, which does not run under the headless
    /// dispatcher — verified — so the test supplies the beat and the pump itself is the real one.</summary>
    private static void PumpUntil(LiveScanViewModel vm, Func<bool> condition, string because, int timeoutMs = 30_000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline)
                throw new TimeoutException(because);
            Avalonia.Threading.Dispatcher.UIThread.Post(vm.PumpForTest);
            Thread.Sleep(10);
        }
    }
}
