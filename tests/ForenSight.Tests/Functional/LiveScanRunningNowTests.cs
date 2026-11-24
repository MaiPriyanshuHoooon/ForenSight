using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/manual/13-architecture.md §13.7a test 15 — the GUI end of the parallel scheduler. Two collectors
/// held open at once via a real <see cref="ScanRunner"/> run (<see cref="ScanSession.MaxParallelModules"/>
/// forces the cap so this never depends on the test host's disk type), driven through the real
/// <see cref="LiveScanViewModel"/> exactly as <c>LiveScanStreamingTests</c> does.
/// </summary>
[Collection("CliIntegrity")]
[Trait("RequiresBoundMedia", "true")]
public sealed class LiveScanRunningNowTests
{
    public LiveScanRunningNowTests() => HeadlessAvaloniaBoot.Ensure();

    /// <summary>Blocks inside CollectAsync until released, honouring cancellation the way a real
    /// collector's cooperative check does — <see cref="ManualResetEventSlim.Wait(TimeSpan,CancellationToken)"/>
    /// throws <see cref="OperationCanceledException"/> the instant Skip cancels its linked token.</summary>
    private sealed class Blocking : ICollectorModule
    {
        public required string Id { get; init; }
        public string DisplayName => Id;
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public readonly ManualResetEventSlim Started = new();
        public readonly ManualResetEventSlim MayFinish = new();

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            context.Progress.SetActivity("working");
            Started.Set();
            MayFinish.Wait(TimeSpan.FromSeconds(30), cancellationToken);
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    /// <summary>Starts and finishes at once — usually between two poll ticks, so the GUI never sees it running.</summary>
    private sealed class Instant : ICollectorModule
    {
        public required string Id { get; init; }
        public string DisplayName => Id;
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public readonly ManualResetEventSlim Ran = new();

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            Ran.Set();
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    [Fact]
    public async Task Two_running_rows_and_a_targeted_skip_flips_only_that_one()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var licenseDir = Path.Combine(scratch.Path, "licence");
        Directory.CreateDirectory(licenseDir);

        // Real, entitled module ids (as ScanRunnerModuleSkipTests uses) — a made-up id fails the
        // per-dispatch entitlement re-check (LicenseGate.ReVerifyEntitled) and never starts at all.
        var a = new Blocking { Id = "crossplatform.osmetrics" };
        var b = new Blocking { Id = "crossplatform.contentextraction" };
        var c = new Instant { Id = "crossplatform.filecategory" }; // dispatched once A's slot frees
        var session = new ScanSession
        {
            SelectedModules = new ICollectorModule[] { a, b, c },
            TargetPath = target,
            OutputDirectory = Path.Combine(scratch.Path, "output"),
            CaseNumber = "2026-CF-0002",
            MaxParallelModules = 2,
        };
        session.SetLicensePath(await DevLicense.IssueAsync(Path.Combine(licenseDir, "valid.forensight")));

        var vm = new LiveScanViewModel(session);
        Avalonia.Threading.Dispatcher.UIThread.Invoke(vm.Start); // Start touches UI-affine command subscribers

        Assert.True(a.Started.Wait(TimeSpan.FromSeconds(60)), "module A never started");
        Assert.True(b.Started.Wait(TimeSpan.FromSeconds(60)), "module B never started");

        try
        {
            // Both rows present at once — the whole point of the parallel scheduler reaching the GUI.
            PumpUntil(vm, () => vm.RunningNow.Count == 2, "both modules never showed as running at once");
            Assert.All(vm.ModuleChecklist.Where(m => m.Id == a.Id || m.Id == b.Id), m => Assert.True(m.IsRunning));

            // A targeted skip touches ONLY its own row.
            Assert.True(vm.SkipModuleCommand.CanExecute(a.Id));
            Avalonia.Threading.Dispatcher.UIThread.Invoke(() => vm.SkipModuleCommand.Execute(a.Id)); // command notify is UI-affine
            var rowA = vm.ModuleChecklist.Single(m => m.Id == a.Id);
            var rowB = vm.ModuleChecklist.Single(m => m.Id == b.Id);
            Assert.True(rowA.IsSkipping);
            Assert.False(rowB.IsSkipping);

            // A leaves the running set once its cooperative cancellation actually lands; B is untouched.
            PumpUntil(vm, () => rowA.IsComplete, "the skipped module never left the running set");
            Assert.True(rowB.IsRunning);
            Assert.DoesNotContain(vm.RunningNow, r => r.Id == a.Id);
            Assert.Contains(vm.RunningNow, r => r.Id == b.Id);

            // A module that ran and ended between ticks must still flip to Complete while the scan goes on.
            Assert.True(c.Ran.Wait(TimeSpan.FromSeconds(30)), "module C never ran");
            var rowC = vm.ModuleChecklist.Single(m => m.Id == c.Id);
            PumpUntil(vm, () => rowC.IsComplete, "a module that finished between ticks stayed Pending");
            Assert.True(rowB.IsRunning);
        }
        finally
        {
            b.MayFinish.Set();
        }

        PumpUntil(vm, () => !vm.IsRunning, "the scan never finished");
        vm.Shutdown();
    }

    /// <summary>Same pump-the-real-tick pattern as <c>LiveScanStreamingTests.PumpUntil</c> —
    /// DispatcherTimer does not fire under the headless dispatcher the UI tests run on.</summary>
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
