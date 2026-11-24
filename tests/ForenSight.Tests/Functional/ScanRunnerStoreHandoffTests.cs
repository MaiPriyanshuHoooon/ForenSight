using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #17 (docs/decisions/gui-live-scan-facts-grid.md §5.2 item 2): <see cref="ScanRunner.RunAsync"/>
/// accepts an optional caller-supplied <see cref="EphemeralFactStore"/> so the store outlives one call
/// and the GUI can poll it on a timer while the scan is still running.
///
/// Two guarantees are load-bearing and are what these tests hold down:
/// (a) a caller-supplied store is NOT disposed by RunAsync and IS readable, with real partial data, from
///     another thread while the scan is mid-flight;
/// (b) the CLI path (no store supplied) is unchanged — same facts, same facts.json bytes, and the
///     internally-constructed store is still disposed/wiped inside the call.
/// </summary>
public sealed class ScanRunnerStoreHandoffTests
{
    private static Fact MakeFact(string moduleId, string sub) => new(
        moduleId, sub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["marker"] = moduleId });

    /// <summary>Returns immediately with one fact — the "already collected" data a mid-flight poll must see.</summary>
    private sealed class FastCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Fast";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
            => Task.FromResult<IReadOnlyList<Fact>>(new[] { MakeFact(Id, "Fast Fact") });
    }

    /// <summary>Blocks inside CollectAsync until the test releases it — this is the "scan is still running" window.</summary>
    private sealed class GatedCollector : ICollectorModule
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Id => "crossplatform.filecategory";
        public string DisplayName => "Gated";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task Entered => _entered.Task;
        public void Release() => _release.TrySetResult();

        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            _entered.TrySetResult();
            await _release.Task;
            return new[] { MakeFact(Id, "Gated Fact") };
        }
    }

    private static Task<ScanRunResult> RunAsync(
        IReadOnlyList<ICollectorModule> modules, string target, string output, EphemeralFactStore? store)
        => ScanRunner.RunAsync(
            modules, Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, store: store);

    [Fact]
    public async Task Caller_supplied_store_is_readable_mid_scan_and_is_not_disposed_by_RunAsync()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var gated = new GatedCollector();
        var store = new EphemeralFactStore();
        try
        {
            var run = RunAsync(new ICollectorModule[] { new FastCollector(), gated }, target, output, store);

            // The scan is now parked inside the second collector — the first collector's facts are
            // already in the store. This is exactly the GUI's DispatcherTimer situation: read from a
            // DIFFERENT thread while ScanRunner's loop still owns the writing side.
            await gated.Entered;
            Assert.False(run.IsCompleted);

            var midFlight = await Task.Run(() => store.All());
            Assert.Single(midFlight);
            Assert.Equal("Fast Fact", midFlight[0].SubArtifact);

            gated.Release();
            var result = await run;

            // Not disposed: the store is still queryable AND writable after RunAsync returned.
            // (A disposed store throws on both — see EphemeralFactStoreTests.)
            var afterRun = store.All();
            Assert.Equal(2, afterRun.Count);
            Assert.Equal(result.Facts.Count, afterRun.Count);
            store.Add(MakeFact("test.post-run", "Still Alive"));
            Assert.Equal(3, store.All().Count);
        }
        finally
        {
            gated.Release(); // never leave the scan task parked if an assert above blew up
            store.Dispose(); // caller owns disposal — the whole point of the hand-off
        }
    }

    [Fact]
    public async Task No_store_supplied_is_unchanged__same_facts_and_byte_identical_facts_json()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        var cliOutput = Path.Combine(scratch.Path, "cli-output");
        var guiOutput = Path.Combine(scratch.Path, "gui-output");

        // CLI path: no store argument at all — the pre-Gateway-#17 call shape.
        var cli = await ScanRunner.RunAsync(
            new ICollectorModule[] { new FastCollector() }, Array.Empty<IAnalyzerModule>(),
            target, cliOutput, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        using var handedIn = new EphemeralFactStore();
        var gui = await RunAsync(new ICollectorModule[] { new FastCollector() }, target, guiOutput, handedIn);

        // The hand-off changes WHO owns the store, never what the scan produces.
        Assert.Equal(cli.Facts.Count, gui.Facts.Count);
        Assert.Equal(
            await File.ReadAllBytesAsync(cli.FactsPath),
            await File.ReadAllBytesAsync(gui.FactsPath));
    }

    [Fact]
    public async Task Store_disposed_mid_scan_by_caller_fails_cleanly_and_never_hangs()
    {
        // Mirrors LiveScanViewModel.Shutdown() firing mid-scan (GUI window closed while a scan is
        // running): Shutdown() now cancels the CancellationTokenSource before disposing the
        // caller-supplied store, but cancellation is cooperative, not immediate — a collector parked
        // mid-CollectAsync (like GatedCollector here) won't observe it until its next check, so the
        // background ScanRunner.RunAsync task can still touch a store its owner just tore down. This
        // test drops the store straight to Dispose() with no Cancel() at all, i.e. the worst case of
        // that race window. This must never deadlock the scan task, and the run must surface the
        // dispose race as a real exception rather than silently emitting a partial/corrupt result.
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var gated = new GatedCollector();
        var store = new EphemeralFactStore();
        var run = RunAsync(new ICollectorModule[] { new FastCollector(), gated }, target, output, store);

        await gated.Entered;
        store.Dispose(); // the exact race: owner disposes while the scan is still parked mid-collection
        gated.Release();

        var winner = await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(10)));
        Assert.Same(run, winner); // the delay winning would mean the scan task hung instead of finishing

        await Assert.ThrowsAnyAsync<Exception>(() => run);
    }

    [Fact]
    public async Task CaseNumber_passed_to_RunAsync_lands_in_result_Metadata()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new FastCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "CASE-2026-001");

        Assert.Equal("CASE-2026-001", result.Metadata.CaseNumber);
    }

    [Fact]
    public async Task CaseNumber_omitted_leaves_Metadata_CaseNumber_null()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new FastCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        Assert.Null(result.Metadata.CaseNumber);
    }

    [Fact]
    public async Task Store_survives_concurrent_read_while_write()
    {
        // The gap this closes: one SqliteConnection served both Add and All with no serialization, and
        // a ":memory:" database cannot be reached from a second connection. Interleaving an All() reader
        // with an INSERT on that one connection corrupts Microsoft.Data.Sqlite's managed connection
        // bookkeeping — observed without the lock as a NullReferenceException out of
        // SqliteConnection.Close(), plus reader-side throws. Gateway #17's live poll IS that interleaving.
        //
        // Asymmetric by nature: WITH the store's lock this is deterministic (measured 5/5 passes, ~220ms).
        // WITHOUT it, it fails probabilistically (~1 in 3-5 runs) — so it never false-fails on correct
        // code, and a reintroduced race is caught within a few CI runs instead of in the field.
        using var store = new EphemeralFactStore();
        var errors = 0;
        var writerDone = false;

        var writer = Task.Run(() =>
        {
            for (var i = 0; i < 20_000; i++)
                store.Add(MakeFact("test.writer", "Fact " + i));
            Volatile.Write(ref writerDone, true);
        });

        // Four concurrent pollers, iteration-capped so the test stays bounded regardless of scheduling.
        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            var lastSeen = 0;
            for (var n = 0; n < 400 && !Volatile.Read(ref writerDone); n++)
            {
                try
                {
                    var snapshot = store.All();
                    // A snapshot must never go backwards or contain a half-written row.
                    if (snapshot.Count < lastSeen || snapshot.Any(f => f.ModuleId != "test.writer"))
                        Interlocked.Increment(ref errors);
                    lastSeen = snapshot.Count;
                }
                catch
                {
                    Interlocked.Increment(ref errors);
                }
            }
        })).ToArray();

        await Task.WhenAll(readers.Append(writer)); // also surfaces any writer-thread exception
        Assert.Equal(0, errors);
        Assert.Equal(20_000, store.All().Count);
    }
}
