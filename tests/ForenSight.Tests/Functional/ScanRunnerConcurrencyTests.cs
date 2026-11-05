using System.Collections.Concurrent;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>docs/PLAN-PARALLEL-SCAN.md §7 — the parallel collector scheduler. Concurrency is proven
/// with TaskCompletionSource barriers, never with timing; every wait is bounded.</summary>
public sealed class ScanRunnerConcurrencyTests
{
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(15);

    private delegate Task<IReadOnlyList<Fact>> Body(Fake self, CollectionContext context, CancellationToken token);

    private sealed class Fake(string id, ModuleLoad load = ModuleLoad.None, Body? body = null) : ICollectorModule
    {
        public string Id => id;
        public string DisplayName => "Fake " + id;
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public ModuleLoad LoadFor(CollectionContext context) => load;

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            body is null ? Task.FromResult<IReadOnlyList<Fact>>(new[] { One(id) }) : body(this, context, cancellationToken);
    }

    private static Fact One(string moduleId, int n = 0) =>
        new(moduleId, "Sub", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["n"] = n.ToString() });

    /// <summary>Counts how many tracked bodies run at once and records start/end order.</summary>
    private sealed class Tracker
    {
        private int _current;
        public int Peak;
        private long _seq;
        public readonly ConcurrentQueue<(string Id, string Edge, long Seq)> Events = new();

        public async Task<IReadOnlyList<Fact>> Run(string id, Func<Task>? during = null)
        {
            var now = Interlocked.Increment(ref _current);
            InterlockedMax(ref Peak, now);
            Events.Enqueue((id, "start", Interlocked.Increment(ref _seq)));
            try
            {
                // Yield so an overlapping sibling has a chance to start; not relied on for correctness.
                await Task.Delay(30);
                if (during is not null)
                    await during();
                return new[] { One(id) };
            }
            finally
            {
                Events.Enqueue((id, "end", Interlocked.Increment(ref _seq)));
                Interlocked.Decrement(ref _current);
            }
        }

        private static void InterlockedMax(ref int target, int value)
        {
            int seen;
            while ((seen = Volatile.Read(ref target)) < value && Interlocked.CompareExchange(ref target, value, seen) != seen) { }
        }
    }

    private sealed class Run : IDisposable
    {
        private readonly TempDirectory _scratch = new();
        public string Target => Path.Combine(_scratch.Path, "target");
        public string Output => Path.Combine(_scratch.Path, "output");
        public readonly FootprintLog Footprint = new();
        public readonly ProgressBroadcaster Progress = new();

        public Run() => Directory.CreateDirectory(Target);

        public Task<ScanRunResult> Go(IReadOnlyList<ICollectorModule> modules, int? cap = null,
            ModuleSkipControl? skip = null, CancellationToken token = default, int? workers = null, RotationalMediaProbe? probe = null) =>
            ScanRunner.RunAsync(modules, Array.Empty<IAnalyzerModule>(), Target, Output, labMode: false, Progress, Footprint,
                token, licenseGate: UnenforcedLicenseGate.Instance, skipControl: skip, maxParallelModules: cap,
                workerThreads: workers, rotationalMediaProbe: probe);

        public void Dispose() => _scratch.Dispose();
    }

    private static Body Meet(TaskCompletionSource mine, TaskCompletionSource other) => async (self, _, _) =>
    {
        mine.TrySetResult();
        await other.Task.WaitAsync(Bound); // times out (and fails the module) if the two never overlap
        return new[] { One(self.Id) };
    };

    // ---- 1: real concurrency ----------------------------------------------------------------------

    [Fact]
    public async Task Two_light_modules_run_at_the_same_time()
    {
        using var run = new Run();
        TaskCompletionSource a = new(TaskCreationOptions.RunContinuationsAsynchronously), b = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var result = await run.Go(new ICollectorModule[] { new Fake("t.a", body: Meet(a, b)), new Fake("t.b", body: Meet(b, a)) });

        Assert.Equal(new[] { "t.a", "t.b" }, result.Metadata.ModulesRun.Select(m => m.Id));
        Assert.All(result.Metadata.ModulesRun, m => Assert.Null(m.IncompleteReason));
    }

    // ---- 2: output order is registry order, not completion order -----------------------------------

    [Fact]
    public async Task Module_finishing_last_is_still_listed_and_written_first()
    {
        using var run = new Run();
        var bDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = new Fake("t.first", body: async (self, ctx, _) =>
        {
            await bDone.Task.WaitAsync(Bound);
            // Wait for the scheduler to record t.second's finish, so the footprint order below is deterministic.
            var deadline = DateTime.UtcNow + Bound;
            while (!ctx.Footprint.Snapshot().Any(e => e.Detail.StartsWith("Collector 'Fake t.second' finished", StringComparison.Ordinal)))
            {
                if (DateTime.UtcNow > deadline) throw new TimeoutException("t.second never recorded its finish");
                await Task.Delay(10);
            }
            return new[] { One(self.Id, 1), One(self.Id, 2) };
        });
        var second = new Fake("t.second", body: (self, _, _) =>
        {
            bDone.TrySetResult();
            return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id, 3) });
        });

        var result = await run.Go(new ICollectorModule[] { first, second });

        Assert.Equal(new[] { "t.first", "t.second" }, result.Metadata.ModulesRun.Select(m => m.Id));
        Assert.Equal(new[] { "t.first", "t.first", "t.second" }, result.Facts.Select(f => f.ModuleId));
        var lines = FactsLines(result.FactsPath);
        Assert.True(lines.FindIndex(l => l.Contains("t.second")) > lines.FindLastIndex(l => l.Contains("t.first")),
            "facts.json is in completion order, not registry order");
        // The footprint is NOT reordered: it records the second module finishing first.
        var entries = result.FootprintEntries.Select(e => e.Detail).ToList();
        Assert.True(entries.FindIndex(d => d.StartsWith("Collector 'Fake t.second' finished", StringComparison.Ordinal))
                    < entries.FindIndex(d => d.StartsWith("Collector 'Fake t.first' finished", StringComparison.Ordinal)));
    }

    private static List<string> FactsLines(string path) =>
        File.ReadAllLines(path).Where(l => l.Length > 0).ToList();

    // ---- 3: resource classes never overlap; different classes do ----------------------------------

    [Theory]
    [InlineData(ModuleLoad.VolumeScan)]
    [InlineData(ModuleLoad.BulkOutput)]
    public async Task Two_holders_of_the_same_resource_never_overlap(ModuleLoad load)
    {
        using var run = new Run();
        var tracker = new Tracker();
        var modules = Enumerable.Range(0, 3)
            .Select(i => (ICollectorModule)new Fake($"t.heavy{i}", load, (self, _, _) => tracker.Run(self.Id)))
            .ToList();

        var result = await run.Go(modules);

        Assert.Equal(1, tracker.Peak);
        Assert.Equal(3, result.Metadata.ModulesRun.Count);
    }

    [Fact]
    public async Task A_volume_scan_and_a_bulk_writer_do_overlap()
    {
        using var run = new Run();
        TaskCompletionSource a = new(TaskCreationOptions.RunContinuationsAsynchronously), b = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var result = await run.Go(new ICollectorModule[]
        {
            new Fake("t.volume", ModuleLoad.VolumeScan, Meet(a, b)),
            new Fake("t.bulk", ModuleLoad.BulkOutput, Meet(b, a)),
        });

        Assert.All(result.Metadata.ModulesRun, m => Assert.Null(m.IncompleteReason));
        Assert.Equal(2, result.Metadata.ModulesRun.Count);
    }

    // ---- 4: volatile first, alone ------------------------------------------------------------------

    [Theory]
    [InlineData(4)]
    [InlineData(1)] // Option A holds at cap 1 too: the HDD fallback must not lose order of volatility
    public async Task A_volatile_first_module_runs_before_and_apart_from_everything_else(int cap)
    {
        using var run = new Run();
        var tracker = new Tracker();
        Body tracked = (self, _, _) => tracker.Run(self.Id);
        var modules = new ICollectorModule[]
        {
            new Fake("t.one", body: tracked),
            new Fake("t.two", body: tracked),
            new Fake("t.three", body: tracked),
            // Registered LAST on purpose: the wave, not registry order, puts it first.
            new Fake("t.ram", ModuleLoad.VolatileFirst | ModuleLoad.BulkOutput, tracked),
        };

        var result = await run.Go(modules, cap);

        var events = tracker.Events.ToList();
        if (cap == 1)
            Assert.Equal(new[] { "t.ram", "t.one", "t.two", "t.three" },
                events.Where(e => e.Edge == "start").Select(e => e.Id)); // the rest keep registry order
        var ramEnd = events.Single(e => e.Id == "t.ram" && e.Edge == "end").Seq;
        Assert.All(events.Where(e => e.Id != "t.ram" && e.Edge == "start"), e => Assert.True(e.Seq > ramEnd));
        // ModulesRun and facts.json stay in registry order.
        Assert.Equal(new[] { "t.one", "t.two", "t.three", "t.ram" }, result.Metadata.ModulesRun.Select(m => m.Id));
        Assert.Equal(new[] { "t.one", "t.two", "t.three", "t.ram" }, result.Facts.Select(f => f.ModuleId));
    }

    // ---- 5: the cap; cap 1 is the legacy loop ----------------------------------------------------

    [Theory]
    [InlineData(4)]
    [InlineData(1)]
    public async Task Never_more_than_the_cap_and_cap_1_is_registry_order(int cap)
    {
        using var run = new Run();
        var tracker = new Tracker();
        var ids = Enumerable.Range(0, 6).Select(i => $"t.m{i}").ToList();
        var modules = ids.Select(id => (ICollectorModule)new Fake(id, body: (self, _, _) => tracker.Run(self.Id))).ToList();

        var result = await run.Go(modules, cap);

        Assert.InRange(tracker.Peak, 1, cap);
        Assert.Equal(ids, result.Metadata.ModulesRun.Select(m => m.Id));
        if (cap == 1)
        {
            var legacy = ids.SelectMany(id => new[] { (id, "start"), (id, "end") }).ToList();
            Assert.Equal(legacy, tracker.Events.Select(e => (e.Id, e.Edge)).ToList());
            Assert.DoesNotContain(result.FootprintEntries, e => e.Detail.Contains("' started at ", StringComparison.Ordinal));
        }
    }

    // ---- 6: per-module publish state ---------------------------------------------------------------

    [Fact]
    public async Task Racing_publishers_that_also_return_their_facts_store_each_exactly_once()
    {
        using var run = new Run();
        TaskCompletionSource a = new(TaskCreationOptions.RunContinuationsAsynchronously), b = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Body Publisher(TaskCompletionSource mine, TaskCompletionSource other) => async (self, context, _) =>
        {
            mine.TrySetResult();
            await other.Task.WaitAsync(Bound);
            var facts = Enumerable.Range(0, 10_000).Select(i => One(self.Id, i)).ToArray();
            Parallel.For(0, facts.Length / 100, chunk => context.PublishFacts(facts.AsSpan(chunk * 100, 100).ToArray()));
            return facts; // the same instances again: must not be stored twice
        };

        var result = await run.Go(new ICollectorModule[] { new Fake("t.pa", body: Publisher(a, b)), new Fake("t.pb", body: Publisher(b, a)) });

        Assert.Equal(10_000, result.Facts.Count(f => f.ModuleId == "t.pa"));
        Assert.Equal(10_000, result.Facts.Count(f => f.ModuleId == "t.pb"));
    }

    // ---- 7: skip one of several running ----------------------------------------------------------

    [Fact]
    public async Task Skipping_one_running_module_leaves_its_sibling_untouched()
    {
        using var run = new Run();
        var skip = new ModuleSkipControl();
        var aRunning = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var aStopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var skippable = new Fake("t.skip", body: async (self, context, token) =>
        {
            context.PublishFacts(new[] { One(self.Id) });
            aRunning.TrySetResult();
            try { await Task.Delay(Bound, token); }
            finally { aStopped.TrySetResult(); }
            throw new InvalidOperationException("skip never reached the module");
        });
        var sibling = new Fake("t.sibling", body: async (self, _, _) =>
        {
            await aStopped.Task.WaitAsync(Bound); // still running while its sibling is skipped
            return new[] { One(self.Id) };
        });

        var runTask = run.Go(new ICollectorModule[] { skippable, sibling }, skip: skip);
        await aRunning.Task.WaitAsync(Bound);
        Assert.False(skip.RequestSkip("t.not-running"));
        Assert.True(skip.RequestSkip("t.skip"));
        var result = await runTask.WaitAsync(Bound);

        var skipped = Assert.Single(result.Metadata.ModulesRun, m => m.Id == "t.skip");
        Assert.Contains("skip", skipped.IncompleteReason!, StringComparison.OrdinalIgnoreCase);
        Assert.Null(Assert.Single(result.Metadata.ModulesRun, m => m.Id == "t.sibling").IncompleteReason);
        Assert.Contains(result.Facts, f => f.ModuleId == "t.skip");
        Assert.Contains(result.Facts, f => f.ModuleId == "t.sibling");
        Assert.False(skip.RequestSkip("t.skip")); // late click after the run: inert
    }

    // ---- 8: cancel waits for every running collector ---------------------------------------------

    [Fact]
    public async Task Cancel_stops_every_running_module_before_the_termination_disclosure()
    {
        using var run = new Run();
        using var cts = new CancellationTokenSource();
        var started = 0;
        var stoppedCount = 0;
        var allStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Body blocking = async (self, context, token) =>
        {
            if (Interlocked.Increment(ref started) == 3)
                allStarted.TrySetResult();
            try { await Task.Delay(Bound, token); }
            finally
            {
                await Task.Delay(100, CancellationToken.None); // a slow unwind must still be waited for
                context.Footprint.Record(FootprintKind.Other, self.Id, $"{self.Id} stopped");
                Interlocked.Increment(ref stoppedCount);
            }
            return Array.Empty<Fact>();
        };
        var modules = new[] { "t.c1", "t.c2", "t.c3" }.Select(id => (ICollectorModule)new Fake(id, body: blocking)).ToList();

        var runTask = run.Go(modules, token: cts.Token);
        await allStarted.Task.WaitAsync(Bound);
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runTask.WaitAsync(Bound));
        Assert.Equal(3, Volatile.Read(ref stoppedCount));
        var details = run.Footprint.Snapshot().Select(e => e.Detail).ToList();
        var termination = details.FindIndex(d => d.Contains("SCAN CANCELLED BEFORE COMPLETION", StringComparison.Ordinal));
        Assert.True(termination >= 0);
        Assert.All(new[] { "t.c1", "t.c2", "t.c3" }, id => Assert.True(details.IndexOf($"{id} stopped") < termination));
    }

    // ---- 9: one module failing mid-run leaves a concurrently publishing sibling complete ------------

    [Fact]
    public async Task A_throwing_module_does_not_disturb_a_sibling_publishing_at_the_same_time()
    {
        using var run = new Run();
        var publishing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thrown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thrower = new Fake("t.thrower", body: async (self, context, _) =>
        {
            await publishing.Task.WaitAsync(Bound);
            context.PublishFacts(new[] { One(self.Id) });
            thrown.TrySetResult();
            throw new IOException("device went away");
        });
        var publisher = new Fake("t.publisher", body: async (self, context, _) =>
        {
            for (var i = 0; i < 5_000; i++)
            {
                context.PublishFacts(new[] { One(self.Id, i) });
                if (i == 100)
                {
                    publishing.TrySetResult();
                    await thrown.Task.WaitAsync(Bound);
                }
            }
            return Array.Empty<Fact>();
        });

        var result = await run.Go(new ICollectorModule[] { thrower, publisher });

        Assert.Equal(5_000, result.Facts.Count(f => f.ModuleId == "t.publisher"));
        Assert.Null(Assert.Single(result.Metadata.ModulesRun, m => m.Id == "t.publisher").IncompleteReason);
        Assert.Contains("IOException", Assert.Single(result.Metadata.ModulesRun, m => m.Id == "t.thrower").IncompleteReason!);
    }

    // ---- 10: per-module progress children ----------------------------------------------------------

    [Fact]
    public async Task Progress_children_add_up_and_running_modules_is_live()
    {
        using var run = new Run();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var bothBusy = new CountdownEvent(2);
        Body Reporting(int items, string activity) => async (self, context, _) =>
        {
            context.Progress.ReportItems(items);
            context.Progress.SetActivity(activity);
            bothBusy.Signal();
            await release.Task.WaitAsync(Bound);
            return new[] { One(self.Id) };
        };

        var runTask = run.Go(new ICollectorModule[] { new Fake("t.pa", body: Reporting(3, "walking A")), new Fake("t.pb", body: Reporting(4, "walking B")) });
        Assert.True(bothBusy.Wait(Bound));
        var running = run.Progress.RunningModules;
        Assert.Equal("walking A", running["t.pa"]);
        Assert.Equal("walking B", running["t.pb"]);
        Assert.StartsWith("Collecting: Fake t.pa · Fake t.pb", run.Progress.Snapshot.Phase);
        release.TrySetResult();
        await runTask.WaitAsync(Bound);

        Assert.Empty(run.Progress.RunningModules);
        Assert.Equal(7, run.Progress.Snapshot.ItemsProcessed);
    }

    // ---- 11: the shared ScanMemo builds once under a race -----------------------------------------

    [Fact]
    public async Task Scan_memo_factory_runs_once_when_two_modules_race_for_it()
    {
        using var run = new Run();
        var builds = 0;
        var seen = new ConcurrentBag<object>();
        TaskCompletionSource a = new(TaskCreationOptions.RunContinuationsAsynchronously), b = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Body Racer(TaskCompletionSource mine, TaskCompletionSource other) => async (self, context, _) =>
        {
            mine.TrySetResult();
            await other.Task.WaitAsync(Bound);
            seen.Add(context.ScanMemo.GetOrAdd("index", _ => new Lazy<object>(() =>
            {
                Interlocked.Increment(ref builds);
                Thread.Sleep(50);
                return new object();
            })).Value);
            return new[] { One(self.Id) };
        };

        await run.Go(new ICollectorModule[] { new Fake("t.ra", body: Racer(a, b)), new Fake("t.rb", body: Racer(b, a)) });

        Assert.Equal(1, builds);
        Assert.Single(seen.Distinct());
    }

    // ---- cap decision (operator decision 2026-09-27) ---------------------------------------------

    private static RotationalMediaProbe Probe(bool? rotational, Action? onCall = null) => (_, _, _) =>
    {
        onCall?.Invoke();
        return Task.FromResult((rotational, "fixture"));
    };

    [Fact]
    public void Explicit_flag_wins_over_the_media_type()
    {
        var (cap, reason) = ScanRunner.ResolveParallelCap(2, true, "fixture");
        Assert.Equal(2, cap);
        Assert.Equal("2 (operator --parallel-modules)", reason);
    }

    [Fact]
    public void Rotational_target_disk_gets_1()
    {
        var (cap, reason) = ScanRunner.ResolveParallelCap(null, true, "fixture");
        Assert.Equal(1, cap);
        Assert.StartsWith("1 (auto: target disk is rotational — HDD", reason);
    }

    [Theory]
    [InlineData(false, "4 (default; target disk reported non-rotational")]
    [InlineData(null, "4 (default; media type undetectable")]
    public void Non_rotational_or_unknown_media_gets_the_default(bool? rotational, string expected)
    {
        var (cap, reason) = ScanRunner.ResolveParallelCap(null, rotational, "fixture");
        Assert.Equal(ScanRunner.DefaultParallelModules, cap);
        Assert.StartsWith(expected, reason);
    }

    [Fact]
    public async Task A_throwing_or_missing_probe_is_undetectable_never_fatal()
    {
        RotationalMediaProbe throwing = (_, _, _) => throw new IOException("sysfs gone");
        var media = await ScanRunner.ProbeMediaAsync(throwing, "/", new FootprintLog(), default);
        var (cap, reason) = ScanRunner.ResolveParallelCap(null, media.Rotational, media.Detail);
        Assert.Equal(4, cap);
        Assert.Contains("IOException: sysfs gone", reason);

        media = await ScanRunner.ProbeMediaAsync(null, "/", new FootprintLog(), default);
        (cap, reason) = ScanRunner.ResolveParallelCap(null, media.Rotational, media.Detail);
        Assert.Equal(4, cap);
        Assert.Contains("undetectable", reason);
    }

    [Fact]
    public async Task The_cap_and_its_reason_are_disclosed_in_the_footprint_and_scan_settings()
    {
        using var run = new Run();
        var result = await run.Go(new ICollectorModule[] { new Fake("t.solo") }, cap: 1);

        Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("Parallel module collection: cap = 1 (operator --parallel-modules)", StringComparison.Ordinal));
        Assert.DoesNotContain(result.FootprintEntries, e => e.Detail.Contains("OWN child processes", StringComparison.Ordinal));
        var setting = Assert.Single(result.Metadata.Settings!, s => s.Name == "Parallel module collection");
        Assert.Equal(ScanSettings.StateOff, setting.State);
    }

    [Fact]
    public async Task Above_cap_1_the_live_table_sibling_disclosure_is_recorded_once()
    {
        using var run = new Run();
        var result = await run.Go(new ICollectorModule[] { new Fake("t.solo") }, cap: 3);
        Assert.Single(result.FootprintEntries, e => e.Detail.Contains("OWN child processes", StringComparison.Ordinal));
    }

    // ---- worker threads ---------------------------------------------------------------------------

    [Theory]
    [InlineData(3, 3)] // within 2x cores on any host with 2+ cores; 8 failed on a 2-core VM
    [InlineData(0, 1)]
    [InlineData(100_000, -1)]
    public void Explicit_workers_are_clamped_to_1_through_twice_the_cores(int requested, int expected)
    {
        if (expected == -1) expected = Environment.ProcessorCount * 2;
        var (cap, reason) = ScanRunner.ResolveWorkers(requested, rotational: true, "fixture");
        Assert.Equal(expected, cap);
        Assert.Equal($"{expected} (operator --workers)", reason);
    }

    [Fact]
    public void A_rotational_target_gets_2_workers_and_anything_else_cores_minus_one()
    {
        var (cap, reason) = ScanRunner.ResolveWorkers(null, true, "fixture");
        Assert.Equal(2, cap);
        Assert.Equal("2 (auto: target disk is rotational — HDD; fixture)", reason);

        var auto = Math.Clamp(Environment.ProcessorCount - 1, 1, 16);
        foreach (var rotational in new bool?[] { false, null })
            Assert.Equal((auto, $"{auto} (auto: {Environment.ProcessorCount} logical cores)"), ScanRunner.ResolveWorkers(null, rotational, "fixture"));
    }

    [Fact]
    public void CapWorkers_lowers_a_formula_only_when_the_operator_gave_a_value()
    {
        var ctx = new CollectionContext { TargetPath = "/", OutputDirectory = "/", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() };
        Assert.Equal(Math.Clamp(Environment.ProcessorCount, 1, 4), ctx.Workers);
        Assert.Equal(32, ctx.CapWorkers(32));
        Assert.Equal(3, (ctx with { WorkerCap = 3 }).CapWorkers(32));
        Assert.Equal(2, (ctx with { WorkerCap = 3 }).CapWorkers(2));
        var analysis = new AnalysisContext { Facts = Array.Empty<Fact>(), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), WorkerCap = 5 };
        Assert.Equal(5, analysis.CapWorkers(16));
    }

    [Fact]
    public async Task One_media_probe_feeds_both_caps_and_workers_reach_every_module_context()
    {
        using var run = new Run();
        var calls = 0;
        var seen = new ConcurrentBag<(int Workers, int? Cap)>();
        Body capture = (self, ctx, _) => { seen.Add((ctx.Workers, ctx.WorkerCap)); return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) }); };
        var result = await run.Go(new ICollectorModule[] { new Fake("t.a", body: capture), new Fake("t.b", body: capture) },
            probe: Probe(true, () => calls++));

        Assert.Equal(1, calls);
        Assert.All(seen, s => Assert.Equal((2, (int?)null), s));
        Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("Parallel module collection: cap = 1 (auto: target disk is rotational", StringComparison.Ordinal));
        Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("Worker threads: 2 (auto: target disk is rotational", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_operator_worker_count_is_the_cap_and_is_reported()
    {
        using var run = new Run();
        var seen = new ConcurrentBag<(int Workers, int? Cap)>();
        Body capture = (self, ctx, _) => { seen.Add((ctx.Workers, ctx.WorkerCap)); return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) }); };
        var result = await run.Go(new ICollectorModule[] { new Fake("t.a", body: capture) }, cap: 1, workers: 3);

        Assert.Equal((3, (int?)3), Assert.Single(seen));
        Assert.Single(result.FootprintEntries, e => e.Detail.StartsWith("Worker threads: 3 (operator --workers)", StringComparison.Ordinal));
        var setting = Assert.Single(result.Metadata.Settings!, s => s.Name == "Worker threads");
        Assert.Contains("3 (operator --workers)", setting.Note);
    }

    // ---- review fixes ---------------------------------------------------------------------------

    [Fact]
    public async Task A_module_and_its_dotted_lab_sibling_keep_registry_order_whoever_finishes_first()
    {
        using var run = new Run();
        var labDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var live = new Fake("t.x", body: async (self, _, _) =>
        {
            await labDone.Task.WaitAsync(Bound);
            return new[] { One(self.Id) };
        });
        var lab = new Fake("t.x.lab", body: (self, _, _) =>
        {
            labDone.TrySetResult();
            return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) });
        });

        var result = await run.Go(new ICollectorModule[] { live, lab });

        // A prefix rule ranked "t.x.lab" with "t.x" and left them in completion order (lab first).
        Assert.Equal(new[] { "t.x", "t.x.lab" }, result.Facts.Select(f => f.ModuleId));
    }

    [Fact]
    public async Task A_scan_cancelled_between_modules_never_starts_the_next_one()
    {
        using var run = new Run();
        using var cts = new CancellationTokenSource();
        var secondRan = false;
        var first = new Fake("t.first", body: (self, _, _) =>
        {
            cts.Cancel(); // cancels, but returns normally as a non-cooperative collector would
            return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) });
        });
        var second = new Fake("t.second", body: (self, _, _) =>
        {
            secondRan = true;
            return Task.FromResult<IReadOnlyList<Fact>>(new[] { One(self.Id) });
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.Go(new ICollectorModule[] { first, second }, cap: 1, token: cts.Token).WaitAsync(Bound));
        Assert.False(secondRan);
    }

    [Fact]
    public void Activity_from_a_module_that_already_ended_is_ignored()
    {
        var progress = new ProgressBroadcaster();
        var child = progress.ForModule("t.a", "A");
        progress.EndModule("t.a");

        child.SetActivity("straggler");

        Assert.Empty(progress.RunningModules);
        Assert.Equal("", progress.Snapshot.Activity);
        Assert.Contains("t.a", progress.FinishedModules);
    }

    [Theory]
    [InlineData(true, HostOs.Linux, "the physical RAM capture ran first and alone")]
    [InlineData(true, HostOs.MacOS, "none was taken in this run")]
    [InlineData(false, HostOs.Windows, "none was taken in this run")]
    public void Scan_settings_claim_a_ram_capture_only_when_one_was_taken(bool captureRam, HostOs os, string expected)
    {
        var context = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = "/",
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = os,
            CaptureRamOptIn = captureRam,
            ModuleIdsInRun = new HashSet<string> { "crossplatform.ramacquisition" },
            ParallelModules = (4, "4 (fixture)"),
        };
        var row = Assert.Single(ScanSettings.Describe(context), s => s.Name == "Parallel module collection");
        Assert.Contains(expected, row.Note);
    }

    [Fact]
    public void The_output_real_path_and_its_scratch_root_are_recognised_but_nothing_else()
    {
        using var scratch = new TempDirectory();
        var real = Path.Combine(scratch.Path, "real-out");
        Directory.CreateDirectory(real);
        var link = Path.Combine(scratch.Path, "link-out");
        Directory.CreateSymbolicLink(link, real);

        var own = new ForenSight.Modules.Common.OwnRunPaths(link);

        Assert.True(own.IsOwn(Path.Combine(CollectionContext.ScratchRootFor(link), "forensight-browser-scratch-0123", "History")));
        Assert.False(own.IsOwn(Path.Combine(scratch.Path, "forensight-browser-scratch-x"))); // a look-alike name elsewhere is not ours
        Assert.True(own.IsOwn(Path.Combine(link, "memory.raw")));
        Assert.True(own.IsOwn(Path.Combine(ForenSight.Modules.Common.OwnRunPaths.RealPath(real), "carved", "x.jpg")));
        Assert.False(own.IsOwn(real + "-sibling"));
    }

    [Fact]
    public void A_walk_never_descends_into_an_own_directory_and_counts_the_prune()
    {
        using var scratch = new TempDirectory();
        var output = Path.Combine(scratch.Path, "out");
        Directory.CreateDirectory(Path.Combine(output, "carved"));
        File.WriteAllText(Path.Combine(output, "carved", "x.bin"), "x");
        File.WriteAllText(Path.Combine(scratch.Path, "keep.bin"), "k");
        var own = new ForenSight.Modules.Common.OwnRunPaths(output);
        var footprint = new FootprintLog();

        var files = own.Enumerate(scratch.Path, directories: false,
            new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }).ToList();
        own.Disclose(footprint, "t", "Walk");

        Assert.Equal(new[] { Path.Combine(scratch.Path, "keep.bin") }, files);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("Walk: did not enter 1 director", StringComparison.Ordinal));
    }

    // ---- 14: this run's own --output is never walked --------------------------------------------

    [Fact]
    public async Task File_category_never_emits_a_file_inside_this_runs_output_folder()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // the Electrum rule used here is catalogued for macOS/Linux homes

        using var home = new TempDirectory();
        var wallets = Path.Combine(home.Path, ".electrum", "wallets");
        Directory.CreateDirectory(wallets);
        await File.WriteAllBytesAsync(Path.Combine(wallets, "memory.raw"), new byte[4096]);

        async Task<IReadOnlyList<Fact>> Scan(string output) =>
            await new FileCategoryModule().CollectAsync(new CollectionContext
            {
                TargetPath = home.Path,
                OutputDirectory = output,
                Progress = new ProgressBroadcaster(),
                Footprint = new FootprintLog(),
                HomeDirectoryOverride = home.Path,
            }, CancellationToken.None);

        static bool NamesIt(Fact f) => f.Fields.Values.Any(v => v?.Contains("memory.raw", StringComparison.Ordinal) == true);

        // Control: with --output elsewhere the walk reaches the file, so the exclusion below is real.
        Assert.Contains(await Scan(Path.Combine(home.Path, "elsewhere")), NamesIt);
        Assert.DoesNotContain(await Scan(wallets), NamesIt);
    }
}
