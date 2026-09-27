using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS §8.2 logical volatile-state collector (docs/gateways/ram-acquisition.md §6 Q3, LOCKED) —
/// the RAM module's macOS DELIVERABLE, because a full physical RAM bitstream is not achievable on
/// Apple Silicon under SIP/Secure Boot (the industry-wide ceiling: Volexity Surge, Cellebrite
/// Digital Collector also fall back to logical state here). This is NOT a physical image; the module
/// separately emits an honest "physical unsupported" fact. Everything here is memory-relevant live
/// state read via arg-array, absolute-path system tools — `vm_stat`, `memory_pressure`, `sysctl
/// vm.swapusage`, `system_profiler SPHardwareDataType`, a memory-sorted process table, and `vmmap`
/// on a bounded set of top-RSS PIDs. This is the ONLY hardware-verified path in the RAM module.
///
/// Read-only; TCC-gated (a vmmap denial on another user's process degrades that ONE PID, prompt-and-
/// skip, never a crash). Socket/process TABLES beyond this memory-focused process list are owned by
/// the Live/IoC module (crossplatform.liveioc) — not re-collected here (disclosed, no double-count).
/// </summary>
internal static class MacOsVolatileStateCollector
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan VmmapTimeout = TimeSpan.FromSeconds(15);

    private const string VmStatPath = "/usr/bin/vm_stat";
    private const string MemoryPressurePath = "/usr/bin/memory_pressure";
    private const string SysctlPath = "/usr/sbin/sysctl";
    private const string SystemProfilerPath = "/usr/sbin/system_profiler";
    private const string PsPath = "/bin/ps";
    private const string VmmapPath = "/usr/bin/vmmap";

    // vmmap is per-process and can be slow; cap the targeted set to the heaviest memory consumers.
    private const int MaxVmmapTargets = 5;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never runs off-host.

        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Memory Statistics",
            () => CollectVmStatAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Memory Pressure",
            () => CollectMemoryPressureAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Swap Usage",
            () => CollectSwapUsageAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Hardware Memory",
            () => CollectHardwareAsync(moduleId, context, ct), ct);

        // The process table (memory-sorted) doubles as the vmmap target source — collect it, then
        // map the top-RSS PIDs.
        var processFacts = new List<Fact>();
        await SubArtifactRunner.RunAsync(moduleId, context, processFacts, "Process Memory Footprint",
            () => CollectProcessTableAsync(moduleId, context, ct), ct);
        facts.AddRange(processFacts);

        var targets = SelectVmmapTargets(processFacts);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Process Memory Map",
            () => CollectVmmapAsync(moduleId, context, targets, ct), ct);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "RAM: macOS socket + full process/user tables are collected by the Live/IoC module " +
            "(crossplatform.liveioc) — not re-collected here to avoid double-counting (volatile-state " +
            "reconciles with Live/IoC, same reconcile-pointer discipline as ).");

        return facts;
    }

    private static async Task<IReadOnlyList<Fact>> CollectVmStatAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync(VmStatPath, Array.Empty<string>(), moduleId, "Memory Statistics", context.Footprint, ct, DefaultTimeout);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
            return Array.Empty<Fact>();

        var (pageSize, pages) = MacOsVolatileStateParsers.ParseVmStat(stdout);
        var fields = new Dictionary<string, string?> { ["page_size_bytes"] = pageSize > 0 ? pageSize.ToString() : null };
        // High-value memory buckets; page counts + byte-normalized where page size is known.
        foreach (var key in new[] { "Pages free", "Pages active", "Pages inactive", "Pages speculative", "Pages wired down", "Pages occupied by compressor", "Anonymous pages", "File-backed pages" })
        {
            if (!pages.TryGetValue(key, out var count))
                continue;
            var slug = key.Replace(' ', '_').ToLowerInvariant();
            fields[slug + "_pages"] = count.ToString();
            if (pageSize > 0)
                fields[slug + "_bytes"] = (count * pageSize).ToString();
        }
        return new List<Fact> { new(moduleId, "Memory Statistics", FactClassification.SystemContextMetric, fields) };
    }

    private static async Task<IReadOnlyList<Fact>> CollectMemoryPressureAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync(MemoryPressurePath, new[] { "-Q" }, moduleId, "Memory Pressure", context.Footprint, ct, DefaultTimeout);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
            return Array.Empty<Fact>();

        var (total, pages, pageSize, freePct) = MacOsVolatileStateParsers.ParseMemoryPressure(stdout);
        return new List<Fact>
        {
            new(moduleId, "Memory Pressure", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["total_bytes"] = total?.ToString(),
                    ["total_pages"] = pages?.ToString(),
                    ["page_size_bytes"] = pageSize?.ToString(),
                    ["free_percent"] = freePct?.ToString(),
                }),
        };
    }

    private static async Task<IReadOnlyList<Fact>> CollectSwapUsageAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync(SysctlPath, new[] { "vm.swapusage" }, moduleId, "Swap Usage", context.Footprint, ct, DefaultTimeout);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
            return Array.Empty<Fact>();

        var swap = MacOsVolatileStateParsers.ParseSwapUsage(stdout);
        if (swap is not { } s)
            return Array.Empty<Fact>();
        return new List<Fact>
        {
            new(moduleId, "Swap Usage", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["swap_total"] = s.Total,
                    ["swap_used"] = s.Used,
                    ["swap_free"] = s.Free,
                    ["encrypted"] = s.Encrypted ? "true" : "false",
                }),
        };
    }

    private static async Task<IReadOnlyList<Fact>> CollectHardwareAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync(SystemProfilerPath, new[] { "SPHardwareDataType" }, moduleId, "Hardware Memory", context.Footprint, ct, DefaultTimeout);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
            return Array.Empty<Fact>();

        var hw = MacOsVolatileStateParsers.ParseHardware(stdout);
        string? Get(string k) => hw.TryGetValue(k, out var v) ? EncryptionScan.Sanitize(v) : null;
        return new List<Fact>
        {
            new(moduleId, "Hardware Memory", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["installed_memory"] = Get("Memory"),
                    ["chip"] = Get("Chip"),
                    ["model_name"] = Get("Model Name"),
                    ["model_identifier"] = Get("Model Identifier"),
                    ["cores"] = Get("Total Number of Cores"),
                }),
        };
    }

    private static async Task<IReadOnlyList<Fact>> CollectProcessTableAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync(PsPath, new[] { "-axo", "pid=,rss=,comm=" }, moduleId, "Process Memory Footprint", context.Footprint, ct, DefaultTimeout);
        if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdout.Split('\n'))
        {
            var row = MacOsVolatileStateParsers.ParsePsRssLine(line);
            if (row is not { } p)
                continue;
            facts.Add(new Fact(moduleId, "Process Memory Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["pid"] = p.Pid.ToString(),
                    ["rss_kb"] = p.RssKb.ToString(),
                    ["rss_bytes"] = (p.RssKb * 1024).ToString(),
                    ["command"] = EncryptionScan.Sanitize(p.Command),
                }));
        }
        return facts;
    }

    private static IReadOnlyList<int> SelectVmmapTargets(IReadOnlyList<Fact> processFacts)
    {
        // Top-N by RSS — the heaviest memory consumers are the most forensically interesting to map,
        // and (being our own user's processes on a live triage) the most likely to be vmmap-readable.
        return processFacts
            .Select(f => (
                Pid: int.TryParse(f.Fields.GetValueOrDefault("pid"), out var pid) ? pid : -1,
                Rss: long.TryParse(f.Fields.GetValueOrDefault("rss_kb"), out var rss) ? rss : 0))
            .Where(x => x.Pid > 0)
            .OrderByDescending(x => x.Rss)
            .Take(MaxVmmapTargets)
            .Select(x => x.Pid)
            .ToList();
    }

    // Test seam: real path is ProcessRunner.RunAsync(vmmap); tests inject a fake to control finish
    // order without spawning a real process.
    internal delegate Task<(int ExitCode, string StdOut, string StdErr)> VmmapRunner(int pid, CancellationToken ct);

    private static Task<(int, string, string)> RunRealVmmap(string moduleId, CollectionContext context, int pid, CancellationToken ct) =>
        ProcessRunner.RunAsync(VmmapPath, new[] { "--summary", pid.ToString() }, moduleId, "Process Memory Map", context.Footprint, ct, VmmapTimeout);

    private static Task<IReadOnlyList<Fact>> CollectVmmapAsync(string moduleId, CollectionContext context, IReadOnlyList<int> pids, CancellationToken ct) =>
        CollectVmmapAsync(moduleId, context, pids, ct, (pid, token) => RunRealVmmap(moduleId, context, pid, token));

    internal static async Task<IReadOnlyList<Fact>> CollectVmmapAsync(string moduleId, CollectionContext context, IReadOnlyList<int> pids, CancellationToken ct, VmmapRunner runner)
    {
        // Each pid's vmmap is independent (own child process, own footprint line) — run all up to
        // MaxVmmapTargets concurrently instead of 3-5s each serially; slots[] keeps RSS-descending
        // order (pids is already sorted) regardless of which one finishes first.
        var slots = new Fact?[pids.Count];
        await Task.WhenAll(pids.Select((pid, i) => MapOneAsync(moduleId, context, pid, runner, slots, i, ct)));
        return slots.Where(f => f is not null).Select(f => f!).ToList();
    }

    private static async Task MapOneAsync(string moduleId, CollectionContext context, int pid, VmmapRunner runner, Fact?[] slots, int index, CancellationToken ct)
    {
        int exit;
        string stdout;
        try
        {
            (exit, stdout, _) = await runner(pid, ct);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM: vmmap on pid {pid} could not run ({ex.GetType().Name}) — that PID's map skipped, others continue.");
            return;
        }

        if (exit != 0)
        {
            // TCC / permission (another user's or a restricted process) — prompt-and-skip per PID.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM: vmmap on pid {pid} denied/failed (exit={exit}) — likely a process this user cannot map " +
                "without elevation/TCC; skipped cleanly, others continue (TCC-gated).");
            return;
        }

        var total = MacOsVolatileStateParsers.ParseVmmapTotal(stdout);
        if (total is not { } t)
            return;
        slots[index] = new Fact(moduleId, "Process Memory Map", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["pid"] = pid.ToString(),
                ["virtual_size"] = t.Virtual,
                ["resident_size"] = t.Resident,
                ["dirty_size"] = t.Dirty,
                ["swapped_size"] = t.Swapped,
            });
    }
}
