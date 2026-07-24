using System.Text.Json;

namespace ForenSight.Core;

/// <summary>Everything a caller (CLI stdout, GUI result-handoff screen) needs after a scan finishes.</summary>
public sealed record ScanRunResult(
    IReadOnlyList<Fact> Facts,
    IReadOnlyList<FootprintEntry> FootprintEntries,
    ScanMetadata Metadata,
    string FactsPath,
    string FootprintPath,
    string ReportPath);

/// <summary>
/// The single scan execution path shared by the CLI and the GUI (Planning.md §19 —
/// CLI-first, no divergent code paths). Two-phase pipeline (Planning.md §2.4 one-directional
/// flow): the selected collector module populates the ephemeral fact store, then every
/// registered analyzer (<see cref="ModuleRegistry.Analyzers"/> — OS-unfiltered, analyzers are
/// OS-agnostic) runs over those facts and its scored findings land in the same store, then
/// facts.json/footprint.json/report.html are written via <see cref="ReportGenerator"/>. The
/// only permitted persistent writes are inside <paramref name="output"/> (Planning.md §3).
///
/// Callers own the <see cref="ProgressBroadcaster"/>/<see cref="FootprintLog"/> so they can
/// observe live telemetry (CLI stderr lines, GUI live-scan view) while this runs — this
/// method does not print or render anything itself.
/// </summary>
public static class ScanRunner
{
    /// <summary>Single-collector convenience overload — a thin wrapper over the multi-collector
    /// path so existing single-module callers (GUI, tests) are unchanged.</summary>
    public static Task<ScanRunResult> RunAsync(
        ICollectorModule module,
        IReadOnlyList<IAnalyzerModule> analyzers,
        string target,
        string output,
        bool labMode,
        ProgressBroadcaster progress,
        FootprintLog footprint,
        CancellationToken cancellationToken,
        string? sidecarBaseDirectory = null,
        bool encryptionFileTriage = false,
        bool bitLockerRecoveryKey = false,
        bool activeNetworkSweep = false,
        bool screenshot = false,
        bool captureRam = false)
    {
        ArgumentNullException.ThrowIfNull(module);
        return RunAsync(new[] { module }, analyzers, target, output, labMode, progress, footprint,
            cancellationToken, sidecarBaseDirectory, encryptionFileTriage, bitLockerRecoveryKey,
            activeNetworkSweep, screenshot, captureRam);
    }

    public static async Task<ScanRunResult> RunAsync(
        IReadOnlyList<ICollectorModule> modules,
        IReadOnlyList<IAnalyzerModule> analyzers,
        string target,
        string output,
        bool labMode,
        ProgressBroadcaster progress,
        FootprintLog footprint,
        CancellationToken cancellationToken,
        string? sidecarBaseDirectory = null,
        bool encryptionFileTriage = false,
        bool bitLockerRecoveryKey = false,
        bool activeNetworkSweep = false,
        bool screenshot = false,
        bool captureRam = false)
    {
        ArgumentNullException.ThrowIfNull(modules);
        ArgumentNullException.ThrowIfNull(analyzers);

        // Output dir is the ONLY location this may write to (§3).
        Directory.CreateDirectory(output);

        // One sidecar base for both phases: the collector's MAG24 size prefilter and the
        // analyzer's list/hashset/rule loading must read the SAME tool-media tree, or a hashset
        // could gate hashing in one place and be invisible in the other.
        var sidecar = sidecarBaseDirectory ?? AppContext.BaseDirectory;

        using var store = new EphemeralFactStore();
        var context = new CollectionContext
        {
            TargetPath = target,
            OutputDirectory = output,
            LabMode = labMode,
            Progress = progress,
            Footprint = footprint,
            SidecarBaseDirectory = sidecar,
            EncryptionFileTriageEnabled = encryptionFileTriage,
            BitLockerRecoveryKeyOptIn = bitLockerRecoveryKey,
            ActiveNetworkSweepOptIn = activeNetworkSweep,
            ScreenshotOptIn = screenshot,
            CaptureRamOptIn = captureRam,
        };

        progress.SetPhase("Initialization");

        var scanStart = DateTimeOffset.UtcNow;

        // Collection phase — every selected collector feeds the SAME store in registry order,
        // each credited as its own ModuleRun. A collector throwing must not kill the rest of the
        // run (mirrors the per-analyzer M3 containment below): footprint-log it, drop its (absent)
        // facts, keep going; a genuine cancellation still propagates. A failed collector is not
        // credited in ModulesRun, exactly like a failed analyzer.
        var modulesRun = new List<ModuleRun>();
        foreach (var module in modules)
        {
            progress.SetPhase($"Collecting: {module.DisplayName}");
            try
            {
                var facts = await module.CollectAsync(context, cancellationToken);
                foreach (var fact in facts)
                    store.Add(fact);
                modulesRun.Add(new(module.Id, module.DisplayName));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                footprint.Record(FootprintKind.Other, module.Id,
                    $"Collector '{module.DisplayName}' failed and was skipped for the rest of this run — " +
                    $"{ex.GetType().Name}: {ex.Message}. Facts from other collectors are unaffected; " +
                    "the report still generates.");
            }
        }

        // Phase 2 — analyzers over the collected facts. Deliberately a plain "collectors then
        // analyzers" sequence, not a DAG: every analyzer sees the same immutable snapshot of
        // collector facts (never each other's findings), so ordering between analyzers can
        // never matter. Analyzers have zero target access by construction (IAnalyzerModule).
        if (analyzers.Count > 0)
        {
            progress.SetPhase("Analysis");

            // M2(a): every list/hashset/rule an analyzer loads this run resolves relative to this
            // one directory — logging it once, up front, is what makes the rest of the footprint
            // log's file-name-only disclosures (SidecarPaths.DisclosureLoad) reproducible: without
            // the base directory, "loaded known-bad hashset 'malware.txt'" doesn't say WHICH USB.
            footprint.Record(FootprintKind.Other, "analyzers",
                $"Analysis phase: sidecar base directory = '{sidecar}' (keywords/, keywords-regex/, " +
                "hashsets/, yara/, yara-rules/ resolve relative to this — never the target, never the network).");

            var analysisContext = new AnalysisContext
            {
                Facts = store.All().ToList(),
                LabMode = labMode,
                Progress = progress,
                Footprint = footprint,
                SidecarBaseDirectory = sidecar,
            };
            foreach (var analyzer in analyzers)
            {
                // M3: an analyzer throwing (e.g. a quarantined/corrupt sidecar `yara` binary
                // surfacing a Win32Exception through YaraRunner) must not take the whole run down
                // AFTER collection already succeeded — the collected facts and report are more
                // valuable than a hard failure here. Contain per-analyzer, footprint-log, move on;
                // a genuine cancellation still propagates (never swallowed).
                try
                {
                    var findings = await analyzer.AnalyzeAsync(analysisContext, cancellationToken);
                    foreach (var finding in findings)
                        store.Add(finding);
                    modulesRun.Add(new ModuleRun(analyzer.Id, analyzer.DisplayName));
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    footprint.Record(FootprintKind.Other, analyzer.Id,
                        $"Analyzer '{analyzer.DisplayName}' failed and was skipped for the rest of this run — " +
                        $"{ex.GetType().Name}: {ex.Message}. Facts already collected/analyzed are unaffected; " +
                        "the report still generates.");
                }
            }
        }
        var scanEnd = DateTimeOffset.UtcNow;

        progress.SetPhase("Report Generation");

        var factsPath = Path.Combine(output, "facts.json");
        var footprintPath = Path.Combine(output, "footprint.json");

        await File.WriteAllTextAsync(
            factsPath,
            JsonSerializer.Serialize(store.All().ToList(), ForenSightJsonContext.Default.ListFact),
            cancellationToken);
        await File.WriteAllTextAsync(
            footprintPath,
            JsonSerializer.Serialize(footprint.Snapshot().ToList(), ForenSightJsonContext.Default.ListFootprintEntry),
            cancellationToken);

        var metadata = new ScanMetadata(
            ToolVersion: "1.0.0",
            ScanStartUtc: scanStart,
            ScanEndUtc: scanEnd,
            HostOs: context.HostOs,
            PrivilegeLevel: Environment.IsPrivilegedProcess ? "Elevated (root)" : "Standard (unprivileged)",
            ModulesRun: modulesRun);

        var allFacts = store.All().ToList();
        var payload = new ReportPayload(metadata, allFacts, footprint.Snapshot().ToList());
        var reportPath = Path.Combine(output, "report.html");
        await ReportGenerator.WriteAsync(output, payload, cancellationToken);

        progress.SetPhase("Complete");

        return new ScanRunResult(allFacts, footprint.Snapshot(), metadata, factsPath, footprintPath, reportPath);
    }
}
