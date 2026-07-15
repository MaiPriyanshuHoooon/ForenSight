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
/// CLI-first, no divergent code paths). Runs one module end-to-end against a target:
/// collects into the ephemeral fact store, writes facts.json/footprint.json, and renders
/// report.html via <see cref="ReportGenerator"/>. The only permitted persistent writes are
/// inside <paramref name="output"/> (Planning.md §3).
///
/// Callers own the <see cref="ProgressBroadcaster"/>/<see cref="FootprintLog"/> so they can
/// observe live telemetry (CLI stderr lines, GUI live-scan view) while this runs — this
/// method does not print or render anything itself.
/// </summary>
public static class ScanRunner
{
    public static async Task<ScanRunResult> RunAsync(
        ICollectorModule module,
        string target,
        string output,
        bool labMode,
        ProgressBroadcaster progress,
        FootprintLog footprint,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(module);

        // Output dir is the ONLY location this may write to (§3).
        Directory.CreateDirectory(output);

        using var store = new EphemeralFactStore();
        var context = new CollectionContext
        {
            TargetPath = target,
            OutputDirectory = output,
            LabMode = labMode,
            Progress = progress,
            Footprint = footprint,
        };

        progress.SetPhase("Initialization");

        var scanStart = DateTimeOffset.UtcNow;
        var facts = await module.CollectAsync(context, cancellationToken);
        var scanEnd = DateTimeOffset.UtcNow;
        foreach (var fact in facts)
            store.Add(fact);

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
            ModulesRun: new List<ModuleRun> { new(module.Id, module.DisplayName) });

        var payload = new ReportPayload(metadata, store.All().ToList(), footprint.Snapshot().ToList());
        var reportPath = Path.Combine(output, "report.html");
        await ReportGenerator.WriteAsync(output, payload, cancellationToken);

        progress.SetPhase("Complete");

        return new ScanRunResult(facts, footprint.Snapshot(), metadata, factsPath, footprintPath, reportPath);
    }
}
