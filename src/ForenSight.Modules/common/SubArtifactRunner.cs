using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Runs one sub-artifact collector; any failure is caught, logged to the footprint, and
/// skipped rather than aborting the whole module (§4 graceful degradation — same pattern
/// MacOsMetricsCollector established for OS Artifacts, reused here so a bad profile/extension/
/// plist never takes down the rest of the Browser Artifacts scan).
/// </summary>
internal static class SubArtifactRunner
{
    public static async Task RunAsync(
        string moduleId,
        CollectionContext context,
        List<Fact> facts,
        string subArtifact,
        Func<Task<IReadOnlyList<Fact>>> collect,
        CancellationToken ct)
    {
        // Named BEFORE the work starts, not after: this is the only thing that tells an operator
        // which of a module's twenty sub-artifacts is the one taking four minutes. Every module built
        // on this runner gets a live status line and live fact counts from these three lines.
        context.Progress.SetActivity(subArtifact);
        try
        {
            var result = await collect();
            facts.AddRange(result);
            if (result.Count > 0)
            {
                // Straight into the run's store, so the live fact count moves per sub-artifact instead
                // of jumping when the whole module returns. ScanRunner de-duplicates by reference, so
                // these same instances arriving again in the module's return value cost nothing.
                context.PublishFacts(result);
                context.Progress.ReportItems(result.Count);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Covers TCC/FDA denials, locked files, malformed SQLite/JSON/plist/LZ4 — never
            // crash the module.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: skipped — {ex.GetType().Name}: {ex.Message}");
        }
    }
}
