using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// The single post-analysis fact pass, and the ONE thing the CLI and the GUI both hand to
/// <see cref="ScanRunner"/> as its <see cref="NoiseClassifierDelegate"/>.
///
/// It exists because there were two composition roots for this pass and only one of them was wired:
/// the CLI passed <see cref="NoiseClassifier.Classify"/> and the GUI passed nothing at all, so a
/// GUI-run scan silently produced a report with no Gateway #19 noise classification in it — the
/// divergent code path CLAUDE.md forbids, in the one place a reviewer would not look for it. Both
/// callers now pass this, so adding a step here reaches both by construction.
///
/// Order is deliberate. Classification decides what the report hides; carve-name merging needs those stamps; stacking only ever ADDS
/// columns, so it runs second and annotates every row including the hidden ones. Correlation runs LAST: it joins facts across modules, so it must see
/// the classified, merged and stacked final set, and it only ADDS finding/activity facts and a finding_refs field.
/// </summary>
public static class AnalysisPostPass
{
    public static IReadOnlyList<Fact> Apply(
        IReadOnlyList<Fact> facts, HostOs hostOs, DateTimeOffset? staleBefore,
        string sidecarBaseDirectory, FootprintLog footprint, int maxDegree = -1, IReadOnlyList<ModuleRun>? modulesRun = null, RunIdentity? self = null) =>
        Correlate(
            FrequencyStacker.Apply(
                CarvedNameAnalyzer.MergeIntoCarves(
                    NoiseClassifier.Classify(StampFindings(facts), hostOs, staleBefore, sidecarBaseDirectory, footprint, maxDegree,
                        matchingRan: modulesRun is null || ContentSignalStage.MatchingRan(modulesRun)), footprint),
                footprint),
            sidecarBaseDirectory, footprint, modulesRun, self);

    private static IReadOnlyList<Fact> StampFindings(IReadOnlyList<Fact> facts)
    {
        List<Fact>? copy = null;
        for (var i = 0; i < facts.Count; i++)
            if (facts[i].Severity is not null && HitRater.Stamp(facts[i]) is var s && !ReferenceEquals(s, facts[i])) { copy ??= new List<Fact>(facts); copy[i] = s; }
        return copy ?? facts;
    }

    /// <summary>Correlation is additive: if it fails, the scan keeps every fact (minus any forged finding_refs) and loses only the lead layer, disclosed.</summary>
    internal static IReadOnlyList<Fact> Correlate(IReadOnlyList<Fact> facts, string sidecarBaseDirectory, FootprintLog footprint, IReadOnlyList<ModuleRun>? modulesRun = null, RunIdentity? self = null)
    {
        try { return CorrelationEngine.Apply(facts, sidecarBaseDirectory, footprint, modulesRun: modulesRun, self: self); }
        catch (Exception ex)
        {
            footprint.Record(FootprintKind.Other, CorrelationTable.ModuleId,
                $"Correlation stage failed ({ex.GetType().Name}); no correlation output was produced and every collected fact is unchanged.");
            var kept = facts.Where(f => f.ModuleId != CorrelationTable.ModuleId).ToList();
            try { return CorrelationEngine.StripRefs(kept); }
            catch (Exception) { return kept; }
        }
    }
}
