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
        string sidecarBaseDirectory, FootprintLog footprint) =>
        CorrelationEngine.Apply(
            FrequencyStacker.Apply(
                CarvedNameAnalyzer.MergeIntoCarves(
                    NoiseClassifier.Classify(facts, hostOs, staleBefore, sidecarBaseDirectory, footprint), footprint),
                footprint),
            sidecarBaseDirectory, footprint);
}
