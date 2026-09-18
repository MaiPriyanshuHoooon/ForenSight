using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// CLAUDE.md §2a (operator decision, 2026-09-13): a noise-stamped fact is REMOVED from both
/// facts.json and report.html unless an analyzer scores it Medium or above -- there is no toggle any
/// more. Two places still described the pre-§2a "hidden behind a one-click toggle" behaviour after it
/// shipped: this file's own top-level _comment (fixed in b36e6d2) and the "ext4del-user-cache" rule's
/// "reason" text (docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.2/§3, found still stale this round). This test
/// guards against either regressing.
/// </summary>
public sealed class NoiseRulesStaleTextTests
{
    [Fact]
    public void No_rule_reason_describes_the_pre_2a_toggle_behaviour()
    {
        var (ruleSet, _) = NoiseClassifier.LoadRules(AppContext.BaseDirectory);

        // Not a bare "toggle" ban -- "there is no toggle" is the CORRECT, current wording. The stale
        // claim is specifically that a stamped row stays visible BEHIND one.
        foreach (var rule in ruleSet.Rules)
            Assert.DoesNotContain("behind", rule.Reason, StringComparison.OrdinalIgnoreCase);
    }
}
