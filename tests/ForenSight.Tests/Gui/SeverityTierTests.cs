using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>Gateway #10 GUI follow-up: severity badge on each search hit. <see cref="SeverityTier"/>
/// maps the six Fact.Severity enum names onto UI.md's four fixed tiers — the three Critical* variants
/// must all share the "critical" tier/color but keep a distinguishable label.</summary>
public sealed class SeverityTierTests
{
    [Theory]
    [InlineData("Low", "low", "Low")]
    [InlineData("Medium", "medium", "Medium")]
    [InlineData("High", "high", "High")]
    [InlineData("CriticalCsam", "critical", "Critical · CSAM")]
    [InlineData("CriticalFde", "critical", "Critical · FDE")]
    [InlineData("CriticalIoc", "critical", "Critical · IOC")]
    public void KnownSeverity_MapsToFixedTierAndLabel(string raw, string expectedTier, string expectedLabel)
    {
        var (tier, label) = SeverityTier.Map(raw);
        Assert.Equal(expectedTier, tier);
        Assert.Equal(expectedLabel, label);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("SomethingUnrecognized")]
    public void NullOrUnknownSeverity_MapsToNoBadge(string? raw)
    {
        var (tier, label) = SeverityTier.Map(raw);
        Assert.Null(tier);
        Assert.Null(label);
    }

    [Fact]
    public void AllThreeCriticalVariants_ShareTheSameTierColor_ButDistinctLabels()
    {
        var csam = SeverityTier.Map("CriticalCsam");
        var fde = SeverityTier.Map("CriticalFde");
        var ioc = SeverityTier.Map("CriticalIoc");

        Assert.Equal("critical", csam.Tier);
        Assert.Equal(csam.Tier, fde.Tier);
        Assert.Equal(csam.Tier, ioc.Tier);

        Assert.NotEqual(csam.Label, fde.Label);
        Assert.NotEqual(fde.Label, ioc.Label);
    }
}
