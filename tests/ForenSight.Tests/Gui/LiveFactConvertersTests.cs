using System.Globalization;
using Avalonia.Data.Converters;
using ForenSight.Core;
using ForenSight.Gui.Converters;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>
/// Gateway #17 (docs/gateways/gui-live-scan-facts-grid.md §5.2) live-scan facts grid: the severity
/// badge classes/label and the "Key fields" column are driven by these converters directly off the
/// raw <c>Fact.Severity</c>/<c>Fact.Fields</c> values the DataGrid binds. Pure logic, no Avalonia
/// runtime/Application needed to exercise IValueConverter.Convert — same "reference ForenSight.Gui
/// directly and unit-test the pure part" pattern as <see cref="SeverityTierTests"/>.
/// </summary>
public sealed class LiveFactConvertersTests
{
    private static bool Bool(FuncValueConverter<Severity?, bool> converter, Severity? severity)
        => (bool)converter.Convert(severity, typeof(bool), null, CultureInfo.InvariantCulture)!;

    [Theory]
    [InlineData(Severity.Low, true, false, false, false)]
    [InlineData(Severity.Medium, false, true, false, false)]
    [InlineData(Severity.High, false, false, true, false)]
    [InlineData(Severity.CriticalCsam, false, false, false, true)]
    [InlineData(Severity.CriticalFde, false, false, false, true)]
    [InlineData(Severity.CriticalIoc, false, false, false, true)]
    public void SeverityTierBooleans_MatchExactlyOneFixedTier(
        Severity severity, bool low, bool medium, bool high, bool critical)
    {
        Assert.Equal(low, Bool(LiveFactConverters.IsLow, severity));
        Assert.Equal(medium, Bool(LiveFactConverters.IsMedium, severity));
        Assert.Equal(high, Bool(LiveFactConverters.IsHigh, severity));
        Assert.Equal(critical, Bool(LiveFactConverters.IsCritical, severity));
    }

    [Fact]
    public void NullSeverity_MatchesNoTier_AndLabelsAsEmDash()
    {
        Assert.False(Bool(LiveFactConverters.IsLow, null));
        Assert.False(Bool(LiveFactConverters.IsMedium, null));
        Assert.False(Bool(LiveFactConverters.IsHigh, null));
        Assert.False(Bool(LiveFactConverters.IsCritical, null));
        Assert.Equal("—", LiveFactConverters.Label.Convert(null, typeof(string), null, CultureInfo.InvariantCulture));
    }

    [Theory]
    [InlineData(Severity.Low, "Low")]
    [InlineData(Severity.Medium, "Medium")]
    [InlineData(Severity.High, "High")]
    [InlineData(Severity.CriticalCsam, "Critical · CSAM")]
    [InlineData(Severity.CriticalFde, "Critical · FDE")]
    [InlineData(Severity.CriticalIoc, "Critical · IOC")]
    public void Label_MatchesSeverityTierMapping(Severity severity, string expected)
    {
        var label = LiveFactConverters.Label.Convert(severity, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Equal(expected, label);
    }

    [Fact]
    public void FieldsConverter_JoinsKeyValuePairs_AndHandlesEmpty()
    {
        var fields = new Dictionary<string, string?> { ["path"] = "/etc/passwd", ["size"] = "1234" };
        var text = LiveFactConverters.Fields.Convert(fields, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Equal("path=/etc/passwd   size=1234", text);

        var empty = LiveFactConverters.Fields.Convert(
            new Dictionary<string, string?>(), typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Equal("", empty);

        var nullDict = LiveFactConverters.Fields.Convert(null, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Equal("", nullDict);
    }
}
