using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>The two footer limits on the Modules screen reach the scan, and blank means no limit.</summary>
public sealed class ScanLimitsTests
{
    private static ModuleSelectionViewModel NewVm() => new(new ModuleRegistry().RegisterDefaults());

    [Fact]
    public void Blank_means_no_age_limit_and_default_row_cap()
    {
        var vm = NewVm();
        Assert.Null(vm.EffectiveStaleAfterDays);
        Assert.Null(vm.EffectiveReportFactCap);
        Assert.False(vm.HasLimitsError);
    }

    [Fact]
    public void Typed_values_become_numbers()
    {
        var vm = NewVm();
        vm.StaleAfterDays = "30";
        vm.ReportFactCap = "250";
        Assert.Equal(30, vm.EffectiveStaleAfterDays);
        Assert.Equal(250, vm.EffectiveReportFactCap);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("abc")]
    public void Invalid_values_are_an_error_not_silent_no_limit(string text)
    {
        var vm = NewVm();
        vm.StaleAfterDays = text;
        Assert.True(vm.HasLimitsError);
        Assert.False(vm.IsValid);
    }

    [Fact]
    public void Row_cap_reaches_the_report_budget()
    {
        var facts = Enumerable.Range(0, 10)
            .Select(i => new Fact("m.x", "Sub", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["n"] = i.ToString() }))
            .ToList();
        Assert.Equal(3, ReportBudget.Apply(facts, 3).Carried.Count);
        Assert.Equal(10, ReportBudget.Apply(facts, ReportBudget.DefaultPerSubArtifactCap).Carried.Count);
    }

    [Fact]
    public void Gui_hands_both_values_to_the_scan_runner()
    {
        var gui = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "ForenSight.Gui", "ViewModels");
        var main = File.ReadAllText(Path.Combine(gui, "MainWindowViewModel.cs"));
        var live = File.ReadAllText(Path.Combine(gui, "LiveScanViewModel.cs"));
        Assert.Contains("_session.StaleAfterDays = ModuleStep.EffectiveStaleAfterDays", main);
        Assert.Contains("_session.ReportFactCap = ModuleStep.EffectiveReportFactCap", main);
        Assert.Contains("staleBefore: _session.StaleAfterDays", live);
        Assert.Contains("reportFactCap: _session.ReportFactCap ?? ForenSight.Core.ReportBudget.DefaultPerSubArtifactCap", live);
    }

    [Fact]
    public void Limits_start_blank_so_the_scan_has_no_age_cutoff_and_the_default_row_cap()
    {
        var vm = NewVm();
        Assert.Equal("", vm.StaleAfterDays);
        Assert.Null(vm.EffectiveStaleAfterDays);
        Assert.Null(vm.EffectiveReportFactCap);
    }

    [Fact]
    public void Row_cap_shows_digit_grouping_in_any_culture()
    {
        var old = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("de-DE");
            var vm = NewVm();
            vm.ReportFactCap = "12000";
            vm.GroupReportFactCap();
            Assert.Equal("12,000", vm.ReportFactCap);
            Assert.Equal(12000, vm.EffectiveReportFactCap);
            Assert.False(vm.HasLimitsError);
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = old; }
    }

    [Fact]
    public void Every_scan_log_line_passes_the_module_name_formatter()
    {
        var live = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "ForenSight.Gui", "ViewModels", "LiveScanViewModel.cs"));
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(live, @"LogLines\.Add\("));
        Assert.Contains("LogLines.Add(Named(line))", live);
    }
}
