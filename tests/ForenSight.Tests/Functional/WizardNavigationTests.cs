using ForenSight.Core;
using ForenSight.Gui.ViewModels;
using ForenSight.Modules;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The wizard rules an investigator actually depends on, asserted on the ViewModels rather than
/// through the rendered UI: a scan can never be produced without a case number, the case number can
/// never carry a character that would break the file names it is stamped into, and the volume list
/// hides OS-internal mounts without ever hiding them irreversibly.
/// </summary>
public sealed class WizardNavigationTests
{
    // ---- Case number is mandatory + filename-safe ---------------------------------------------

    [Fact]
    public void Blank_case_number_blocks_the_first_step()
    {
        var vm = new TemplateSelectorViewModel();

        Assert.Equal("", vm.CaseNumber);
        Assert.True(vm.HasCaseNumberError);
        Assert.False(vm.IsValid);
    }

    [Theory]
    [InlineData("   ")]
    [InlineData("\t")]
    public void Whitespace_only_case_number_is_still_blank(string value)
    {
        var vm = new TemplateSelectorViewModel { CaseNumber = value };

        Assert.True(vm.HasCaseNumberError);
        Assert.False(vm.IsValid);
    }

    [Theory]
    [InlineData("2026/CF/0042")]
    [InlineData("2026\\CF\\0042")]
    [InlineData("CASE:42")]
    [InlineData("CASE*42")]
    [InlineData("CASE?42")]
    [InlineData("CASE\"42")]
    [InlineData("CASE<42")]
    [InlineData("CASE>42")]
    [InlineData("CASE|42")]
    public void Path_breaking_characters_are_rejected(string value)
    {
        var vm = new TemplateSelectorViewModel { CaseNumber = value };

        Assert.True(vm.HasCaseNumberError);
        Assert.False(vm.IsValid);
    }

    [Theory]
    [InlineData("2026-CF-0042")]
    [InlineData("OP GLASSHOUSE 17")]
    [InlineData("RG.2026.11")]
    public void A_realistic_case_number_passes(string value)
    {
        var vm = new TemplateSelectorViewModel { CaseNumber = value };

        Assert.False(vm.HasCaseNumberError);
        Assert.Null(vm.CaseNumberError);
        Assert.True(vm.IsValid);
    }

    [Fact]
    public void A_blank_output_folder_also_blocks_the_step()
    {
        var vm = new TemplateSelectorViewModel { CaseNumber = "2026-CF-0042", OutputDirectory = "" };

        Assert.False(vm.IsValid);
    }

    /// <summary>The output folder moved onto this screen from the volume screen; it must still
    /// default to a real per-user location rather than a hardcoded absolute path.</summary>
    [Fact]
    public void Output_folder_defaults_under_the_users_own_desktop()
    {
        var vm = new TemplateSelectorViewModel();
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);

        Assert.StartsWith(desktop, vm.OutputDirectory);
        Assert.NotEqual(desktop, vm.OutputDirectory);
    }

    // ---- Volume list ---------------------------------------------------------------------------

    [Fact]
    public void Volume_list_hides_system_mounts_by_default_but_never_loses_them()
    {
        var vm = new ScopeSelectionViewModel();

        // Every volume is still enumerated; only the VISIBLE projection is filtered.
        Assert.All(vm.VisibleDrives, d => Assert.Contains(d, vm.Drives));

        if (vm.HasSecondaryVolumes)
        {
            Assert.True(vm.VisibleDrives.Count() < vm.Drives.Count,
                "secondary volumes exist, so the default view must be shorter than the full list");

            vm.ToggleShowAllVolumesCommand.Execute(null);
            Assert.Equal(vm.Drives.Count, vm.VisibleDrives.Count());
        }
    }

    /// <summary>Select-all must never arm a mount the operator cannot see — that is the whole point
    /// of hiding them.</summary>
    [Fact]
    public void Select_all_only_touches_visible_volumes()
    {
        var vm = new ScopeSelectionViewModel();
        if (!vm.HasSecondaryVolumes)
            return; // nothing hidden on this host; the rule is vacuously satisfied

        foreach (var d in vm.Drives)
            d.IsSelected = false;

        vm.ToggleSelectAllCommand.Execute(null);

        Assert.All(vm.Drives.Where(d => !d.IsPrimary), d => Assert.False(d.IsSelected));
    }

    [Fact]
    public void A_volume_must_be_selected_before_the_scope_step_is_valid()
    {
        var vm = new ScopeSelectionViewModel();

        foreach (var d in vm.Drives)
            d.IsSelected = false;
        Assert.False(vm.IsValid);

        var first = vm.VisibleDrives.FirstOrDefault();
        if (first is null)
            return; // no ready volumes on this host

        first.IsSelected = true;
        Assert.True(vm.IsValid);
        Assert.Equal(first.RootPath, vm.PrimaryTargetPath);
    }

    // ---- Module display names fit the sidebar ---------------------------------------------------

    /// <summary>Long names overflowed the report/GUI sidebar ("Keyword Hits + Hash Matching" was
    /// rendering as "Keyword Hits + Hash …"). Every module label is now at most two words.</summary>
    [Fact]
    public void Every_module_display_name_is_at_most_two_words()
    {
        var registry = ModuleRegistry.CreateDefault().RegisterDefaults();

        var offenders = registry.All
            .Select(m => m.DisplayName)
            .Concat(registry.Analyzers.Select(a => a.DisplayName))
            .Where(n => n.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length > 2)
            .ToList();

        Assert.Empty(offenders);
    }
}
