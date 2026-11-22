using ForenSight.Core;
using ForenSight.Gui.Models;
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
        // A tool bundle found above the test binaries (a licence or sidecar folder in an ancestor) decides the default instead of the desktop.
        var expected = ForenSight.Gui.Models.ToolBundle.Found ? ForenSight.Gui.Models.ToolBundle.DefaultOutputDirectory() : Environment.GetFolderPath(Environment.SpecialFolder.Desktop);

        Assert.StartsWith(expected, vm.OutputDirectory);
        if (!ForenSight.Gui.Models.ToolBundle.Found) Assert.NotEqual(expected, vm.OutputDirectory);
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

    // ---- Validation is revealed on demand, never on arrival -------------------------------------

    [Fact]
    public void The_case_number_error_is_not_shown_before_the_operator_tries_to_continue()
    {
        var vm = new TemplateSelectorViewModel();

        Assert.True(vm.HasCaseNumberError);   // it IS invalid
        Assert.False(vm.ShowCaseNumberError); // ...but the operator hasn't been shown a red error yet
    }

    [Fact]
    public void Trying_to_continue_while_blank_reveals_the_error_and_typing_a_valid_value_retires_it()
    {
        var vm = new MainWindowViewModel();
        Assert.False(vm.TemplateStep.ShowCaseNumberError);

        vm.NextCommand.Execute(null);

        Assert.Equal(WizardStep.Template, vm.CurrentStep);      // refused
        Assert.True(vm.TemplateStep.ShowCaseNumberError);       // and explained
        Assert.NotNull(vm.NavigationNotice);

        vm.TemplateStep.CaseNumber = "2026-CF-0042";

        // The error disappearing the moment the value is accepted IS the "you may proceed" signal.
        Assert.False(vm.TemplateStep.ShowCaseNumberError);
        Assert.True(vm.CanGoNext);
    }

    [Fact]
    public void An_invalid_character_keeps_the_error_visible_once_it_has_been_revealed()
    {
        var vm = new TemplateSelectorViewModel();
        vm.RevealValidation();
        Assert.True(vm.ShowCaseNumberError);

        vm.CaseNumber = "2026/CF/0042";
        Assert.True(vm.ShowCaseNumberError);
        Assert.Contains("Invalid format", vm.CaseNumberError);

        vm.CaseNumber = "2026-CF-0042";
        Assert.False(vm.ShowCaseNumberError);
    }

    // ---- The refusal notice is transient and screen-scoped --------------------------------------

    [Fact]
    public void A_refusal_notice_does_not_follow_the_operator_to_another_screen()
    {
        var vm = new MainWindowViewModel();
        vm.NextCommand.Execute(null);
        Assert.NotNull(vm.NavigationNotice);

        vm.GoToLicensingCommand.Execute(null);

        Assert.Null(vm.NavigationNotice);
    }

    [Fact]
    public void A_refusal_notice_is_retired_by_a_successful_navigation()
    {
        var vm = new MainWindowViewModel();
        vm.NextCommand.Execute(null);
        Assert.NotNull(vm.NavigationNotice);

        vm.TemplateStep.CaseNumber = "2026-CF-0042";
        vm.NextCommand.Execute(null);

        Assert.Equal(WizardStep.Scope, vm.CurrentStep);
        Assert.Null(vm.NavigationNotice);
    }

    // ---- Back unwinds one step at a time ---------------------------------------------------------

    /// <summary>Back used to appear to jump forward: Back and Next shared one right-aligned stack,
    /// so leaving Live Scan made Next reappear and shove Back leftwards, and a second click at the
    /// same spot hit Next and re-ran the scan. The shell now anchors them to opposite edges; this
    /// pins the ViewModel half of that contract.</summary>
    [Fact]
    public void Back_unwinds_the_steps_in_order()
    {
        var vm = new MainWindowViewModel();
        vm.TemplateStep.CaseNumber = "2026-CF-0042";

        vm.NextCommand.Execute(null);
        Assert.Equal(WizardStep.Scope, vm.CurrentStep);

        var drive = vm.ScopeStep.VisibleDrives.FirstOrDefault();
        if (drive is null)
            return; // no ready volumes on this host
        drive.IsSelected = true;

        vm.NextCommand.Execute(null);
        Assert.Equal(WizardStep.Modules, vm.CurrentStep);

        vm.BackCommand.Execute(null);
        Assert.Equal(WizardStep.Scope, vm.CurrentStep);

        vm.BackCommand.Execute(null);
        Assert.Equal(WizardStep.Template, vm.CurrentStep);

        Assert.False(vm.CanGoBack); // nothing before the first step
    }

    // ---- Lab / Live module grouping ---------------------------------------------------------------

    [Fact]
    public void Lab_modules_are_hidden_in_live_triage_and_listed_separately_in_lab_mode()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());

        vm.SetLabMode(false);
        Assert.Empty(vm.LabModules);
        Assert.False(vm.ShowLabSection);
        Assert.All(vm.LiveModules, m => Assert.False(m.LabOnly));

        vm.SetLabMode(true);
        if (!vm.Modules.Any(m => m.LabOnly))
            return; // no lab module applies to this host

        Assert.True(vm.ShowLabSection);
        Assert.All(vm.LabModules, m => Assert.True(m.LabOnly));
        Assert.All(vm.LiveModules, m => Assert.False(m.LabOnly));
    }

    [Fact]
    public void Leaving_lab_mode_unticks_lab_modules_so_no_guaranteed_empty_module_is_queued()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());
        vm.SetLabMode(true);
        if (!vm.Modules.Any(m => m.LabOnly))
            return;

        foreach (var m in vm.Modules.Where(m => m.LabOnly))
            m.IsEnabled = true;

        vm.SetLabMode(false);

        Assert.All(vm.Modules.Where(m => m.LabOnly), m => Assert.False(m.IsEnabled));
        Assert.DoesNotContain(vm.SelectedModules, m => m.LabOnly);
    }

    [Fact]
    public void Select_all_toggles_every_visible_module_and_never_a_hidden_one()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());
        vm.SetLabMode(false);

        Assert.Equal("Select All", vm.SelectAllLabel);
        vm.ToggleSelectAllCommand.Execute(null);

        Assert.All(vm.LiveModules, m => Assert.True(m.IsEnabled));
        // Lab modules are not on screen in Live Triage, so select-all must not have armed them.
        Assert.All(vm.Modules.Where(m => m.LabOnly), m => Assert.False(m.IsEnabled));
        Assert.Equal("Clear All", vm.SelectAllLabel);

        vm.ToggleSelectAllCommand.Execute(null);
        Assert.All(vm.Modules, m => Assert.False(m.IsEnabled));
    }

    /// <summary>Select-all used to arm the module rows and leave every option inside them off, so a
    /// screen that looked fully selected wasn't. It now sweeps the options and the malware card too
    /// — but never the three that put traffic on the network, and never an option belonging to an OS
    /// this is not.</summary>
    [Fact]
    public void Select_all_arms_the_options_inside_each_module_except_off_host_and_wrong_os_ones()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());
        vm.SetLabMode(true);

        vm.ToggleSelectAllCommand.Execute(null);

        var options = vm.Modules.Where(m => m.IsEnabled).SelectMany(m => m.Options).ToList();
        Assert.NotEmpty(options);
        Assert.All(options.Where(o => o.IncludeInSelectAll), o => Assert.True(o.IsOn, o.Flag));
        Assert.All(options.Where(o => !o.IncludeInSelectAll), o => Assert.False(o.IsOn, o.Flag));

        // The capability cards that are not modules are part of "all" too.
        Assert.True(vm.MalwareDetection);

        // Nothing leaves the machine unless the operator ticks it themselves.
        Assert.False(vm.ActiveNetworkSweep);
        Assert.False(vm.ReverseDns);
        Assert.False(vm.ExternalIp);

        // And --hash-all stays off: it changes the ORDER OF MAGNITUDE of the scan (a measured run sat
        // in File Types for over an hour), which is not something one button should arm for you.
        Assert.False(vm.HashAll);

        vm.ToggleSelectAllCommand.Execute(null);
        Assert.All(vm.Modules.SelectMany(m => m.Options), o => Assert.False(o.IsOn, o.Flag));
        Assert.False(vm.MalwareDetection);
    }

    /// <summary>"Select All" arms --hash-all, which turns a minutes-long fingerprint pass into an
    /// hours-long one. That was only ever said in a paragraph inside a collapsed drawer, so an
    /// operator who pressed one button had no way to know. The card states it.</summary>
    [Fact]
    public void The_malware_card_states_how_long_the_current_choice_will_take()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());
        vm.SetLabMode(true);

        // Off: nothing to say about duration.
        Assert.False(vm.HasMalwareDetectionCost);

        vm.MalwareDetection = true;
        Assert.True(vm.HasMalwareDetectionCost);
        Assert.Contains("Faster pass", vm.MalwareDetectionCost);

        vm.HashAll = true;
        Assert.Contains("hours", vm.MalwareDetectionCost);
        Assert.Contains("Every readable file", vm.MalwareDetectionCost);

        // Select all turns the card on and deliberately leaves --hash-all off, so what it leaves
        // behind is the fast pass.
        vm.ToggleSelectAllCommand.Execute(null);
        Assert.True(vm.MalwareDetection);
        Assert.False(vm.HashAll);
        Assert.Contains("Faster pass", vm.MalwareDetectionCost);
    }

    // ---- Module display names fit the sidebar ---------------------------------------------------

    /// <summary>Long names overflowed the report/GUI sidebar ("Keyword Hits + Hash Matching" was
    /// rendering as "Keyword Hits + Hash …"). Every module label is at most two words; a trailing "(Lab)" is a tier badge and is not counted.</summary>
    [Fact]
    public void Every_module_display_name_is_at_most_two_words()
    {
        var registry = ModuleRegistry.CreateDefault().RegisterDefaults();

        var offenders = registry.All
            .Select(m => m.DisplayName)
            .Concat(registry.Analyzers.Select(a => a.DisplayName))
            .Select(n => n.EndsWith(" (Lab)", StringComparison.Ordinal) ? n[..^6] : n)
            .Where(n => n.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length > 2)
            .ToList();

        Assert.Empty(offenders);
    }
}
