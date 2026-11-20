using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Scan options now render inside the module that reads them, keyed by module id. That key is the
/// whole risk: a typo, or a module id that changes, and the option silently stops appearing in the
/// GUI — no exception, no failed build, just a checkbox nobody can find. Same invisible-failure
/// class as a collector reading a path that does not exist, so it gets the same kind of tripwire.
/// </summary>
public sealed class GuiInlineModuleOptionsTests
{
    private static ModuleSelectionViewModel NewVm() =>
        new(new ModuleRegistry().RegisterDefaults());

    [Fact]
    public void Turning_on_malware_detection_switches_on_the_module_that_does_the_work()
    {
        // It is a capability, not a module — a second collector would hash every file twice. The
        // card says File Types is switched on automatically; this is that promise.
        var vm = NewVm();
        var fileTypes = vm.Modules.Single(m => m.Id == "crossplatform.filecategory");
        Assert.False(fileTypes.IsEnabled);

        vm.MalwareDetection = true;

        Assert.True(fileTypes.IsEnabled);
        Assert.Contains(vm.SelectedModules, m => m.Id == "crossplatform.filecategory");
    }

    [Fact]
    public void A_module_switched_on_for_you_says_why_and_stays_visible()
    {
        // Tick one thing, two rows light up. Without the note that reads as a second choice the
        // operator never made. The row stays visible and ticked on purpose: an investigator has to
        // be able to see every module that is going to run.
        var vm = NewVm();
        vm.SetLabMode(true);
        var fileTypes = vm.Modules.Single(m => m.Id == "crossplatform.filecategory");

        Assert.False(fileTypes.HasRequiredByNote);

        vm.MalwareDetection = true;

        Assert.True(fileTypes.IsEnabled);
        Assert.True(fileTypes.HasRequiredByNote);
        Assert.Contains("Malware Detection", fileTypes.RequiredByNote!, StringComparison.Ordinal);

        vm.MalwareDetection = false;

        // The note goes when the reason goes — a stale one would explain a state that no longer holds.
        Assert.False(fileTypes.HasRequiredByNote);
    }

    [Fact]
    public void Turning_malware_detection_off_cannot_leave_a_whole_volume_read_armed()
    {
        var vm = NewVm();
        vm.SetLabMode(true);
        vm.MalwareDetection = true;
        vm.HashAll = true;

        vm.MalwareDetection = false;

        // Leaving this set would run a whole-volume read the operator believes they switched off.
        Assert.False(vm.HashAll);
    }

    [Fact]
    public void The_off_note_says_it_cannot_answer_the_question_either_way()
    {
        // "No malware found" and "nothing was ever fingerprinted" must never read the same.
        var vm = NewVm();
        Assert.Contains("records nothing about malware", vm.MalwareDetectionNote, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_module_id_that_owns_options_actually_exists_in_the_registry()
    {
        var vm = NewVm();

        // At least one module on this host must carry options; zero would mean the mapping key
        // stopped matching any registered id, which is exactly the silent failure.
        Assert.Contains(vm.Modules, m => m.HasOptions);

        foreach (var module in vm.Modules.Where(m => m.HasOptions))
        {
            Assert.All(module.Options, o =>
            {
                Assert.False(string.IsNullOrWhiteSpace(o.Name));
                Assert.StartsWith("--", o.Flag, StringComparison.Ordinal);
                // The cost line has to say what ticking it costs, not restate the name.
                Assert.NotEqual(o.Name, o.Cost);
                Assert.True(o.Cost.Length > 40, $"'{o.Flag}' has no real cost explanation.");
            });
        }
    }

    [Fact]
    public void An_option_row_writes_through_to_the_flag_the_scan_actually_reads()
    {
        var vm = NewVm();
        vm.SetLabMode(true);

        var hashAll = vm.MalwareOptions.Single(o => o.Flag == "--hash-all");

        Assert.False(vm.HashAll);
        hashAll.IsOn = true;

        // The row is a view onto the VM property, never a second copy — MainWindowViewModel still
        // reads ModuleStep.HashAll, so a row that kept its own bool would silently do nothing.
        Assert.True(vm.HashAll);
    }

    [Fact]
    public void Leaving_lab_mode_is_reflected_back_on_the_option_row()
    {
        var vm = NewVm();
        vm.SetLabMode(true);
        var hashAll = vm.MalwareOptions.Single(o => o.Flag == "--hash-all");
        hashAll.IsOn = true;

        vm.SetLabMode(false);

        Assert.False(vm.HashAll);
        Assert.False(hashAll.IsOn); // the row re-read the value, rather than showing a stale tick
    }

    [Fact]
    public void Whole_filesystem_option_is_off_by_default_and_warns_only_when_ticked()
    {
        var vm = NewVm();
        var opt = vm.Modules.SelectMany(m => m.Options).First(o => o.Flag == "--all-filesystem-records");

        Assert.False(opt.IsOn);
        Assert.False(opt.ShowWarning);
        opt.IsOn = true;
        Assert.True(opt.ShowWarning);
        opt.IsOn = false;
        Assert.False(opt.ShowWarning);
    }

    [Fact]
    public void Carving_templates_carve_free_space_only_and_never_arm_the_whole_disk()
    {
        var catalog = System.Text.Json.JsonSerializer.Deserialize<ForenSight.Core.ScanTemplateCatalog>(
            ForenSight.Modules.Common.ScanTemplateCatalogSource.ReadEmbeddedJson(),
            new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        var carving = catalog.Templates!.Where(t => t.Flag("carveUnallocated")).ToList();
        Assert.NotEmpty(carving);

        foreach (var template in carving)
        {
            var lab = NewVm();
            lab.SetLabMode(true);
            lab.ApplyTemplate(template);
            Assert.True(lab.CarveUnallocated, template.Id);
            Assert.False(lab.CarveWholeDisk, template.Id);

            // Live mode drops every Lab-only flag.
            var live = NewVm();
            live.SetLabMode(false);
            live.ApplyTemplate(template);
            Assert.False(live.CarveUnallocated, template.Id);
            Assert.False(live.CarveWholeDisk, template.Id);
        }
    }

    [Fact]
    public void Whole_disk_carve_option_warns_only_when_ticked()
    {
        var opt = NewVm().Modules.SelectMany(m => m.Options).First(o => o.Flag == "--carve-whole-disk");
        Assert.False(opt.IsOn);
        Assert.False(opt.ShowWarning);
        opt.IsOn = true;
        Assert.True(opt.ShowWarning);
    }

    [Fact]
    public void The_three_off_host_options_are_marked_as_such_and_nothing_else_is()
    {
        var vm = NewVm();
        var offHost = vm.Modules.SelectMany(m => m.Options).Where(o => o.IsOffHost).Select(o => o.Flag).ToList();

        // These are the only options in the product that send traffic off the machine. If a fourth
        // ever appears it must be marked here too, and if one of these loses the marking the
        // operator ticks it without being told what leaves the host.
        Assert.Equal(
            new[] { "--active-network-sweep", "--reverse-dns", "--external-ip" }.Order(),
            offHost.Order());

        foreach (var option in vm.Modules.SelectMany(m => m.Options).Where(o => o.IsOffHost))
            Assert.Contains("leaves this computer", option.Cost, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_template_never_arms_an_off_host_option()
    {
        // A template is a saved preset. Traffic leaving a seized machine is a decision made in
        // front of that machine, knowingly, every time — never something a preset turns on.
        var vm = NewVm();
        vm.SetLabMode(true);

        foreach (var flag in new[] { "--active-network-sweep", "--reverse-dns", "--external-ip" })
            Assert.False(vm.Modules.SelectMany(m => m.Options).Single(o => o.Flag == flag).IsOn);

        Assert.False(vm.ActiveNetworkSweep);
        Assert.False(vm.ReverseDns);
        Assert.False(vm.ExternalIp);
    }

    [Fact]
    public void The_session_carries_every_newly_reachable_flag_and_reset_clears_it()
    {
        var session = new ScanSession
        {
            AllEventIds = true, AllLogRecords = true, AllContainerLogs = true,
            KeepServicingArtifacts = true, IncludeSystemDeletions = true, CarveWholeDisk = true,
            Screenshot = true, ActiveNetworkSweep = true, ReverseDns = true, ExternalIp = true,
            HashScopeRoots = new[] { "/Users" },
        };

        session.Reset();

        Assert.False(session.AllEventIds);
        Assert.False(session.AllLogRecords);
        Assert.False(session.AllContainerLogs);
        Assert.False(session.KeepServicingArtifacts);
        Assert.False(session.IncludeSystemDeletions);
        Assert.False(session.CarveWholeDisk);
        Assert.False(session.Screenshot);
        Assert.False(session.ActiveNetworkSweep);
        Assert.False(session.ReverseDns);
        Assert.False(session.ExternalIp);
        Assert.Empty(session.HashScopeRoots);
    }

    [Theory]
    [InlineData("Malware search")]
    [InlineData("Document Text")]
    public void Narrowing_a_folder_scope_always_names_what_was_left_out(string what)
    {
        // A scoped run's silence about a folder is silence, not a clean result. If this summary
        // ever stops saying so, an operator will clear a machine that was never examined.
        var scope = new FolderScope("t", what);
        scope.Rebuild(new[] { "/v/Users", "/v/Applications", "/v/Library" });
        scope.Roots[0].IsSelected = true;

        Assert.Equal(new[] { "/v/Users" }, scope.Selected);
        Assert.StartsWith(what, scope.Summary, StringComparison.Ordinal);
        Assert.Contains("Applications, Library will not be examined", scope.Summary, StringComparison.Ordinal);
        Assert.Contains("the scan records nothing about them", scope.Summary, StringComparison.Ordinal);
        Assert.Equal("1 of 3 Folders", scope.Headline);
    }

    [Fact]
    public void Selecting_no_folder_or_every_folder_means_the_whole_volume()
    {
        var scope = new FolderScope("t", "Document Text");
        scope.Rebuild(new[] { "/v/Users", "/v/Library" });
        Assert.Empty(scope.Selected);
        Assert.Contains("Every folder", scope.Summary, StringComparison.Ordinal);
        Assert.Equal("All Folders", scope.Headline);

        scope.ToggleAllCommand.Execute(null);
        Assert.Equal(2, scope.Selected.Count);
        Assert.Contains("Every folder", scope.Summary, StringComparison.Ordinal);
        Assert.Equal("Clear All", scope.SelectAllLabel);
    }

    [Fact]
    public void Each_big_module_carries_its_own_folder_dropdown_and_only_shows_it_when_ticked()
    {
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());
        var docs = vm.Modules.Single(m => m.Id == "crossplatform.contentextraction");
        var deleted = vm.Modules.Single(m => m.Id == "crossplatform.deletedfiles");
        Assert.Same(vm.DocumentScope, docs.Folders);
        Assert.Same(vm.DeletedScope, deleted.Folders);
        Assert.Null(vm.Modules.Single(m => m.Id == "crossplatform.browser").Folders);

        deleted.IsEnabled = false;
        Assert.False(deleted.ShowFolders);
        deleted.IsEnabled = true;
        Assert.False(deleted.ShowFolders); // folders sit behind the module's options disclosure
        Assert.True(deleted.ShowOptionToggle);
        deleted.IsExpanded = true;
        Assert.True(deleted.ShowFolders);
    }

    [Fact]
    public void Document_and_deleted_dropdowns_list_user_folders_first_malware_keeps_top_level()
    {
        using var dir = new TempDirectory();
        var home = Path.Combine(dir.Path, OperatingSystem.IsLinux() ? "home" : "Users", "alice");
        Directory.CreateDirectory(Path.Combine(home, "Desktop"));
        Directory.CreateDirectory(Path.Combine(home, "Downloads"));
        Directory.CreateDirectory(Path.Combine(dir.Path, "Library"));
        var vm = new ModuleSelectionViewModel(ModuleRegistry.CreateDefault().RegisterDefaults());

        vm.SetScanRoots(new[] { dir.Path });

        Assert.Equal(new[] { "alice › Desktop", "alice › Downloads" }, vm.DocumentScope.Roots.Take(2).Select(r => r.Name));
        Assert.Equal(vm.DocumentScope.Roots.Select(r => r.Name), vm.DeletedScope.Roots.Select(r => r.Name));
        Assert.DoesNotContain(vm.MalwareScope.Roots, r => r.Name.Contains('›'));
        Assert.Contains("will not be reported", DeletedSummaryWithOneTicked(vm), StringComparison.Ordinal);
    }

    private static string DeletedSummaryWithOneTicked(ModuleSelectionViewModel vm)
    {
        vm.DeletedScope.Roots[0].IsSelected = true;
        return vm.DeletedScope.Summary;
    }
}
