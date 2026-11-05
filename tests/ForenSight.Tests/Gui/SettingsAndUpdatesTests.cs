using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ForenSight.Tests.Functional;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>Settings page and Updates page rules, asserted on the ViewModels: Auto yields nulls, presets yield numbers, files are written only on click.</summary>
[Collection("HeadlessAvalonia")]
public sealed class SettingsAndUpdatesTests
{
    public SettingsAndUpdatesTests() => HeadlessAvaloniaBoot.Ensure();

    [Fact]
    public void Preset_json_round_trips_with_optional_sidecar()
    {
        using var dir = new TempDirectory();
        var file = PresetStore.PathFor(dir.Path);
        var presets = new List<PerformancePreset> { new("HQ Workstation", 6, 15, "/data/sidecar"), new("Light", 2, 4) };

        Assert.Null(PresetStore.Save(file, presets));
        var (loaded, error) = PresetStore.Load(file);

        Assert.Null(error);
        Assert.Equal(presets, loaded);
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var second = doc.RootElement[1];
        Assert.Equal("Light", second.GetProperty("name").GetString());
        Assert.Equal(2, second.GetProperty("parallelModules").GetInt32());
        Assert.False(second.TryGetProperty("sidecarPath", out _));
    }

    [Fact]
    public void Corrupt_presets_file_is_ignored_and_reported_without_throwing()
    {
        using var dir = new TempDirectory();
        var file = PresetStore.PathFor(dir.Path);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "{ not json");
        var before = File.ReadAllText(file);

        var vm = new SettingsViewModel(dir.Path);

        Assert.True(vm.IsAuto);
        Assert.NotNull(vm.PresetsMessage);
        Assert.Equal(new[] { SettingsViewModel.AutoLabel }, vm.PresetNames);
        Assert.Equal(before, File.ReadAllText(file)); // reading never rewrites
    }

    [Fact]
    public void Launch_writes_nothing_and_starts_in_auto_with_null_effective_values()
    {
        using var dir = new TempDirectory();
        var vm = new SettingsViewModel(dir.Path);

        Assert.False(Directory.Exists(Path.Combine(dir.Path, "settings")));
        Assert.True(vm.IsAuto);
        Assert.Null(vm.EffectiveParallelModules);
        Assert.Null(vm.EffectiveWorkers);
        Assert.Null(vm.SidecarPath);
        Assert.StartsWith("Performance: Auto (", vm.PerformanceSummary);
    }

    [Fact]
    public void Editing_a_number_switches_to_custom_and_a_preset_yields_its_numbers()
    {
        using var dir = new TempDirectory();
        var vm = new SettingsViewModel(dir.Path);

        vm.ModulesValue = 2; // within the core-scaled caps of a 2-core host
        Assert.Equal(SettingsViewModel.CustomLabel, vm.SelectedPreset);
        Assert.Equal(2, vm.EffectiveParallelModules);

        vm.NewPresetName = "HQ Workstation";
        vm.WorkersValue = 4;
        vm.ConfirmSavePresetCommand.Execute(null);
        Assert.True(File.Exists(vm.PresetsFilePath));
        Assert.Equal("HQ Workstation", vm.SelectedPreset);
        Assert.DoesNotContain(SettingsViewModel.CustomLabel, vm.PresetNames);

        vm.ResetToAutoCommand.Execute(null);
        Assert.Null(vm.EffectiveParallelModules);
        Assert.Null(vm.EffectiveWorkers);

        vm.SelectedPreset = "HQ Workstation";
        Assert.Equal(2, vm.EffectiveParallelModules);
        Assert.Equal(4, vm.EffectiveWorkers);

        // A fresh launch keeps the preset in the list but never selects it.
        var relaunched = new SettingsViewModel(dir.Path);
        Assert.True(relaunched.IsAuto);
        Assert.Contains("HQ Workstation", relaunched.PresetNames);

        vm.DeletePresetCommand.Execute(null);
        Assert.True(vm.IsAuto);
        Assert.Empty(PresetStore.Load(vm.PresetsFilePath).Presets);
    }

    [Fact]
    public void A_failed_save_is_reported_and_leaves_the_list_unchanged()
    {
        using var dir = new TempDirectory();
        var blocker = Path.Combine(dir.Path, "settings");
        File.WriteAllText(blocker, "a file where the settings folder should be");
        var vm = new SettingsViewModel(dir.Path) { NewPresetName = "X" };

        vm.ConfirmSavePresetCommand.Execute(null);

        Assert.NotNull(vm.PresetsMessage);
        Assert.Equal(new[] { SettingsViewModel.AutoLabel }, vm.PresetNames);
    }

    [Fact]
    public void Reserved_preset_names_are_refused()
    {
        using var dir = new TempDirectory();
        var vm = new SettingsViewModel(dir.Path) { NewPresetName = "custom" };

        vm.ConfirmSavePresetCommand.Execute(null);

        Assert.NotNull(vm.PresetsMessage);
        Assert.False(File.Exists(vm.PresetsFilePath));
    }

    [Fact]
    public void A_folder_without_reference_data_is_refused_and_the_old_value_kept()
    {
        using var dir = new TempDirectory();
        var good = Path.Combine(dir.Path, "good");
        Directory.CreateDirectory(Path.Combine(good, "keywords"));
        var empty = Path.Combine(dir.Path, "empty");
        Directory.CreateDirectory(empty);
        var vm = new SettingsViewModel(dir.Path);
        var changes = 0;
        vm.EffectiveChanged += () => changes++;

        Assert.True(vm.TrySetSidecar(good));
        Assert.Equal(good, vm.ResolvedSidecar);
        var seen = changes;

        Assert.False(vm.TrySetSidecar(empty));
        Assert.Equal(good, vm.SidecarPath);
        Assert.Contains("No keywords/", vm.SidecarNotice);
        Assert.Equal(seen, changes);

        vm.UseDefaultSidecarCommand.Execute(null);
        Assert.Null(vm.SidecarPath);
    }

    [Fact]
    public void A_preset_whose_sidecar_is_gone_falls_back_to_default_with_a_warning()
    {
        using var dir = new TempDirectory();
        var file = PresetStore.PathFor(dir.Path);
        Assert.Null(PresetStore.Save(file, new[] { new PerformancePreset("Remote", 2, 8, Path.Combine(dir.Path, "vanished")) }));
        var vm = new SettingsViewModel(dir.Path);

        vm.SelectedPreset = "Remote";

        Assert.Null(vm.SidecarPath);
        Assert.Contains("not found", vm.PresetsMessage);
        Assert.Equal(2, vm.EffectiveParallelModules);
    }

    [Fact]
    public void Updates_page_is_unavailable_while_a_scan_is_running()
    {
        var main = new MainWindowViewModel();
        Assert.True(main.Updates.IsAvailable);

        main.LiveScanStep.IsRunning = true;
        Assert.True(main.Updates.IsScanRunning);
        Assert.False(main.Updates.IsAvailable);
        Assert.False(main.Updates.InstallCommand.CanExecute(null));
        Assert.False(main.Updates.RollbackCommand.CanExecute(null));

        main.LiveScanStep.IsRunning = false;
        Assert.True(main.Updates.IsAvailable);
    }

    [Fact]
    public void Install_needs_the_sibling_manifest_and_signature()
    {
        using var dir = new TempDirectory();
        var zip = Path.Combine(dir.Path, "ForenSight-1.0.0.zip");
        File.WriteAllText(zip, "x");
        var vm = new UpdatesViewModel(dir.Path);

        vm.SetBundle(zip);
        Assert.False(vm.CanInstall);
        Assert.Contains("ForenSight-1.0.0.manifest", vm.BundleCheckText);

        File.WriteAllText(Path.Combine(dir.Path, "ForenSight-1.0.0.manifest"), "m");
        File.WriteAllText(Path.Combine(dir.Path, "ForenSight-1.0.0.manifest.sig"), "s");
        vm.SetBundle(zip);
        Assert.True(vm.CanInstall);
    }

    [Fact]
    public async Task A_corrupt_bundle_is_shown_as_a_refusal_and_writes_nothing()
    {
        using var dir = new TempDirectory();
        var bundle = Path.Combine(dir.Path, "b");
        Directory.CreateDirectory(bundle);
        var zip = Path.Combine(bundle, "u.zip");
        File.WriteAllText(zip, "not a zip");
        File.WriteAllText(Path.Combine(bundle, "u.manifest"), "m");
        File.WriteAllText(Path.Combine(bundle, "u.manifest.sig"), "s");
        var medium = Path.Combine(dir.Path, "medium");
        Directory.CreateDirectory(medium);
        var vm = new UpdatesViewModel(medium);
        vm.SetBundle(zip);

        await vm.InstallCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult);
        Assert.True(vm.ResultLines[^1].IsRefusal);
        Assert.Null(vm.RestartBanner);
        Assert.Empty(Directory.GetFileSystemEntries(medium));
    }

    [Fact]
    public async Task A_rollback_to_a_tampered_version_is_shown_as_a_refusal_and_the_pointer_is_unchanged()
    {
        using var dir = new TempDirectory();
        var medium = Path.Combine(dir.Path, "medium");
        Assert.True(ForenSight.Modules.Licensing.ToolUpdater.Apply(UpdateBundleTests.BuildBundle(dir.Path, "1.0.0", "0.0.0"), medium).Ok);
        Assert.True(ForenSight.Modules.Licensing.ToolUpdater.Apply(UpdateBundleTests.BuildBundle(dir.Path, "1.1.0", "0.0.0"), medium).Ok);
        File.WriteAllText(Path.Combine(medium, "versions", "1.0.0", "forensight"), "swapped binary");
        var vm = new UpdatesViewModel(medium);
        vm.Reload();
        Assert.Equal("1.0.0", vm.RollbackTarget);

        await vm.RollbackCommand.ExecuteAsync(null);

        Assert.True(vm.ResultLines[^1].IsRefusal);
        Assert.Contains("failed verification", vm.ResultLines[^1].Text);
        Assert.Null(vm.RestartBanner);
        Assert.Equal("1.1.0", File.ReadAllText(Path.Combine(medium, "current")).Trim());
        Assert.Empty(Directory.GetFiles(medium, "*.tmp"));
    }

    [Fact]
    public void Sidebar_has_updates_and_settings_and_each_page_renders()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var vm = new MainWindowViewModel();
                var window = new ForenSight.Gui.Views.MainWindow { DataContext = vm, Width = 1200, Height = 900 };
                window.Show();
                Dispatcher.UIThread.RunJobs();
                var texts = window.GetVisualDescendants().OfType<TextBlock>().Select(t => t.Text).ToList();
                Assert.Contains("Updates", texts);
                Assert.Contains("Settings", texts);

                foreach (var (cmd, name) in new[] { (vm.GoToSettingsCommand, "settings"), (vm.GoToUpdatesCommand, "updates") })
                {
                    cmd.Execute(null);
                    Dispatcher.UIThread.RunJobs();
                    if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                        window.CaptureRenderedFrame()?.Save(Path.Combine(dir, name + ".png"));
                }
                Assert.True(vm.IsUpdatesSectionActive);
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });
        Assert.True(done.Wait(TimeSpan.FromSeconds(60)));
        Assert.True(failure is null, failure?.ToString());
    }
}
