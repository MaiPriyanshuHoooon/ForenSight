using Avalonia.Headless;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Modules;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>Computer-only chrome (admin warning, Full Disk Access, host-OS line) stays off phone scans.</summary>
[Collection("HeadlessAvalonia")]
public sealed class PhoneChromeTests
{
    public PhoneChromeTests() => HeadlessAvaloniaBoot.Ensure();

    private static ModuleSelectionViewModel NewVm() => new(new ModuleRegistry().RegisterDefaults());

    [Theory]
    [InlineData(TargetKind.AndroidDevice)]
    [InlineData(TargetKind.IosDevice)]
    public void Phone_target_hides_computer_chrome(TargetKind kind)
    {
        var vm = NewVm();
        vm.SetTargetKind(kind);

        Assert.True(vm.IsPhoneTarget);
        Assert.False(vm.ShowUnprivilegedWarning);
        Assert.Contains("this phone", vm.ModulesSubtitle);
        Assert.NotEmpty(vm.Modules);
        Assert.All(vm.Modules, m => Assert.False(m.ShowSupportedOs));
    }

    [Fact]
    public void Computer_target_keeps_computer_chrome()
    {
        var vm = NewVm();

        Assert.False(vm.IsPhoneTarget);
        Assert.Equal(vm.IsUnprivileged, vm.ShowUnprivilegedWarning);
        Assert.Contains("this computer", vm.ModulesSubtitle);
        Assert.All(vm.Modules, m => Assert.True(m.ShowSupportedOs));
    }

    [Fact]
    public void Live_scan_hides_full_disk_access_only_for_a_device()
    {
        var session = new ScanSession();
        var live = new LiveScanViewModel(session);
        Assert.False(live.IsPhoneTarget);

        session.Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB");
        Assert.True(live.IsPhoneTarget);
    }

    private static PhoneCategoryItem Cat(ModuleSelectionViewModel vm, string id) =>
        vm.Modules.Single(m => m.HasCategories).Categories.Single(c => c.Id == id);

    [Theory]
    [InlineData(TargetKind.AndroidDevice)]
    [InlineData(TargetKind.IosDevice)]
    public void Phone_categories_come_from_the_catalog_and_all_ticked_means_null(TargetKind kind)
    {
        var vm = NewVm();
        vm.SetTargetKind(kind);

        var shown = vm.Modules.Single(m => m.HasCategories).Categories;
        Assert.Equal(PhoneDataCategories.For(kind).Select(c => (c.Id, c.Label)), shown.Select(c => (c.Id, c.Label)));
        Assert.All(shown, c => Assert.True(c.IsOn));
        Assert.Null(vm.PhoneCategories);
    }

    [Fact]
    public void Partial_selection_is_the_exact_set_and_none_is_empty()
    {
        var vm = NewVm();
        vm.SetTargetKind(TargetKind.IosDevice);

        Cat(vm, "browser").IsOn = false;
        Cat(vm, "notes").IsOn = false;
        Assert.Equal(new[] { "comms", "files", "os", "photos", "whatsapp" }, vm.PhoneCategories!.Order().ToArray());

        foreach (var c in vm.Modules.Single(m => m.HasCategories).Categories)
            c.IsOn = false;
        Assert.Empty(vm.PhoneCategories!);
        Assert.True(vm.IsValid);
    }

    [Fact]
    public void Unticking_the_phone_module_passes_null_and_reset_reticks_categories()
    {
        var vm = NewVm();
        vm.SetTargetKind(TargetKind.AndroidDevice);
        Cat(vm, "photos").IsOn = false;
        Assert.NotNull(vm.PhoneCategories);

        vm.Modules.Single(m => m.HasCategories).IsEnabled = false;
        Assert.Null(vm.PhoneCategories);

        vm.ResetForNewScan();
        Assert.All(vm.Modules.Single(m => m.HasCategories).Categories, c => Assert.True(c.IsOn));
    }

    [Fact]
    public void Computer_rows_carry_no_categories()
    {
        var vm = NewVm();
        Assert.All(vm.Modules, m => Assert.False(m.HasCategories));
        Assert.Null(vm.PhoneCategories);
    }

    [Fact]
    public void Phone_modules_step_renders_and_can_be_screenshotted()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var vm = NewVm();
                vm.SetTargetKind(TargetKind.IosDevice);
                Cat(vm, "browser").IsOn = false;
                var window = new Avalonia.Controls.Window { Content = new ForenSight.Gui.Views.ModuleSelectionView { DataContext = vm }, Width = 1000, Height = 900 };
                window.Show();
                window.Measure(new Avalonia.Size(1000, 900));
                window.Arrange(new Avalonia.Rect(0, 0, 1000, 900));
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                    window.CaptureRenderedFrame()?.Save(Path.Combine(dir, "phone-modules-ios.png"));
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });
        Assert.True(done.Wait(TimeSpan.FromSeconds(120)));
        Assert.True(failure is null, failure?.ToString());
    }
}
