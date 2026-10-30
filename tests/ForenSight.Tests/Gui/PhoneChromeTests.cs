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
}
