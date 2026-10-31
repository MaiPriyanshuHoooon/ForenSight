using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using ForenSight.Core;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
using ForenSight.Modules;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>The Scope step's "Connected phone" source (docs/mobile/mockup-gui-scope.png) against a fake adb.</summary>
[Collection("HeadlessAvalonia")]
public sealed class ScopePhoneTests
{
    public ScopePhoneTests() => HeadlessAvaloniaBoot.Ensure();

    private static void Run(Func<Task> body)
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(async () => { try { await body(); } catch (Exception ex) { failure = ex; } done.Set(); });
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (!done.IsSet && DateTime.UtcNow < deadline)
            Thread.Sleep(20);
        Assert.True(done.IsSet);
        Assert.True(failure is null, failure?.ToString());
    }

    [Fact]
    public void Choosing_connected_phone_lists_phones_and_gates_on_a_ready_one()
    {
        if (OperatingSystem.IsWindows()) return; // fake adb is a POSIX script
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[]
        {
            ("devices -l", "List of devices attached\nR58N91XYZAB device usb:1-1 model:SM_A546E\nZY22ABC unauthorized usb:1-2\n"),
            ("shell getprop", "[ro.product.marketname]: [Galaxy A54 5G]\n[ro.product.manufacturer]: [samsung]\n[ro.build.version.release]: [14]\n"),
            ("airplane_mode_on", "0\n"),
        }, agentLines: null, withApk: false);

        Run(async () =>
        {
            var vm = new ScopeSelectionViewModel { SidecarPath = fake.Sidecar };
            var view = new ScopeSelectionView { DataContext = vm };
            var window = new Window { Content = view, Width = 1100, Height = 900 };
            window.Show();

            Assert.False(vm.IsPhone);
            await vm.ChoosePhoneCommand.ExecuteAsync(null);
            Dispatcher.UIThread.RunJobs();

            Assert.True(vm.IsPhone);
            Assert.Equal(2, vm.Phones.Count);
            var ready = vm.Phones.Single(p => p.Ready);
            Assert.Equal("Galaxy A54 5G", ready.Title);
            Assert.Contains("serial R58N91XYZAB", ready.Detail);
            Assert.True(ready.IsSelected);                 // the only ready phone is pre-selected
            Assert.True(vm.IsValid);
            Assert.Contains(vm.PhoneChanges, c => c.Contains("Collector app"));
            Assert.Contains(vm.Checklist, c => c.Contains("USB debugging"));
            // Live steps: debugging on and allowed are proven by the ready phone; airplane mode reads "0", so it stays red.
            Assert.Equal(new[] { true, true, false }, vm.AndroidSteps.Select(s => s.Done));
            Assert.True(vm.ShowAndroidSteps);
            Assert.False(vm.ShowIphoneSteps);

            var unauthorized = vm.Phones.Single(p => !p.Ready);
            unauthorized.IsSelected = true;
            Assert.False(ready.IsSelected);                // one phone at a time
            Assert.False(vm.IsValid);                      // cannot scan a phone that is not ready
            Assert.Contains("Allow", unauthorized.StatusText);

            ready.IsSelected = true;
            Dispatcher.UIThread.RunJobs();
            if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } shots)
                window.CaptureRenderedFrame()?.Save(Path.Combine(shots, "scope-connected-phone.png"));

            vm.ChooseComputerCommand.Execute(null);
            Assert.False(vm.IsPhone);
            window.Close();
        });
    }

    [Fact]
    public void Modules_step_swaps_to_phone_modules_and_back()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        Assert.DoesNotContain(vm.Modules, m => m.Id.StartsWith("mobile.", StringComparison.Ordinal));

        vm.SetTargetKind(TargetKind.AndroidDevice);
        Assert.Equal(new[] { "mobile.android", "mobile.android.syslogs" }, vm.Modules.Select(m => m.Id));
        Assert.True(vm.IsValid);                           // phone modules are ticked
        Assert.Equal(new[] { "mobile.android", "mobile.android.syslogs" }, vm.SelectedModules.Select(m => m.Id));

        vm.SetTargetKind(TargetKind.IosDevice);
        Assert.Equal(new[] { "mobile.ios", "mobile.ios.sysdiagnose" }, vm.SelectedModules.Select(m => m.Id));

        vm.SetTargetKind(TargetKind.Computer);
        Assert.DoesNotContain(vm.Modules, m => m.Id.StartsWith("mobile.", StringComparison.Ordinal));
    }

    [Fact]
    public void The_iphone_owner_password_is_wiped_from_the_scope_step_once_handed_to_the_scan()
    {
        Run(() =>
        {
            var main = new MainWindowViewModel();
            main.ScopeStep.IsPhone = true;
            var iphone = new PhoneItem(new ConnectedDevice(new DeviceTarget(TargetKind.IosDevice, "00008110-001A2B3C4D5E"),
                "iPhone 13", "Apple", "iOS 18.1", "Ready, trusted", true, null, "USB (lockdown)"));
            main.ScopeStep.Phones.Add(iphone);
            iphone.IsSelected = true;
            main.ScopeStep.IosBackupPassword = "owner-secret-1234";

            main.CaptureScanSettings();

            var session = (ForenSight.Gui.Models.ScanSession)typeof(MainWindowViewModel)
                .GetField("_session", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(main)!;
            Assert.Equal("owner-secret-1234", session.IosBackupPassword); // handed to this scan …
            Assert.Equal("", main.ScopeStep.IosBackupPassword);           // … and kept nowhere else
            return Task.CompletedTask;
        });
    }

    [Fact]
    public void Discovery_footprint_is_carried_into_the_scan_session()
    {
        if (OperatingSystem.IsWindows()) return; // fake adb is a POSIX script
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[]
        {
            ("devices -l", "List of devices attached\nR58N91XYZAB device usb:1-1 model:SM_A546E\n"),
            ("shell getprop", "[ro.product.manufacturer]: [samsung]\n"),
        }, agentLines: null, withApk: false);
        Run(async () =>
        {
            var main = new MainWindowViewModel();
            main.ScopeStep.SidecarPath = fake.Sidecar;
            await main.ScopeStep.ChoosePhoneCommand.ExecuteAsync(null);
            main.CaptureScanSettings();
            var session = (ForenSight.Gui.Models.ScanSession)typeof(MainWindowViewModel)
                .GetField("_session", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(main)!;
            // Discovery spawned adb on this computer and the phone; the scan's footprint must say so (it was a throwaway log).
            Assert.Contains(session.DiscoveryFootprint, e => e.Detail.Contains("adb on this computer"));
            Assert.Contains(session.DiscoveryFootprint, e => e.Detail.Contains("devices -l"));
        });
    }
}
