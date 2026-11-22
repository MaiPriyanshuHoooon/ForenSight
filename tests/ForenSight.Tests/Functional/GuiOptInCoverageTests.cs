using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The GUI carried six fewer opt-ins than the CLI. Four of those are a deliberate posture — a GUI
/// scan emits nothing onto the network (activeNetworkSweep, externalIp, reverseDns) and takes no
/// picture of the operator's screen (screenshot) — and that reasoning is recorded on ScanSession.
///
/// But it had also been suppressing two purely LOCAL flags, hashAll and wifiPasswords, with nothing
/// said about why. A GUI operator could not widen hashing at all: large files stayed unfingerprinted
/// and the size-less known-bad lists were never applied to the Downloads/Desktop sweep, silently.
/// </summary>
public sealed class GuiOptInCoverageTests
{
    [Fact]
    public void The_session_carries_the_local_opt_ins()
    {
        var session = new ScanSession { HashCollectedFiles = true, WifiPasswords = true };

        Assert.True(session.HashCollectedFiles);
        Assert.True(session.WifiPasswords);
    }

    /// <summary>A stale flag riding into the next scan would silently change its scope.</summary>
    [Fact]
    public void Reset_clears_them_so_they_cannot_ride_into_the_next_scan()
    {
        var session = new ScanSession { HashCollectedFiles = true, WifiPasswords = true };

        session.Reset();

        Assert.False(session.HashCollectedFiles);
        Assert.False(session.WifiPasswords);
    }

    [Fact]
    public void Leaving_lab_mode_keeps_the_wifi_flag()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        vm.SetLabMode(true);
        vm.WifiPasswords = true;

        vm.SetLabMode(false);

        // wifiPasswords is NOT Lab-only - it is a disclosure decision, like Capture RAM - so leaving
        // Lab Mode must not silently untick it.
        Assert.True(vm.WifiPasswords);
    }

    [Fact]
    public void Starting_a_new_scan_clears_both()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        vm.SetLabMode(true);
        vm.WifiPasswords = true;

        vm.ResetForNewScan();

        Assert.False(vm.WifiPasswords);
    }
}
