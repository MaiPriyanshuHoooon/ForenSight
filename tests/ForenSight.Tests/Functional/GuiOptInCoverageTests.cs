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
    public void The_session_carries_the_two_local_opt_ins()
    {
        var session = new ScanSession { HashAll = true, WifiPasswords = true };

        Assert.True(session.HashAll);
        Assert.True(session.WifiPasswords);
    }

    /// <summary>A stale flag riding into the next scan would silently change its scope.</summary>
    [Fact]
    public void Reset_clears_them_so_they_cannot_ride_into_the_next_scan()
    {
        var session = new ScanSession { HashAll = true, WifiPasswords = true };

        session.Reset();

        Assert.False(session.HashAll);
        Assert.False(session.WifiPasswords);
    }

    /// <summary>
    /// hashAll is Lab-only, matching its CLI contract. Flipping back to Live hides its checkbox, so
    /// its VALUE has to be cleared too — otherwise a box ticked in Lab rides along into a Live run
    /// that no longer shows it. This is the same guard the other Lab-only flags already had.
    /// </summary>
    [Fact]
    public void Leaving_lab_mode_clears_the_lab_only_hash_all_flag()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        vm.SetLabMode(true);
        vm.HashAll = true;
        vm.WifiPasswords = true;

        vm.SetLabMode(false);

        Assert.False(vm.HashAll);
        // wifiPasswords is NOT Lab-only - it is a disclosure decision, like Capture RAM - so leaving
        // Lab Mode must not silently untick it.
        Assert.True(vm.WifiPasswords);
    }

    [Fact]
    public void Starting_a_new_scan_clears_both()
    {
        var vm = new ModuleSelectionViewModel(new ModuleRegistry().RegisterDefaults());
        vm.SetLabMode(true);
        vm.HashAll = true;
        vm.WifiPasswords = true;

        vm.ResetForNewScan();

        Assert.False(vm.HashAll);
        Assert.False(vm.WifiPasswords);
    }
}
