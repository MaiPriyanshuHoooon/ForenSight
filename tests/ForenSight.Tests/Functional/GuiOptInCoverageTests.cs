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
        var session = new ScanSession { HashCollectedFiles = true };

        Assert.True(session.HashCollectedFiles);
    }

    /// <summary>A stale flag riding into the next scan would silently change its scope.</summary>
    [Fact]
    public void Reset_clears_them_so_they_cannot_ride_into_the_next_scan()
    {
        var session = new ScanSession { HashCollectedFiles = true };

        session.Reset();

        Assert.False(session.HashCollectedFiles);
    }

    // Saved Wi-Fi passwords are always collected when elevated: no opt-in switch may exist anywhere.
    [Fact]
    public void Saved_wifi_passwords_are_default_on_with_no_opt_in_switch()
    {
        foreach (var t in new[] { typeof(CollectionContext), typeof(ScanSession), typeof(ModuleSelectionViewModel) })
            Assert.DoesNotContain(t.GetProperties(), p => p.Name.Contains("WifiPasswords"));
        var run = typeof(ScanRunner).GetMethods().Where(m => m.Name == "RunAsync").SelectMany(m => m.GetParameters());
        Assert.DoesNotContain(run, p => p.Name == "wifiPasswords");
    }
}
