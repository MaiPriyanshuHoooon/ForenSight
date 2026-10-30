using System.Diagnostics;
using ForenSight.Gui;
using Xunit;

namespace ForenSight.Tests.Gui;

public sealed class SelfElevationTests
{
    [Fact]
    public void Hosted_by_the_dotnet_muxer_the_relaunch_names_the_app_dll()
    {
        // Regression: `dotnet ForenSight.Gui.dll` relaunched bare `dotnet`, which exits at once — "Allow" made the app vanish.
        Assert.Equal(new[] { "/usr/local/share/dotnet/dotnet", "/x/ForenSight.Gui.dll", "--a" },
            SelfElevation.RelaunchArgv("/usr/local/share/dotnet/dotnet", new[] { "/x/ForenSight.Gui.dll", "--a" }));
        Assert.Equal(new[] { "/x/ForenSight.Gui", "--a" }, SelfElevation.RelaunchArgv("/x/ForenSight.Gui", new[] { "/x/ForenSight.Gui", "--a" }));
    }

    [Fact]
    public void A_child_that_dies_at_startup_is_not_taken_for_a_running_app()
    {
        if (OperatingSystem.IsWindows()) return;
        using var quick = Process.Start("/bin/sh", "-c true")!;
        quick.WaitForExit();
        Assert.False(SelfElevation.SurvivesStartup(quick.Id, TimeSpan.FromMilliseconds(300)));

        using var slow = Process.Start("/bin/sleep", "5")!;
        try { Assert.True(SelfElevation.SurvivesStartup(slow.Id, TimeSpan.FromMilliseconds(300))); }
        finally { slow.Kill(); }
        Assert.True(SelfElevation.IsAlive(1), "launchd/init is root-owned: EPERM must read as alive");
    }
}
