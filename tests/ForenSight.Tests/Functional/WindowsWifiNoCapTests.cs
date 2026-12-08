using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Windows saved Wi-Fi passwords are read for every profile, not the first 10. The netsh loop needs a Windows host with Administrator rights, so the parser it feeds and the loop's source are checked.</summary>
public sealed class WindowsWifiNoCapTests
{
    [Fact]
    public void Every_profile_name_in_a_long_netsh_listing_is_returned()
    {
        var text = "Profiles on interface Wi-Fi:\r\n\r\nGroup policy profiles (read only)\r\n---------------------------------\r\n    <None>\r\n\r\nUser profiles\r\n-------------\r\n" +
                   string.Join("\r\n", Enumerable.Range(1, 37).Select(i => $"    All User Profile     : Net-{i:00}")) + "\r\n";
        var names = WindowsOsMetricsParsers.ParseProfileNames(text);
        Assert.Equal(37, names.Count);
        Assert.Equal("Net-37", names[^1]);
        Assert.Equal(37, names.Distinct().Count());
    }

    [Fact]
    public void The_collector_loop_has_no_profile_cap_and_no_cap_disclosure()
    {
        var src = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src/ForenSight.Modules/windows/WindowsOsMetricsCollector.cs"));
        Assert.DoesNotContain("MaxWifiKeyReads", src);
        Assert.Contains("foreach (var name in profileNames)", src);
        Assert.DoesNotContain("profileNames.Take(", src);
        Assert.DoesNotContain("for only the first", src);
    }
}
