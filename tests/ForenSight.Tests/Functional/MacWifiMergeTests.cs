using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Union of the two saved-network sources. Regression origin: a real host has an SSID that ends in a
/// space ("Malik_1st floor "). `networksetup` output was blanket-Trim()ed, the trimmed name no longer
/// matched the known-networks store, and the network appeared TWICE in the report — once with full
/// history under its real name, once completely empty under the corrupted one.
/// </summary>
public class MacWifiMergeTests
{
    private static MacWifiKnownNetworks.WifiHistory Entry(string ssid) =>
        new(ssid, null, DateTimeOffset.UnixEpoch, null, null, "WPA2/WPA3 Personal", "WiFi Menu",
            false, false, Array.Empty<string>(), Array.Empty<int>(), 0);

    private static Dictionary<string, MacWifiKnownNetworks.WifiHistory> Store(params string[] ssids) =>
        ssids.ToDictionary(s => s, Entry, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void A_trailing_space_difference_is_one_row_carrying_the_history()
    {
        var rows = MacOsMetricsCollector.MergeNetworks(
            new[] { "Malik_1st floor" }, Store("Malik_1st floor "));

        var row = Assert.Single(rows);
        Assert.NotNull(row.History);
        // The store's spelling wins: it comes from the raw SSID bytes, so the real trailing space
        // survives instead of being reported under a name the network does not actually have.
        Assert.Equal("Malik_1st floor ", row.Ssid);
    }

    [Fact]
    public void Case_differences_also_collapse_to_one_row()
    {
        Assert.Single(MacOsMetricsCollector.MergeNetworks(new[] { "homenet" }, Store("HomeNet")));
    }

    [Fact]
    public void A_network_only_in_the_store_is_still_listed()
    {
        var rows = MacOsMetricsCollector.MergeNetworks(new[] { "Preferred" }, Store("Forgotten"));
        Assert.Equal(new[] { "Preferred", "Forgotten" }, rows.Select(r => r.Ssid));
        Assert.Null(rows[0].History);
        Assert.NotNull(rows[1].History);
    }

    [Fact]
    public void Preferred_order_is_preserved_and_store_only_networks_follow()
    {
        var rows = MacOsMetricsCollector.MergeNetworks(
            new[] { "First", "Second", "Third" }, Store("Second", "Extra"));
        Assert.Equal(new[] { "First", "Second", "Third", "Extra" }, rows.Select(r => r.Ssid));
    }

    [Fact]
    public void A_network_listed_twice_by_networksetup_is_not_duplicated()
    {
        Assert.Single(MacOsMetricsCollector.MergeNetworks(new[] { "Dup", "Dup " }, Store()));
    }

    [Fact]
    public void No_two_rows_ever_share_a_normalised_name()
    {
        var rows = MacOsMetricsCollector.MergeNetworks(
            new[] { "A", "a ", " A", "B" }, Store("b", "B ", "C"));
        var keys = rows.Select(r => r.Ssid.Trim().ToLowerInvariant()).ToList();
        Assert.Equal(keys.Distinct().Count(), keys.Count);
    }

    [Fact]
    public void App_folders_are_read_directly_when_the_system_list_misses_them()
    {
        if (!OperatingSystem.IsMacOS()) return;
        var apps = MacOsMetricsCollector.ReadAppBundles(new[] { "/Applications" }, "m", default).ToList();
        Assert.NotEmpty(apps);
        Assert.All(apps, a => Assert.False(string.IsNullOrEmpty(a.Fields["version"])));
    }
}
