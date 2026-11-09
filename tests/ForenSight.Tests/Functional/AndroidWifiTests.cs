using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Android saved Wi-Fi networks — synthetic dumpsys / cmd wifi output only (no phone was available).</summary>
[Collection(CollectorApkPin.Name)]
public sealed class AndroidWifiTests
{
    private const string Android10 = """
        Wi-Fi is enabled
        Configured networks
        WifiConfiguration:
        ID: 0 SSID: "HomeNet" PROVIDER-NAME: null BSSID: null FQDN: null PRIO: 0 HIDDEN: false
         NetworkSelectionStatus NETWORK_SELECTION_ENABLED
         hasEverConnected: true
         KeyMgmt: WPA_PSK Protocols: WPA RSN
         PSK: *
         preSharedKey: "hunter2hunter2"
         IP assignment: STATIC
         Proxy settings: NONE
         cuid=1000 cname=com.android.settings luid=10123 lname=com.example.helper
         creation time=1700000000000 lastConnected: 1700500000000
         macRandomizationSetting: 1
         meteredOverride: 1
        ID: 1 SSID: "Cafe Guest" PROVIDER-NAME: null BSSID: aa:bb:cc:dd:ee:ff FQDN: null PRIO: 0 HIDDEN: true
         hasEverConnected: false
         KeyMgmt: NONE
         creatorName=com.android.settings
         created=11-14 22:13:20.000
        ID: 2 SSID: "Carrier WiFi" PROVIDER-NAME: Carrier BSSID: null FQDN: wifi.carrier.example HIDDEN: false
         KeyMgmt: WPA_EAP IEEE8021X
        Other section
        """;

    private const string Android14List = "Network Id      SSID                         Security type\n0               HomeNet                      wpa2-psk\n1               Cafe Guest                   open\n3               Work 5G                      wpa3-sae\n";

    private const string Android14Dump = """
        Configured networks
        WifiConfiguration:
        ID: 3 SSID: "Work 5G" PROVIDER-NAME: null BSSID: null FQDN: null HOME-PROVIDER-NETWORK: false PRIO: 0 HIDDEN: false
         hasEverConnected: true
         KeyMgmt: SAE
         creatorName=com.android.shell
         lastConnected=1710000000000
         macRandomizationSetting: 3
        ID: 4 SSID: "AppSuggested" PROVIDER-NAME: null BSSID: null FQDN: null HIDDEN: false
         KeyMgmt: WPA_PSK
         fromWifiNetworkSuggestion=true
        """;

    [Fact]
    public void Android10_dumpsys_block_is_decoded_and_the_carrier_network_dropped()
    {
        var r = AndroidWifi.Parse(null, Android10);
        Assert.Equal(new[] { "HomeNet", "Cafe Guest" }, r.Networks.Select(n => n.Ssid));
        Assert.Equal(1, r.NotUsers);
        var home = r.Networks[0];
        Assert.Equal("WPA/WPA2-Personal", home.Security);
        Assert.Equal("com.android.settings", home.SavedBy);
        Assert.Equal("com.example.helper", home.UpdatedBy);
        Assert.Equal("2023-11-14T22:13:20Z", home.CreatedUtc);
        Assert.Equal("2023-11-20T17:06:40Z", home.LastConnectedUtc);
        Assert.Equal("yes", AndroidWifi.ToFact("m", home).Fields["ever_connected"]);
        Assert.Equal("static IP address", home.IpSettings);
        Assert.Equal("Yes (set by the user)", home.Metered);
        var cafe = r.Networks[1];
        Assert.True(cafe.Hidden);
        Assert.Equal("aa:bb:cc:dd:ee:ff", cafe.Bssid);
        Assert.Equal("Open", cafe.Security);
        Assert.Null(cafe.CreatedUtc);
        Assert.Contains("11-14", cafe.CreatedLocal);
        Assert.Null(AndroidWifi.ToFact("m", cafe).Severity);
    }

    [Fact]
    public void A_password_is_redacted_and_counted_never_emitted()
    {
        var r = AndroidWifi.Parse(null, Android10);
        Assert.Equal(1, r.PasswordLinesRedacted);
        Assert.DoesNotContain(r.Networks, n => AndroidWifi.ToFact("m", n).Fields.Values.Any(v => v?.Contains("hunter2") == true));
    }

    [Fact]
    public void List_table_and_dumpsys_merge_to_one_row_per_network_naming_both_sources()
    {
        var r = AndroidWifi.Parse(Android14List, Android14Dump);
        Assert.Equal(new[] { "HomeNet", "Cafe Guest", "Work 5G" }, r.Networks.Select(n => n.Ssid));
        var work = r.Networks[2];
        Assert.Equal("WPA3-Personal", work.Security);
        Assert.Equal("cmd wifi list-networks; dumpsys wifi", string.Join("; ", work.Sources));
        Assert.Equal("com.android.shell", work.SavedBy);
        Assert.Equal("2024-03-09T16:00:00Z", work.LastConnectedUtc);
        Assert.Equal("Automatic", work.MacRandomization);
        Assert.Equal(1, r.NotUsers); // the app suggestion
        Assert.Single(r.Networks[0].Sources);
        Assert.Equal(3, r.ListRows);
    }

    [Fact]
    public void Garbage_gives_zero_rows_and_a_trimmed_sample_never_a_throw()
    {
        var r = AndroidWifi.Parse("Unknown command: wifi\0\n" + new string('x', 5000), "Permission Denial: can't dump WifiService\n");
        Assert.Empty(r.Networks);
        Assert.NotNull(r.Unrecognised);
        Assert.True(r.Unrecognised!.Length < 400);
        Assert.Empty(AndroidWifi.Parse("", null).Networks);
        Assert.Null(AndroidWifi.Parse("", null).Unrecognised);
    }

    [Fact]
    public async Task Module_reads_wifi_with_os_selected_and_never_calls_it_when_os_is_unticked()
    {
        if (OperatingSystem.IsWindows()) return;
        foreach (var selection in new[] { new HashSet<string> { "os" }, new HashSet<string> { "comms" } })
        {
            using var dir = new TempDirectory();
            using var fake = new FakeAdb(dir.Path, new[]
            {
                ("get-state", "device\n"),
                ("shell getprop", "[ro.product.manufacturer]: [samsung]\n[ro.product.model]: [SM-A546E]\n"),
                ("cmd wifi list-networks", Android14List),
                ("dumpsys wifi", Android14Dump),
            }, agentLines: null);
            CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
            try
            {
                var footprint = new FootprintLog();
                var facts = await new AndroidPhoneModule().CollectAsync(new CollectionContext
                {
                    TargetPath = "android:R58N91XYZAB", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
                    SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"), PhoneCategories = selection,
                }, CancellationToken.None);
                var wifi = facts.Where(f => f.SubArtifact == "Android Wi-Fi Networks").ToList();
                if (selection.Contains("os"))
                {
                    Assert.Equal(3, wifi.Count);
                    Assert.Equal(1, fake.Calls.Count(c => c.Contains("cmd wifi list-networks")));
                    Assert.Equal(1, fake.Calls.Count(c => c.Contains("dumpsys wifi")));
                    Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Android Wi-Fi Networks: UNVERIFIED ON HARDWARE"));
                }
                else
                {
                    Assert.Empty(wifi);
                    Assert.DoesNotContain(fake.Calls, c => c.Contains("wifi"));
                }
            }
            finally { CollectorSession.PinnedApkSha256Override = null; }
        }
    }
}
