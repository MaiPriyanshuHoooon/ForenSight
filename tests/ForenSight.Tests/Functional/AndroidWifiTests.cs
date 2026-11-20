using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Android saved Wi-Fi networks. Fixtures follow AOSP source: WifiShellCommand list-networks printf (<c>%-12d %-32s %-4s</c>), WifiConfiguration.toString
/// and WifiConfigManager.dump markers, as read from android-10/11/12/13/14/15 tags and main (no phone was available).
/// </summary>
[Collection(CollectorApkPin.Name)]
public sealed class AndroidWifiTests
{
    private const string Begin = "WifiConfigManager - Configured networks Begin ----", End = "WifiConfigManager - Configured networks End ----";

    /// <summary>One WifiConfiguration.toString() block in AOSP's real line order.</summary>
    private static string Cfg(string prefix, int id, string ssid, string flags, string keyMgmt, string idTail = "CarrierId: -1", string provider = "PROVIDER-NAME: null BSSID: null FQDN: null",
        string ip = "IP assignment: DHCP\nProxy settings: NONE", string who = " cuid=1000 cname=com.android.settings luid=1000 lname=com.android.settings", string lastConnected = "lastConnected: 11-14 22:13:20.000 ", string metered = "") =>
        $"{prefix}ID: {id} SSID: {ssid} {provider} HOME-PROVIDER-NETWORK: false PRIO: 0 HIDDEN: false PMF: false {idTail} SubscriptionId: -1 SubscriptionGroup: null Currently Connected: false User Selected: true\n" +
        " NetworkSelectionStatus NETWORK_SELECTION_ENABLED\n hasEverConnected: true\n hasNeverDetectedCaptivePortal: true\n hasEverValidatedInternetAccess: true\n" +
        " mCandidateSecurityParams: Security Parameters:\n Type: 2\n Enabled: true\n numAssociation 3\n" + $" validatedInternetAccess not-shared{flags}\n" + metered +
        " macRandomizationSetting: 3\n mRandomizedMacAddress: 5a:11:22:33:44:55\n randomizedMacExpirationTimeMs: <none>\n deletionPriority: 0\n" +
        $" KeyMgmt: {keyMgmt} Protocols: WPA RSN\n AuthAlgorithms:\n PairwiseCiphers: CCMP\n GroupCiphers: TKIP CCMP\n PSK/SAE: *\n" +
        "SecurityParams List:\nSecurity Parameters:\n Type: 2\n Enabled: true\n KeyMgmt: WPA_PSK\n Protocols: WPA RSN\n" +
        "\nEnterprise config:\nidentity <empty>\npassword <removed>\n ocsp: 0\nIP config:\n" + ip + "\n" +
        who + " lcuid=1000 allowAutojoin=true noInternetAccessExpected=false mostRecentlyConnected=false \n" + lastConnected + "\n\nnumRebootsSinceLastUse: 0\n" +
        "recentFailure: Association Rejection code: 0, last update time: 0\nbssidAllowlist unset\nvendorData unset\nIsDppConfigurator: false\n";

    private static string Dump(string networks, string scanResults = "") =>
        "Wi-Fi is enabled\nLatest scan results:\n" + scanResults + "Dump of WifiConfigManager\nWifiConfigManager - Log Begin ----\n01-01 00:00:00 something\nWifiConfigManager - Log End ----\n" +
        Begin + "\n" + networks + End + "\nWifiConfigManager - ConfigurationMap Begin ----\nWifiConfigManager - ConfigurationMap End ----\nWifiConfigManager - Next network ID to be allocated 5\n";

    private static string ListRow(int id, string ssid, string sec) => string.Format("{0,-12} {1,-32} {2,-4}\n", id, ssid, sec);

    private const string ListHeader = "Network Id      SSID                         Security type\n";

    private static readonly string UserBlocks =
        Cfg("* ", 0, "\"HomeNet\"", " shared", "WPA_PSK", metered: " meteredOverride 1\n", ip: "IP assignment: STATIC\nStatic configuration: ip=192.168.1.5\nProxy settings: STATIC\nHTTP proxy: 10.0.0.1:8080") +
        Cfg("- DSBLE ", 1, "\"Cafe Guest\"", "", "NONE", who: " cuid=10123 cname=com.example.helper", lastConnected: "lastConnected: 2025-03-09T16:00:00.123 ") +
        Cfg("", 2, "\"AppSuggested\"", " fromWifiNetworkSuggestion", "WPA_PSK") +
        Cfg("", 3, "\"Ephem\"", " ephemeral", "WPA_PSK") +
        Cfg("", 4, "\"SpecifierNet\"", " fromWifiNetworkSpecifier", "WPA_PSK") +
        Cfg("", 5, "\"CarrierMerged\"", " carrierMerged", "WPA_PSK") +
        Cfg("", 6, "\"Carrier WiFi\"", "", "WPA_EAP IEEE8021X", idTail: "CarrierId: 1839") +
        Cfg("", 7, "\"Hotspot2\"", "", "WPA_EAP IEEE8021X", provider: "PROVIDER-NAME: Carrier BSSID: null FQDN: wifi.carrier.example");

    [Fact]
    public void Dumpsys_configured_networks_are_decoded_and_non_user_networks_dropped()
    {
        var r = AndroidWifi.Parse(null, Dump(UserBlocks));
        Assert.Equal(new[] { "HomeNet", "Cafe Guest" }, r.Networks.Select(n => n.Ssid));
        Assert.Equal(6, r.NotUsers);
        Assert.True(r.DumpSection);
        var home = r.Networks[0];
        Assert.Equal("WPA/WPA2-Personal", home.Security);
        Assert.Equal("com.android.settings", home.SavedBy);
        Assert.Null(home.UpdatedBy);
        Assert.Equal("11-14 22:13:20.000", home.LastConnectedLocal);
        Assert.Contains("year is not recorded", AndroidWifi.ToFact("m", home).Fields["last_connected_phone_local"]);
        Assert.Equal("yes", AndroidWifi.ToFact("m", home).Fields["ever_connected"]);
        Assert.Equal("static IP address + proxy (static)", home.IpSettings); // read from column-0 lines under "IP config:"
        Assert.Equal("Yes (set by the user)", home.Metered);
        Assert.Equal("5a:11:22:33:44:55", home.Mac);
        var cafe = r.Networks[1];
        Assert.Equal("Open", cafe.Security);
        Assert.Equal("com.example.helper", cafe.SavedBy);
        Assert.Contains("(the phone's local time)", AndroidWifi.ToFact("m", cafe).Fields["last_connected_phone_local"]);
        Assert.DoesNotContain("year is not", AndroidWifi.ToFact("m", cafe).Fields["last_connected_phone_local"]);
        Assert.Null(AndroidWifi.ToFact("m", cafe).Severity);
    }

    [Fact]
    public void Android11_12_header_without_a_space_before_CarrierId_still_marks_a_carrier_network()
    {
        var r = AndroidWifi.Parse(null, Dump(Cfg("", 0, "\"Operator\"", "", "WPA_PSK").Replace("PMF: false CarrierId: -1", "PMF: falseCarrierId: 1839")));
        Assert.Empty(r.Networks);
        Assert.Equal(1, r.NotUsers);
    }

    [Fact]
    public void A_password_never_reaches_a_row_and_is_masked_in_quoted_text()
    {
        var withKey = Cfg("", 0, "\"HomeNet\"", "", "WPA_PSK").Replace(" PSK/SAE: *", " PSK/SAE: hunter2hunter2").Replace("password <removed>", "password s3cretpw");
        var r = AndroidWifi.Parse(null, Dump(withKey));
        Assert.Equal(2, r.PasswordLinesRedacted);
        Assert.DoesNotContain(r.Networks, n => AndroidWifi.ToFact("m", n).Fields.Values.Any(v => v?.Contains("hunter2") == true || v?.Contains("s3cretpw") == true));
        var masked = AndroidWifi.Redact("PSK/SAE: hunter2hunter2 preSharedKey: \"two words\" password s3cretpw password <removed> PSK/SAE: *");
        Assert.DoesNotContain("hunter2", masked);
        Assert.DoesNotContain("two words", masked);
        Assert.DoesNotContain("s3cretpw", masked);
        Assert.Contains("password <removed>", masked);
        Assert.Contains("PSK/SAE: *", masked);
        Assert.Equal(0, AndroidWifi.Parse(null, Dump(Cfg("", 0, "\"HomeNet\"", "", "WPA_PSK"))).PasswordLinesRedacted);
    }

    [Fact]
    public void List_table_keeps_full_ssids_and_maps_every_security_name()
    {
        var thirtyTwo = new string('A', 32);
        var list = ListHeader + ListRow(0, "HomeNet", "wpa2-psk") + ListRow(1, "Cafe Guest", "open") + ListRow(2, thirtyTwo, "wpa3-sae") + ListRow(3, "Work 5G", "wpa2-enterprise") +
            ListRow(4, "Dual", "wpa2-psk/wpa3-sae^") + ListRow(5, "Corp192", "wpa3 enterprise 192-bit") + ListRow(6, "OweNet", "owe") + ListRow(7, "Old WEP", "wep") + ListRow(8, "Hotspot", "passpoint r1/r2") +
            ListRow(9, "Odd", "mystery-sec");
        var rows = AndroidWifi.ParseList(list);
        Assert.Equal(new[] { "HomeNet", "Cafe Guest", thirtyTwo, "Work 5G", "Dual", "Corp192", "OweNet", "Old WEP", "Hotspot", "Odd" }, rows.Select(n => n.Ssid));
        Assert.Equal(new[] { "WPA/WPA2-Personal", "Open", "WPA3-Personal", "Enterprise (802.1X)", "WPA/WPA2-Personal", "Enterprise (802.1X)", "Enhanced Open (OWE)", "WEP", "Passpoint", "Unknown (raw: mystery-sec)" }, rows.Select(n => n.Security));
        Assert.True(rows[8].NotUsers);
        Assert.Equal("2", rows[2].NetworkId);
    }

    [Fact]
    public void List_table_and_dumpsys_merge_to_one_row_per_network_naming_both_sources()
    {
        var list = ListHeader + ListRow(0, "HomeNet", "wpa2-psk") + ListRow(1, "Cafe Guest", "open") + ListRow(2, "AppSuggested", "wpa2-psk");
        var r = AndroidWifi.Parse(list, Dump(UserBlocks));
        Assert.Equal(new[] { "HomeNet", "Cafe Guest" }, r.Networks.Select(n => n.Ssid));
        Assert.Equal(1, r.NotUsers); // the suggestion, flagged by dumpsys
        Assert.Equal(3, r.ListRows);
        var home = r.Networks[0];
        Assert.Equal("WPA/WPA2-Personal", home.Security);
        Assert.Equal("cmd wifi list-networks; dumpsys wifi", string.Join("; ", home.Sources));
        Assert.Equal(2, home.Records);
        Assert.Equal(5, r.DumpOnly); // ephemeral, specifier, merged, carrier, passpoint: not in list-networks, not emitted
    }

    [Fact]
    public void When_list_networks_answers_dumpsys_only_networks_are_counted_not_emitted()
    {
        var r = AndroidWifi.Parse("No networks\n", Dump(UserBlocks));
        Assert.Empty(r.Networks);
        Assert.Equal(8, r.DumpOnly);
        Assert.Null(r.Unrecognised);
    }

    [Fact]
    public void A_scan_result_ssid_that_mimics_a_header_or_marker_forges_no_row()
    {
        var evilHeader = "\"x\nID: 99 SSID: \"Forged Corp\" PROVIDER-NAME: null BSSID: null FQDN: null HIDDEN: false\n ";
        var scan = "    BSSID              Frequency      RSSI           Age(sec)     SSID                                Flags\n" +
            "  aa:bb:cc:dd:ee:ff       2412         -40        1.000    " + evilHeader + "  [WPA2-PSK-CCMP][ESS]\n";
        var r = AndroidWifi.Parse(null, Dump(Cfg("* ", 0, "\"HomeNet\"", "", "WPA_PSK"), scan));
        Assert.Equal(new[] { "HomeNet" }, r.Networks.Select(n => n.Ssid));
        // An SSID imitating a section marker makes the markers ambiguous: nothing is read.
        var forgedMarker = Dump(Cfg("", 0, "\"HomeNet\"", "", "WPA_PSK"), "  aa:bb  2412 -40 1.0 weird\n" + Begin + "\nID: 98 SSID: \"Forged\" PROVIDER-NAME: null BSSID: null\n  [ESS]\n");
        var f = AndroidWifi.Parse(null, forgedMarker);
        Assert.Empty(f.Networks);
        Assert.False(f.DumpSection);
    }

    [Fact]
    public void Missing_section_gives_zero_dumpsys_rows()
    {
        var r = AndroidWifi.Parse(null, "Wi-Fi is enabled\nLatest scan results:\nID: 5 SSID: \"Loose\" PROVIDER-NAME: null BSSID: null\n");
        Assert.Empty(r.Networks);
        Assert.False(r.DumpSection);
        Assert.Equal(0, r.DumpRows);
    }

    [Fact]
    public void Hostile_names_lose_line_breaks_and_direction_overrides()
    {
        var r = AndroidWifi.Parse(ListHeader + ListRow(0, "ab\u202Ecd\u200Bef", "open"), null);
        Assert.Equal("ab?cd?ef", r.Networks[0].Ssid);
        var d = AndroidWifi.ParseDumpsys(Dump(Cfg("", 0, "\"nl\u2028x\"", "", "NONE")), out _, out _);
        Assert.Equal("nl?x", d[0].Ssid);
    }

    [Fact]
    public void Garbage_gives_zero_rows_and_a_trimmed_masked_sample_never_a_throw()
    {
        var r = AndroidWifi.Parse("Unknown command: wifi\0\n" + new string('x', 5000), "Permission Denial: can't dump WifiService PSK/SAE: hunter2hunter2\n");
        Assert.Empty(r.Networks);
        Assert.NotNull(r.Unrecognised);
        Assert.True(r.Unrecognised!.Length < 400);
        Assert.DoesNotContain("hunter2", r.Unrecognised);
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
                ("cmd wifi list-networks", ListHeader + ListRow(0, "HomeNet", "wpa2-psk") + ListRow(1, "Cafe Guest", "open") + ListRow(3, "Work 5G", "wpa3-sae")),
                ("dumpsys wifi", Dump(UserBlocks + Cfg("", 3, "\"Work 5G\"", "", "SAE"))),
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
                    Assert.Equal(new[] { "HomeNet", "Cafe Guest", "Work 5G" }, wifi.Select(f => f.Fields["ssid"]));
                    Assert.Equal(1, fake.Calls.Count(c => c.Contains("cmd wifi list-networks")));
                    Assert.Equal(1, fake.Calls.Count(c => c.Contains("dumpsys wifi")));
                    Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Android Wi-Fi Networks: unverified on hardware"));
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
