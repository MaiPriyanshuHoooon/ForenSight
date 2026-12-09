using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>iPhone OS-category readers (SIM Cards, Setup and Reset History, Bluetooth Devices) against synthetic unencrypted backups.</summary>
public sealed class IosOsCategoryTests
{
    private const string Mod = "mobile.ios";
    private const string A = "89910000000000000001", B = "89910000000000000002", C = "89910000000000000003";
    private const string Wireless = "WirelessDomain";
    private const string BtDomain = "SysSharedContainerDomain-systemgroup.com.apple.bluetooth";

    private static string Str(string k, string v) => $"<key>{k}</key><string>{v}</string>";

    // ---- SIM Cards ----

    private static PlainIosBackup SimBackup()
    {
        var usage = PlainIosBackup.Sqlite($"""
            CREATE TABLE subscriber_info (subscriber_id TEXT, subscriber_mdn TEXT, last_update_time REAL, slot_id INTEGER);
            INSERT INTO subscriber_info VALUES ('{A}', '+910000000001', 700000000, 1);
            INSERT INTO subscriber_info VALUES ('{B}', NULL, 600000000, 2);
            INSERT INTO subscriber_info VALUES (NULL, '+910000000009', 500000000, 1);
            """);
        var cc = PlainIosBackup.Plist(
            "<key>PersonalWallet</key><dict>" +
              $"<key>{A}</key><dict>{Str("homeIMSI", "404000000000001")}</dict>" +
              $"<key>{C}</key><dict><key>SimDeactivationInfo</key><dict>{Str("LastRegisteredNetworkPlmn", "40410")}</dict></dict>" +
            "</dict>" +
            Str("LastKnownICCID", B) +
            "<key>kLocalMultiSimPreferencesKey</key><dict>" + Str("kVoiceSimIccidKey", A) + Str("kDataSimIccidKey", A) +
              $"<key>kActiveSimIdListKey</key><array><dict>{Str("kActiveSimIdIccidKey", A)}{Str("kActiveSimIdPhNumKey", "+910000000001")}</dict></array>" +
            "</dict>");
        return PlainIosBackup.Create((Wireless, "Library/Databases/CellularUsage.db", usage), (Wireless, "Library/Preferences/com.apple.commcenter.plist", cc));
    }

    [Fact]
    public void Sim_cards_merge_by_iccid_across_cellular_usage_and_commcenter()
    {
        using var fx = SimBackup();
        var (facts, line, state) = IosSim.Read(fx.Open(), Mod);

        Assert.Equal(new[] { A, B, C }, facts.Select(f => f.Fields["iccid"]).OrderBy(x => x).ToArray());
        var a = facts.Single(f => f.Fields["iccid"] == A).Fields;
        Assert.Equal("404000000000001", a["imsi"]);
        Assert.Equal("+910000000001", a["phone_number"]);
        Assert.Equal("true", a["in_use_at_capture"]);
        Assert.Equal("3", a["record_count"]); // one CellularUsage row, one wallet entry and the active-list entry
        Assert.Equal("2", facts.Single(f => f.Fields["iccid"] == B).Fields["record_count"]); // CellularUsage row plus LastKnownICCID
        Assert.Contains("CellularUsage.db", a["sources"]);
        Assert.Contains("com.apple.commcenter.plist", a["sources"]);
        Assert.NotNull(a["last_seen_utc"]);
        Assert.Null(a["first_seen_utc"]);
        Assert.Equal("Network code 404-10", facts.Single(f => f.Fields["iccid"] == C).Fields["carrier"]);
        Assert.Equal("false", facts.Single(f => f.Fields["iccid"] == B).Fields["in_use_at_capture"]);
        Assert.Equal(A, facts[0].Fields["iccid"]); // active SIM listed first
        Assert.Equal("READY", state);
        Assert.Contains("1 with no ICCID, left out", line);
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    [Fact]
    public void Sim_cards_with_no_active_list_report_absent_and_a_missing_backup_file_is_disclosed()
    {
        using var fx = PlainIosBackup.Create();
        var (facts, line, state) = IosSim.Read(fx.Open(), Mod);
        Assert.Empty(facts);
        Assert.Null(state);
        Assert.Contains("CellularUsage.db: not in the backup", line);
    }

    [Theory]
    [InlineData("kCTSIMSupportSIMStatusReady", "READY")]
    [InlineData("kCTSIMSupportSIMStatusNotInserted", "ABSENT")]
    [InlineData("kCTSIMSupportSIMStatusPINLocked", "PIN_REQUIRED")]
    [InlineData("kCTSIMSupportSIMStatusPUKLocked", "PUK_REQUIRED")]
    [InlineData("Whatever", "Whatever")]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void Lockdown_sim_status_maps_to_android_style_state(string? raw, string? expected) => Assert.Equal(expected, IosSim.LockdownState(raw));

    // ---- Setup and Reset History ----

    private static readonly byte[] Buddy = PlainIosBackup.Plist(
        "<key>SetupDone</key><true/><key>SetupFinishedAllSteps</key><true/><key>SetupLastExit</key><date>2025-10-01T08:30:00Z</date>" + Str("Locale", "en_IN"));

    [Fact]
    public void Setup_history_reads_restore_info_icloud_backup_and_setup_exit()
    {
        var mb = PlainIosBackup.Plist(
            "<key>RestoreInfo</key><dict><key>RestoreDate</key><date>2025-09-30T10:00:00Z</date><key>WasCloudRestore</key><true/>" + Str("BackupBuildVersion", "21A5291j") + Str("DeviceBuildVersion", "22B83") + Str("Note", "synthetic") + "</dict>" +
            "<key>AccountEnabledDate</key><date>2025-09-30T11:00:00Z</date>");
        using var fx = PlainIosBackup.Create(("HomeDomain", "Library/Preferences/com.apple.MobileBackup.plist", mb), ("HomeDomain", "Library/Preferences/com.apple.purplebuddy.plist", Buddy));
        var (facts, line) = IosSetupHistory.Read(fx.Open(), Mod);

        var byEvent = facts.ToDictionary(f => f.Fields["event"]!, f => f.Fields);
        Assert.Equal(new[] { "Restored from backup", "iCloud Backup turned on", "Setup completed" }, facts.Select(f => f.Fields["event"]).ToArray());
        Assert.Equal("2025-09-30T10:00:00Z", byEvent["Restored from backup"]["timestamp_utc"]);
        Assert.Equal("iCloud", byEvent["Restored from backup"]["restore_source"]);
        Assert.Equal("build 21A5291j", byEvent["Restored from backup"]["backup_os_version"]);
        Assert.Equal("build 22B83", byEvent["Restored from backup"]["device_os_version"]);
        Assert.Contains("Note: synthetic", byEvent["Restored from backup"]["detail"]);
        Assert.Equal("2025-10-01T08:30:00Z", byEvent["Setup completed"]["timestamp_utc"]);
        Assert.Contains("Setup locale: en_IN", byEvent["Setup completed"]["detail"]);
        Assert.Contains("a RestoreInfo record was present", line);
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    [Fact]
    public void Setup_history_without_restore_info_says_so_and_emits_no_restore_row()
    {
        var mb = PlainIosBackup.Plist(Str("Other", "x"));
        using var fx = PlainIosBackup.Create(("HomeDomain", "Library/Preferences/com.apple.MobileBackup.plist", mb), ("HomeDomain", "Library/Preferences/com.apple.purplebuddy.plist", Buddy));
        var (facts, line) = IosSetupHistory.Read(fx.Open(), Mod);
        Assert.DoesNotContain(facts, f => f.Fields["event"] == "Restored from backup");
        Assert.Single(facts);
        Assert.Contains("no RestoreInfo record", line);
    }

    [Fact]
    public void Setup_history_with_no_files_is_empty_and_discloses_both()
    {
        using var fx = PlainIosBackup.Create();
        var (facts, line) = IosSetupHistory.Read(fx.Open(), Mod);
        Assert.Empty(facts);
        Assert.Contains("com.apple.MobileBackup.plist: not in the backup", line);
        Assert.Contains("com.apple.purplebuddy.plist: not in the backup", line);
    }

    // ---- Bluetooth Devices ----

    [Fact]
    public void Bluetooth_keeps_named_plist_devices_drops_unnamed_stubs_and_never_opens_the_other_db()
    {
        var devices = PlainIosBackup.Plist(
            "<key>AA:BB:CC:DD:EE:01</key><dict>" + Str("Name", "Test Headset") + Str("ServiceA2DP", "Supported") + "<key>DeviceClass</key><data>BAQA</data><key>LastSeenTime</key><integer>1700000000</integer></dict>" +
            "<key>AA:BB:CC:DD:EE:02</key><dict><key>CarPlayType</key><data>AQ==</data></dict>" +
            "<key>AA:BB:CC:DD:EE:03</key><dict>" + Str("DefaultName", "Spare Speaker") + "</dict>");
        var paired = PlainIosBackup.Sqlite("""
            CREATE TABLE PairedDevices (Name TEXT, Address TEXT, LastSeenTime REAL, LastConnectionTime REAL, Tags TEXT, iCloudIdentifier TEXT);
            INSERT INTO PairedDevices VALUES ('Test Watch', 'Public AA:BB:CC:DD:EE:10', 5.5, 6.5, 'a,b', 'icloud-1');
            """);
        var other = PlainIosBackup.Sqlite("""
            CREATE TABLE PairedDevices (Name TEXT, Address TEXT);
            INSERT INTO PairedDevices VALUES ('Passer By', 'Public AA:BB:CC:DD:EE:99');
            """);
        using var fx = PlainIosBackup.Create(
            (BtDomain, "Library/Preferences/com.apple.MobileBluetooth.devices.plist", devices),
            (BtDomain, "Library/Database/com.apple.MobileBluetooth.ledevices.paired.db", paired),
            (BtDomain, "Library/Database/com.apple.MobileBluetooth.ledevices.other.db", other));
        var (facts, line) = IosBluetooth.Read(fx.Open(), Mod);

        var names = facts.Select(f => f.Fields["name"]).ToArray();
        Assert.Equal(new[] { "Spare Speaker", "Test Headset", "Test Watch" }, names.OrderBy(n => n).ToArray());
        Assert.DoesNotContain("Passer By", names);
        Assert.DoesNotContain(facts, f => f.Fields["address"] == "AA:BB:CC:DD:EE:02");
        Assert.DoesNotContain(facts, f => f.Fields["address"] == "AA:BB:CC:DD:EE:99");
        Assert.Contains("1 bare capability stub dropped", line);
        Assert.Contains("ledevices.other.db was not opened", line);
        Assert.DoesNotContain("ledevices.other.db:", line); // no read note: it was never touched
        var headset = facts.Single(f => f.Fields["name"] == "Test Headset").Fields;
        Assert.Equal("Audio streaming (A2DP)", headset["profiles"]);
        Assert.Equal("Audio or video: wearable headset", headset["device_type"]);
        Assert.Equal("2023-11-14T22:13:20Z", headset["last_seen_utc"]);
        var watch = facts.Single(f => f.Fields["name"] == "Test Watch").Fields;
        Assert.Equal("Public", watch["address_type"]);
        Assert.Equal("yes", watch["icloud_synced"]);
        Assert.All(facts, f => Assert.Equal("yes", f.Fields["paired"]));
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    [Theory]
    [InlineData("Public AA:BB:CC:DD:EE:10", "AA:BB:CC:DD:EE:10", "Public")]
    [InlineData("random aa-bb-cc-dd-ee-10", null, null)]
    [InlineData("aa:bb:cc:dd:ee:10", "AA:BB:CC:DD:EE:10", null)]
    [InlineData("not an address", null, null)]
    public void Bluetooth_address_shapes(string raw, string? expected, string? kind)
    {
        Assert.Equal(expected, IosBluetooth.Address(raw, out var k));
        Assert.Equal(kind, k);
    }

    // ---- fix round: SIM normalisation, shared number, state; restore source; unnamed Bluetooth records ----

    private static (List<Fact> Facts, string Line, string? State) Sim(byte[]? usage, byte[]? commcenter)
    {
        var files = new List<(string, string, byte[])>();
        if (usage is not null) files.Add((Wireless, "Library/Databases/CellularUsage.db", usage));
        if (commcenter is not null) files.Add((Wireless, "Library/Preferences/com.apple.commcenter.plist", commcenter));
        using var fx = PlainIosBackup.Create(files.ToArray());
        return IosSim.Read(fx.Open(), Mod);
    }

    [Fact]
    public void Sim_iccid_case_whitespace_and_trailing_f_pad_merge_into_one_row()
    {
        var usage = PlainIosBackup.Sqlite($"CREATE TABLE subscriber_info (subscriber_id TEXT, subscriber_mdn TEXT, last_update_time REAL, slot_id INTEGER); INSERT INTO subscriber_info VALUES (' {A} ', '+910000000001', 700000000, 1);");
        var cc = PlainIosBackup.Plist(Str("LastKnownICCID", A + "f") + "<key>PersonalWallet</key><dict><key>" + A + "F</key><dict>" + Str("homeIMSI", "404000000000001") + "</dict></dict>");
        var (facts, _, _) = Sim(usage, cc);
        var row = Assert.Single(facts).Fields;
        Assert.Equal(A, row["iccid"]);
        Assert.Equal("404000000000001", row["imsi"]);
        Assert.Equal("2", row["record_count"]); // CellularUsage row plus wallet entry; LastKnownICCID adds nothing for a file already counted
    }

    private static byte[] Active(params string[] iccids) => PlainIosBackup.Plist(
        Str("PhoneNumber", "+910000000099") + Str("CarrierBundleName", "40410") +
        "<key>kLocalMultiSimPreferencesKey</key><dict><key>kActiveSimIdListKey</key><array>" +
        string.Concat(iccids.Select(i => $"<dict>{Str("kActiveSimIdIccidKey", i)}</dict>")) + "</array></dict>");

    [Fact]
    public void Sim_line_number_and_carrier_apply_only_when_exactly_one_sim_is_active()
    {
        var single = Sim(null, Active(A)).Facts.Single().Fields;
        Assert.Equal("+910000000099", single["phone_number"]);
        Assert.Equal("Network code 404-10", single["carrier"]);

        var dual = Sim(null, Active(A, B)).Facts;
        Assert.Equal(2, dual.Count);
        Assert.All(dual, f => Assert.Null(f.Fields["phone_number"])); // one phone-wide number cannot name either SIM
        Assert.All(dual, f => Assert.Null(f.Fields["carrier"]));
        Assert.All(dual, f => Assert.Equal("true", f.Fields["in_use_at_capture"]));
    }

    [Fact]
    public void Sim_state_is_unknown_without_the_multi_sim_record_and_absent_only_when_its_list_is_empty()
    {
        var walletOnly = PlainIosBackup.Plist("<key>PersonalWallet</key><dict><key>" + A + "</key><dict>" + Str("homeIMSI", "1") + "</dict></dict>");
        Assert.Null(Sim(null, walletOnly).State); // missing keys say nothing

        var emptyList = PlainIosBackup.Plist("<key>kLocalMultiSimPreferencesKey</key><dict><key>kActiveSimIdListKey</key><array/></dict>");
        Assert.Equal("ABSENT", Sim(null, emptyList).State);

        var noList = PlainIosBackup.Plist("<key>kLocalMultiSimPreferencesKey</key><dict>" + Str("kVoiceSimIccidKey", A) + "</dict>");
        Assert.Null(Sim(null, noList).State);

        Assert.Equal("READY", Sim(null, Active(A)).State);
    }

    [Theory]
    [InlineData("<true/>", "iCloud")]
    [InlineData("<false/>", "computer")]
    public void Setup_history_restore_source_comes_from_was_cloud_restore(string flag, string expected)
    {
        var mb = PlainIosBackup.Plist("<key>RestoreInfo</key><dict><key>RestoreDate</key><date>2025-09-30T10:00:00Z</date><key>WasCloudRestore</key>" + flag + "</dict>");
        using var fx = PlainIosBackup.Create(("HomeDomain", "Library/Preferences/com.apple.MobileBackup.plist", mb));
        var row = IosSetupHistory.Read(fx.Open(), Mod).Facts.Single().Fields;
        Assert.Equal(expected, row["restore_source"]);
        Assert.Null(row["backup_os_version"]);
    }

    [Fact]
    public void Setup_history_restore_without_the_cloud_flag_has_no_source()
    {
        var mb = PlainIosBackup.Plist("<key>RestoreInfo</key><dict><key>RestoreDate</key><date>2025-09-30T10:00:00Z</date></dict>");
        using var fx = PlainIosBackup.Create(("HomeDomain", "Library/Preferences/com.apple.MobileBackup.plist", mb));
        Assert.Null(IosSetupHistory.Read(fx.Open(), Mod).Facts.Single().Fields["restore_source"]);
    }

    [Fact]
    public void Bluetooth_keeps_an_unnamed_plist_record_with_a_last_seen_time_or_a_supported_service_and_accepts_a_fractional_time()
    {
        var devices = PlainIosBackup.Plist(
            "<key>AA:BB:CC:DD:EE:04</key><dict><key>LastSeenTime</key><integer>1700000000</integer></dict>" +
            "<key>AA:BB:CC:DD:EE:05</key><dict>" + Str("ServiceHID", "Supported") + "</dict>" +
            "<key>AA:BB:CC:DD:EE:06</key><dict><key>LastSeenTime</key><real>1700000000.5</real></dict>" +
            "<key>AA:BB:CC:DD:EE:07</key><dict><key>CarPlayType</key><data>AQ==</data></dict>" +
            "<key>AA:BB:CC:DD:EE:08</key><dict>" + Str("ServiceHID", "NotSupported") + "</dict>");
        using var fx = PlainIosBackup.Create(("SysSharedContainerDomain-systemgroup.com.apple.bluetooth", "Library/Preferences/com.apple.MobileBluetooth.devices.plist", devices));
        var (facts, line) = IosBluetooth.Read(fx.Open(), Mod);

        var byAddr = facts.ToDictionary(f => f.Fields["address"]!, f => f.Fields);
        Assert.Equal(new[] { "AA:BB:CC:DD:EE:04", "AA:BB:CC:DD:EE:05", "AA:BB:CC:DD:EE:06" }, byAddr.Keys.OrderBy(x => x).ToArray());
        Assert.All(byAddr.Values, f => Assert.Null(f["name"]));
        Assert.Equal("2023-11-14T22:13:20Z", byAddr["AA:BB:CC:DD:EE:04"]["last_seen_utc"]);
        Assert.Equal("2023-11-14T22:13:20Z", byAddr["AA:BB:CC:DD:EE:06"]["last_seen_utc"]); // the .5 second is truncated, not rejected
        Assert.Equal("Keyboard or mouse (HID)", byAddr["AA:BB:CC:DD:EE:05"]["profiles"]);
        Assert.Contains("3 records kept (3 with no name", line);
        Assert.Contains("2 bare capability stubs dropped", line);
    }
}
