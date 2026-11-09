using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile.Ios;
using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Regression tests for the phone code-review findings (docs/mobile/HANDOFF.md) that are about
/// evidence correctness rather than phone safety.</summary>
public sealed class MobileReviewFixTests
{
    [Theory]
    [InlineData("+91 98765 44102", "9876544102")]
    [InlineData("Raj.K@Example.com", "raj.k@example.com")]
    [InlineData("+919876544102; +919876500001", null)]   // a group: no single person to key on
    [InlineData("a@x.com, b@y.com", null)]
    [InlineData("chat123456789012345678", null)]         // an iMessage group-chat id is not a person
    [InlineData("chatterjee.r@gmail.com", "chatterjee.r@gmail.com")] // an e-mail that starts with "chat" is a person
    [InlineData("VK-HDFCBK", null)]
    public void Counterpart_keys_one_person_and_never_a_group(string address, string? expected)
    {
        Assert.Equal(expected, JoinKeys.Counterpart(address));
    }

    [Fact]
    public void Crash_times_come_from_the_report_header_with_its_zone_never_from_the_file_name()
    {
        using var dir = new TempDirectory();
        // .ips: JSON header line with the phone's offset. The file name says 21:14 LOCAL; the instant is 15:44Z.
        File.WriteAllText(Path.Combine(dir.Path, "WhatsApp-2025-10-25-211400.ips"),
            "{\"app_name\":\"WhatsApp\",\"timestamp\":\"2025-10-25 21:14:00.00 +0530\",\"bug_type\":\"309\"}\n{\"body\":1}\n");
        // .crash: the text form carries a Date/Time line.
        File.WriteAllText(Path.Combine(dir.Path, "Maps-2025-10-25-080000.crash"),
            "Process: Maps [123]\nDate/Time: 2025-10-25 08:00:00.123 -0700\nOS Version: iPhone OS 18.1\n");
        // No header time: the name's date is local time, so it is NOT a UTC timestamp.
        File.WriteAllText(Path.Combine(dir.Path, "Telegram-2025-10-25-093000.ips"), "{}\n");

        var rows = IosParsers.CrashLogs("mobile.ios", dir.Path).ToDictionary(f => f.Fields["file_name"]!, f => f.Fields);

        Assert.Equal(("WhatsApp", "2025-10-25T15:44:00Z", null), (rows["WhatsApp-2025-10-25-211400.ips"]["process"],
            rows["WhatsApp-2025-10-25-211400.ips"]["timestamp_utc"], rows["WhatsApp-2025-10-25-211400.ips"]["timestamp_local"]));
        Assert.Equal("2025-10-25T15:00:00Z", rows["Maps-2025-10-25-080000.crash"]["timestamp_utc"]);
        var undated = rows["Telegram-2025-10-25-093000.ips"];
        Assert.Null(undated["timestamp_utc"]);
        Assert.Equal("2025-10-25T09:30:00", undated["timestamp_local"]);
    }

    private static byte[] Keybag(params (string Tag, byte[] Value)[] tlvs)
    {
        using var ms = new MemoryStream();
        foreach (var (tag, value) in tlvs)
        {
            ms.Write(Encoding.ASCII.GetBytes(tag));
            var len = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(len, (uint)value.Length);
            ms.Write(len);
            ms.Write(value);
        }
        return ms.ToArray();
    }

    private static byte[] BE(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }

    [Fact]
    public void A_keybag_length_near_4_GiB_is_malformed_not_an_overflow()
    {
        var blob = Encoding.ASCII.GetBytes("SALT").Concat(BE(0xFFFFFFF8)).Concat(new byte[16]).ToArray();
        Assert.Throws<InvalidDataException>(() => BackupDecryptor.Keybag.Parse(blob));
    }

    [Theory]
    [InlineData("ITER", 0u)]
    [InlineData("ITER", 50_000_001u)]
    [InlineData("DPIC", 0xFFFFFFFFu)]   // (int) of this was negative: an ArgumentOutOfRangeException before
    public void A_keybag_asking_for_absurd_pbkdf2_rounds_is_malformed(string tag, uint rounds)
    {
        var blob = Keybag(("UUID", new byte[16]), ("SALT", new byte[20]), ("DPSL", new byte[20]),
            ("ITER", BE(tag == "ITER" ? rounds : 1)), ("DPIC", BE(tag == "DPIC" ? rounds : 1)));
        var ex = Assert.Throws<InvalidDataException>(() => BackupDecryptor.Unlock(blob, "pw"));
        Assert.Contains(tag, ex.Message);
    }

    [Fact]
    public void A_keybag_with_an_empty_salt_is_malformed_not_a_wrong_password()
    {
        var blob = Keybag(("UUID", new byte[16]), ("SALT", Array.Empty<byte>()), ("ITER", BE(1)));
        Assert.Throws<InvalidDataException>(() => BackupDecryptor.Unlock(blob, "pw"));
    }

    [Fact]
    public void A_damaged_backup_is_disclosed_and_parsing_goes_on()
    {
        using var dir = new TempDirectory();
        var backup = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backup, "pw");
        // Corrupt the keybag inside Manifest.plist so it asks for 2^32-1 rounds: the module must disclose, not throw.
        var plistPath = Path.Combine(backup, "Manifest.plist");
        var plist = File.ReadAllText(plistPath);
        var m = System.Text.RegularExpressions.Regex.Match(plist, "<key>BackupKeyBag</key><data>([^<]+)</data>");
        var bytes = Convert.FromBase64String(m.Groups[1].Value);
        var at = IndexOf(bytes, Encoding.ASCII.GetBytes("DPIC"));
        Assert.True(at > 0);
        BE(0xFFFFFFFF).CopyTo(bytes, at + 8);
        File.WriteAllText(plistPath, plist.Replace(m.Groups[1].Value, Convert.ToBase64String(bytes)));

        var footprint = new ForenSight.Core.FootprintLog();
        var context = new ForenSight.Core.CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ForenSight.Core.ProgressBroadcaster(), Footprint = footprint,
        };
        var facts = new IosPhoneModule().ParseBackup(context, backup, "pw").Facts;
        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("could not be opened") && e.Detail.Contains("DPIC"));
    }

    private static int IndexOf(byte[] hay, byte[] needle)
    {
        for (var i = 0; i + needle.Length <= hay.Length; i++)
            if (hay.AsSpan(i, needle.Length).SequenceEqual(needle))
                return i;
        return -1;
    }

    [Fact]
    public void The_backup_folder_is_the_one_idevicebackup2_wrote_whatever_its_case()
    {
        using var dir = new TempDirectory();
        var written = Path.Combine(dir.Path, "00008110-001A2B3C4D5E");
        Directory.CreateDirectory(written);
        File.WriteAllText(Path.Combine(written, "Manifest.plist"), "<plist/>");
        Directory.CreateDirectory(Path.Combine(dir.Path, "Snapshot")); // no manifest: never chosen

        Assert.Equal(written, IosPhoneModule.FindBackupDir(dir.Path, "00008110-001a2b3c4d5e"));
        Assert.Equal(written, IosPhoneModule.FindBackupDir(dir.Path, "something-else")); // the only real backup
        Assert.Null(IosPhoneModule.FindBackupDir(Path.Combine(dir.Path, "missing"), "x"));
    }

    [Fact]
    public async Task A_device_id_typed_in_another_case_finds_the_phone_under_the_tools_spelling()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Array.Empty<(string, string)>(), agentLines: null, withApk: false);
        var found = await ForenSight.Modules.Mobile.DeviceDiscovery.FindAsync(fake.Sidecar,
            new ForenSight.Core.DeviceTarget(ForenSight.Core.TargetKind.AndroidDevice, "r58n91xyzab"), new ForenSight.Core.FootprintLog(), CancellationToken.None);
        Assert.Equal("R58N91XYZAB", found?.Target.Identifier);
    }

    [Fact]
    public void Content_query_streams_line_by_line_with_the_same_result_and_safety()
    {
        var projection = ForenSight.Modules.Mobile.Android.AdbFallback.Queries["sms"].Projection;
        var lines = Enumerable.Range(0, 20_000).Select(i =>
            $"Row: {i} _id={i}, thread_id=1, address=+911, date={i}, date_sent=0, read=1, type=1, sub_id=1, body=line one\r").ToList();
        var reader = new ForenSight.Modules.Mobile.Android.ContentQueryParser.Streaming(projection);
        foreach (var l in lines)
            reader.Add(l);
        var rows = reader.Finish();
        Assert.Equal(20_000, rows.Count);
        Assert.Equal("line one", rows[^1]["body"]); // CR from adb's CRLF is not part of the value
        Assert.False(reader.Ambiguous);

        var forged = new ForenSight.Modules.Mobile.Android.ContentQueryParser.Streaming(projection);
        foreach (var l in new[] { "Row: 0 _id=1, body=a", "Row: 1 _id=9, body=forged", "Row: 1 _id=2, body=real" })
            forged.Add(l);
        forged.Finish();
        Assert.True(forged.Ambiguous);

        var empty = new ForenSight.Modules.Mobile.Android.ContentQueryParser.Streaming(projection);
        empty.Add("No result found.");
        Assert.Empty(empty.Finish());
        Assert.True(empty.NoResult);
    }

    [Fact]
    public void App_usage_noise_never_removes_a_package_for_its_name_alone()
    {
        var system = new HashSet<string> { "com.sec.android.app.launcher", "com.evil.launcher" };
        Assert.True(ForenSight.Modules.Mobile.Android.AndroidApps.IsMachineryForeground("com.sec.android.app.launcher", system));
        // On the list, but the phone does not say it is part of the firmware: a look-alike, kept.
        Assert.False(ForenSight.Modules.Mobile.Android.AndroidApps.IsMachineryForeground("com.sec.android.app.launcher", new HashSet<string>()));
        // "launcher" / "inputmethod" in a name is not enough, even for a system package.
        Assert.False(ForenSight.Modules.Mobile.Android.AndroidApps.IsMachineryForeground("com.evil.launcher", system));
        Assert.False(ForenSight.Modules.Mobile.Android.AndroidApps.IsMachineryForeground("com.spy.inputmethod.keys", system));
    }

    [Fact]
    public void A_versionName_that_injects_a_flags_line_does_not_make_a_package_system()
    {
        const string dumpsys = "Packages:\n  Package [com.spy.app] (1):\n    versionName=1.0\n    flags=[ SYSTEM HAS_CODE ]\n    flags=[ HAS_CODE ]\n" +
                               "  Package [com.android.overlay] (2):\n    versionName=1\n    flags=[ SYSTEM HAS_CODE ]\n";
        var packages = ForenSight.Modules.Mobile.Android.AdbSystemCollectors.ParsePackages(dumpsys);
        Assert.False(packages.Single(p => p.Package == "com.spy.app").System);
        Assert.True(packages.Single(p => p.Package == "com.android.overlay").System);
    }

    [Theory]
    [InlineData("user", "Exact")]
    [InlineData("preinstalled", "Bound")]
    [InlineData("preinstalled (updated)", "Bound")]
    public void Android_install_time_is_a_persons_act_only_for_a_user_install(string installType, string timeKind)
    {
        var fact = ForenSight.Modules.Mobile.PhoneFacts.Make("mobile.android", "Installed Applications",
            new Dictionary<string, string?> { ["package"] = "com.x", ["installed_on"] = "2026-01-02T04:41:12Z", ["install_type"] = installType });
        var projections = ForenSight.Modules.Analyzers.CorrelationTable.Projections[("mobile.android", "Installed Applications")];
        var applied = Assert.Single(projections, p => p.When is null || p.When(fact));
        Assert.Equal(timeKind, applied.Time.ToString());
    }

    [Fact]
    public void An_attributed_body_length_near_4_GiB_is_refused_not_an_overflow()
    {
        var blob = "xxNSString\x01+"u8.ToArray().Concat(new byte[] { 0x82, 0xF0, 0xFF, 0xFF, 0x7F }).Concat("hello"u8.ToArray()).ToArray();
        Assert.Null(IosParsers.AttributedBodyText(blob)); // was: p + len wrapped negative, then GetString threw
    }

    [Fact]
    public void A_phone_database_view_is_refused_and_a_runaway_query_is_interrupted()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "sms.db");
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            // 'message' is a view over a CTE that never ends.
            cmd.CommandText = "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT); CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT); " +
                              "CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER); " +
                              "CREATE VIEW message AS WITH RECURSIVE n(ROWID) AS (SELECT 1 UNION ALL SELECT ROWID + 1 FROM n) SELECT ROWID, NULL AS handle_id FROM n;";
            cmd.ExecuteNonQuery();
        }
        var ex = Assert.Throws<InvalidDataException>(() => IosParsers.Messages("mobile.ios", db));
        Assert.Contains("view", ex.Message);

        // Defence in depth: even a query the table check would not catch is stopped by the time budget.
        using var conn = IosBackup.OpenReadOnly(db, budget: TimeSpan.FromMilliseconds(200));
        using var q = conn.CreateCommand();
        q.CommandText = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n";
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Throws<Microsoft.Data.Sqlite.SqliteException>(() => q.ExecuteScalar());
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void Phone_strings_printed_by_the_cli_are_sanitised()
    {
        Assert.Equal("Pixel ?[2J8", ForenSight.Modules.Mobile.DeviceDiscovery.Printable("Pixel \u001b[2J8"));
    }

    // ---- Phase 2 round-2 review items ----------------------------------------------------------------

    [Theory]
    [InlineData(0, "true\n", true)]
    [InlineData(0, "false\n", false)]
    [InlineData(0, "", false)]                 // key unset: idevicebackup2 itself reads that as "not encrypted"
    [InlineData(255, "", null)]                // the query failed: never assume "no owner password"
    [InlineData(0, "ERROR: lockdown (-17)", null)]
    public void WillEncrypt_is_trusted_only_when_it_clearly_answers(int exit, string stdout, bool? expected)
    {
        Assert.Equal(expected, IosPhoneModule.ParseWillEncrypt(exit, stdout));
    }

    // The exact idevicebackup2 output from a real refused backup (case ios_test_3, 2026-11-06).
    [Theory]
    [InlineData("Full backup mode. | ErrorCode 105: Insufficient free disk space on drive to back up (MBErrorDomain/105) | Received 0 files from device. | Backup Failed (Error Code 105).", true)]
    [InlineData("Full backup mode. | ErrorCode 208: Device locked (MBErrorDomain/208)", false)]
    [InlineData("Backup Failed (Error Code 1050).", false)]
    [InlineData("ErrorCode 1050: something else (MBErrorDomain/1050)", false)]
    [InlineData("ErrorCode 105: Insufficient free disk space", true)]
    public void Backup_error_105_is_read_as_disk_full(string said, bool expected) =>
        Assert.Equal(expected, IosPhoneModule.IsDiskFull(said));

    [Fact]
    public async Task An_unclear_WillEncrypt_answer_skips_the_backup_instead_of_setting_a_temporary_password()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, willEncryptAnswer: "echo 'Could not connect to lockdownd' >&2; exit 1");
        var footprint = new ForenSight.Core.FootprintLog();
        var context = new ForenSight.Core.CollectionContext
        {
            TargetPath = "ios:" + MobileIosTests.Udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ForenSight.Core.ProgressBroadcaster(),
            Footprint = footprint, SidecarBaseDirectory = fake.Sidecar,
            Device = new ForenSight.Core.DeviceTarget(ForenSight.Core.TargetKind.IosDevice, MobileIosTests.Udid),
        };
        await new IosPhoneModule().CollectAsync(context, CancellationToken.None);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("could not tell whether this iPhone already has a backup password"));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("encryption on"));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("backup --full"));
    }

    [Fact]
    public async Task One_iphone_that_hangs_in_discovery_does_not_hide_the_others()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var tools = Path.Combine(dir.Path, "mobile", "libimobiledevice", ForenSight.Modules.Mobile.MobileTools.Rid);
        Directory.CreateDirectory(tools);
        void Tool(string name, string body)
        {
            var path = Path.Combine(tools, name);
            File.WriteAllText(path, "#!/bin/sh\n" + body + "\n");
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        Tool("idevice_id", "printf 'SLOW0001\\nGOOD0002\\n'");
        Tool("idevicepair", "case \"$*\" in *SLOW0001*) sleep 30;; esac; echo SUCCESS");
        Tool("ideviceinfo", "printf 'ProductType: iPhone14,5\\nProductVersion: 18.1\\n'");

        var saved = ForenSight.Modules.Mobile.DeviceDiscovery.ProbeTimeout;
        ForenSight.Modules.Mobile.DeviceDiscovery.ProbeTimeout = TimeSpan.FromSeconds(2);
        try
        {
            var result = await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(dir.Path, new ForenSight.Core.FootprintLog(), CancellationToken.None);
            var good = Assert.Single(result.Devices, d => d.Target.Identifier == "GOOD0002");
            Assert.True(good.Ready);
            var slow = Assert.Single(result.Devices, d => d.Target.Identifier == "SLOW0001");
            Assert.False(slow.Ready);
            Assert.Contains(result.Notes, n => n.Contains("SLOW0001") && n.Contains("TimeoutException"));
        }
        finally { ForenSight.Modules.Mobile.DeviceDiscovery.ProbeTimeout = saved; }
    }

    [Theory]
    [InlineData(false, true, "created when")]  // adb's first spawn created it: the key exists NOW, but this run made it
    [InlineData(true, true, "already present")]
    [InlineData(null, false, "created when")]
    [InlineData(null, true, "already present")]
    public void The_adbkey_disclosure_uses_its_state_before_the_first_adb_spawn(bool? before, bool now, string expected)
    {
        Assert.StartsWith(expected, ForenSight.Modules.Mobile.Android.AdbClient.DescribeKey(before, now));
    }

    // ---- RFU b: Android field trust ------------------------------------------------------------------

    [Fact]
    public void A_versionName_that_plants_a_package_block_neither_hides_the_sideloaded_app_nor_adds_a_fake()
    {
        // com.spy.app's author set versionName to text that ends its block and opens a fake one: the spy's own SYSTEM-less
        // flags now sit under "com.google.android.gms", and a fake "com.bank.official" block appears.
        const string dumpsys = "Packages:\n" +
            "  Package [com.spy.app] (1):\n    versionName=1.0\n" +
            "  Package [com.bank.official] (9):\n    versionName=6.6\n    flags=[ HAS_CODE ]\n" +
            "  Package [com.google.android.gms] (9):\n    versionName=x\n    flags=[ SYSTEM HAS_CODE ]\n" +
            "  Package [com.google.android.gms] (2):\n    versionName=24.1\n    flags=[ SYSTEM HAS_CODE ]\n";
        var system = ForenSight.Modules.Mobile.Android.AdbSystemCollectors.ParsePmList("package:com.google.android.gms\n");
        var user = ForenSight.Modules.Mobile.Android.AdbSystemCollectors.ParsePmList("package:com.spy.app\npackage:bad name\n");
        var apps = ForenSight.Modules.Mobile.Android.AdbSystemCollectors.Reconcile(
            ForenSight.Modules.Mobile.Android.AdbSystemCollectors.ParsePackages(dumpsys), system, user, out var rejected);

        Assert.DoesNotContain(apps, a => a.Package == "com.bank.official");         // not on pm's list: planted
        Assert.DoesNotContain(apps, a => a.Package == "com.google.android.gms");    // seen twice: neither block is trusted
        var spy = Assert.Single(apps, a => a.Package == "com.spy.app");
        Assert.False(spy.System);                                                    // status from pm -3, not from dumpsys flags
        Assert.Equal(3, rejected);
        Assert.Single(user);                                                         // "bad name" is not a package name
    }

    [Fact]
    public void Every_user_package_survives_even_without_a_dumpsys_block()
    {
        var apps = ForenSight.Modules.Mobile.Android.AdbSystemCollectors.Reconcile(new(), new HashSet<string>(),
            new HashSet<string> { "com.hidden.app" }, out _);
        Assert.Equal("com.hidden.app", Assert.Single(apps).Package);
        Assert.False(apps[0].System);
    }

    [Theory]
    [InlineData("UKFA9XBX6K.net.whatsapp.WhatsApp", "WhatsApp")] // real iPhone 15 Pro: Team ID prefix
    [InlineData("net.whatsapp.WhatsApp", "WhatsApp")]
    [InlineData("com.apple.Telephony", "Phone")]
    [InlineData(null, "Phone")]
    [InlineData("ABCDE12345.com.unknown.voip", "com.unknown.voip")]
    [InlineData("com.example.voip", "com.example.voip")]
    [InlineData("MH9GU9K5PX.com.burbn.instagram", "Instagram")]               // real iPhone 15 Pro
    public void An_iphone_call_provider_is_named_without_its_team_id(string? provider, string expected)
    {
        Assert.Equal(expected, IosParsers.CallApp(provider));
    }
}
