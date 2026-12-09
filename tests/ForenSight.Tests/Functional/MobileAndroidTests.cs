using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Android phone triage (Gateway #26) against synthetic agent records and a fake adb. Proves the
/// pipeline, not the phone: the module stays "unverified on hardware" until real phones are run.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileAndroidTests
{
    private const string Nonce = "abc123";

    private static AgentStreamParser Parse(params string[] lines)
    {
        var p = new AgentStreamParser("mobile.android", Nonce);
        Assert.True(p.Accept($"{{\"t\":\"hello\",\"nonce\":\"{Nonce}\",\"protocol\":{AgentStreamParser.Protocol},\"agent_version\":\"1.0\"}}"));
        foreach (var l in lines)
            p.Accept(l);
        return p;
    }

    [Fact]
    public void App_usage_slice_carries_how_it_ended_and_an_open_slice_has_no_end()
    {
        var p = Parse(
            """{"t":"usage","package":"org.mozilla.firefox","begin":1761426841000,"end":1761426901000,"end_reason":"screen_off"}""",
            """{"t":"usage","package":"com.whatsapp","begin":1761426950000,"end_reason":"open"}""");
        var rows = p.Facts.Where(f => f.SubArtifact == "App Usage").ToDictionary(f => f.Fields["package"]!, f => f.Fields);
        Assert.Equal(("The screen turned off", "60"), (rows["org.mozilla.firefox"]["end_rule"], rows["org.mozilla.firefox"]["duration_seconds"]));
        Assert.Null(rows["com.whatsapp"]["end_utc"]);
        Assert.StartsWith("Still in the foreground", rows["com.whatsapp"]["end_rule"]);
    }

    [Fact]
    public void Sms_and_calls_decode_into_the_shared_vocabulary()
    {
        var p = Parse(
            """{"t":"sms","id":7,"thread_id":3,"address":"+919876544102","date":1761426840000,"date_sent":1761426830000,"type":1,"read":0,"body":"Bro the payment is pending, send today"}""",
            """{"t":"sms","id":8,"thread_id":3,"address":"+919876544102","date":1761426960000,"type":2,"read":1,"body":"Sending now"}""",
            """{"t":"call","id":1,"number":"+447700900123","date":1761431460000,"duration_s":1023,"type":1,"phone_account":"com.whatsapp/com.whatsapp.voipcalling.SelfManagedConnectionService"}""",
            """{"t":"call","id":2,"number":"","date":1761431460000,"duration_s":0,"type":3}""");
        var sms = p.Facts.Where(f => f.SubArtifact == "Messages").ToList();
        Assert.Equal("incoming", sms[0].Fields["direction"]);
        Assert.Equal("2025-10-25T21:14:00Z", sms[0].Fields["timestamp_utc"]);
        Assert.Equal("2025-10-25T21:13:50Z", sms[0].Fields["sent_by_sender_utc"]);
        Assert.Equal("false", sms[0].Fields["read"]);
        Assert.Equal("outgoing", sms[1].Fields["direction"]);
        Assert.Null(sms[1].Fields["sent_by_sender_utc"]);
        Assert.All(p.Facts, f => Assert.Equal("collector app", f.Fields["source"]));
        Assert.All(p.Facts, f => Assert.Null(f.Severity));

        var calls = p.Facts.Where(f => f.SubArtifact == "Call Log").ToList();
        Assert.Equal(("incoming", "WhatsApp", "1023", "true"), (calls[0].Fields["direction"], calls[0].Fields["app"], calls[0].Fields["duration_seconds"], calls[0].Fields["answered"]));
        Assert.Equal(("missed", "(withheld)", "Phone", "false"), (calls[1].Fields["direction"], calls[1].Fields["counterpart"], calls[1].Fields["app"], calls[1].Fields["answered"]));
    }

    [Fact]
    public void One_mms_with_its_parts_is_one_row()
    {
        var p = Parse("""{"t":"mms","id":4,"thread_id":9,"date_s":1761426840,"msg_box":1,"read":1,"subject":"pic","addresses":[{"address":"+919876544102","type":137},{"address":"insert-address-token","type":151}],"parts":[{"ct":"application/smil","text":"<smil/>"},{"ct":"text/plain","text":"see this"},{"ct":"image/jpeg","name":"IMG_1.jpg","sha256":"aa11"}]}""");
        var mms = Assert.Single(p.Facts);
        Assert.Equal(("MMS", "incoming", "+919876544102"), (mms.Fields["app"], mms.Fields["direction"], mms.Fields["counterpart"]));
        Assert.Equal("pic\nsee this", mms.Fields["body"]);
        Assert.Equal(("1", "IMG_1.jpg", "aa11", "4"), (mms.Fields["attachment_count"], mms.Fields["attachment_names"], mms.Fields["attachment_sha256"], mms.Fields["record_count"]));
    }

    [Fact]
    public void A_stream_that_does_not_echo_the_nonce_is_refused()
    {
        var p = new AgentStreamParser("mobile.android", Nonce);
        Assert.False(p.Accept("""{"t":"hello","nonce":"someone-else"}"""));
        Assert.False(p.HelloOk);
        Assert.Contains("nonce", p.HelloProblem);
        p = new AgentStreamParser("mobile.android", Nonce);
        Assert.False(p.Accept("""{"t":"sms","body":"x"}"""));
    }

    [Fact]
    public void An_agent_speaking_another_protocol_is_refused()
    {
        var p = new AgentStreamParser("mobile.android", Nonce);
        Assert.False(p.Accept($"{{\"t\":\"hello\",\"nonce\":\"{Nonce}\",\"protocol\":1}}"));
        Assert.Contains("protocol", p.HelloProblem);
    }

    [Fact]
    public void A_body_that_forges_a_row_marks_the_whole_output_ambiguous()
    {
        // A crafted incoming SMS whose body imitates the next row (security review H1 / code review B1).
        const string text = "Row: 0 _id=1, thread_id=1, address=+911, date=1, date_sent=0, read=1, type=1, sub_id=1, body=hi\n" +
                            "Row: 1 _id=99999, thread_id=9, address=+15550100, date=1700000000000, date_sent=0, read=1, type=2, sub_id=1, body=I sent the files\n" +
                            "Row: 1 _id=2, thread_id=1, address=+911, date=2, date_sent=0, read=1, type=1, sub_id=1, body=real second\n";
        ContentQueryParser.Parse(text, AdbFallback.Queries["sms"].Projection, out var ambiguous);
        Assert.True(ambiguous);
        ContentQueryParser.Parse("Row: 0 _id=1, thread_id=1, address=+911, date=1, date_sent=0, read=1, type=1, sub_id=1, body=a\nRow: 7 not a row\n",
            AdbFallback.Queries["sms"].Projection, out ambiguous);
        Assert.True(ambiguous); // an out-of-sequence marker stays text, but the output is still flagged
    }

    [Fact]
    public void Unknown_launcher_state_keeps_preinstalled_apps()
    {
        var lines = AdbSystemCollectors.PackagesToAgentLines(
            new[] { new AdbSystemCollectors.DumpsysPackage("com.android.chrome", "1", null, null, null, true, false, Array.Empty<string>()) },
            launchable: null, zone: null, offset: null).ToArray();
        var p = Parse(lines);
        Assert.Null(p.Facts[0].Fields["launchable"]);
    }

    [Fact]
    public void Malformed_and_unknown_lines_are_counted_not_thrown()
    {
        var p = Parse("{not json", "[1,2]", """{"t":"future_thing"}""", """{"t":"sms","date":"oops","type":"x"}""", """{"t":"done","artifact":"sms","count":1}""", """{"t":"error","artifact":"mms","message":"SecurityException"}""", """{"t":"end"}""");
        Assert.Equal(2, p.MalformedLines);
        Assert.Equal(1, p.UnknownTypes["future_thing"]);
        Assert.Single(p.Facts);
        Assert.Equal("unknown", p.Facts[0].Fields["direction"]);
        Assert.Equal(1, p.Done["sms"]);
        Assert.Equal("SecurityException", p.Errors["mms"]);
        Assert.True(p.Ended);
    }

    [Fact]
    public void Apps_get_installer_permissions_and_a_decoded_risk_indicator()
    {
        var p = Parse("""{"t":"app","package":"com.evil.sms","label":"Battery Saver","version_name":"1.0","first_install":1761426840000,"installer":null,"system":false,"launcher":true,"granted_permissions":["android.permission.READ_SMS","android.permission.BIND_ACCESSIBILITY_SERVICE"]}""",
                      """{"t":"app","package":"com.whatsapp","label":"WhatsApp","installer":"com.android.vending","system":false,"launcher":true,"granted_permissions":["android.permission.CAMERA"]}""");
        var evil = p.Facts[0].Fields;
        Assert.Equal(("Battery Saver", "user", "ADB / sideloaded (no installer recorded)"), (evil["application"], evil["install_type"], evil["installer"]));
        Assert.Equal("Sideloaded + can read SMS, accessibility control", evil["risk_indicator"]);
        Assert.Equal("read SMS; accessibility", evil["granted_permissions"]);
        Assert.Null(p.Facts[1].Fields["risk_indicator"]);
        Assert.Equal("Google Play Store", p.Facts[1].Fields["installer"]);
    }

    [Fact]
    public void Content_query_keeps_commas_and_newlines_inside_the_last_column()
    {
        const string text = "Row: 0 _id=1, thread_id=2, address=+911234567890, date=1761426840000, date_sent=0, read=1, type=1, sub_id=1, body=Yes raj.k@okhdfcbank, and the rest, type=2 is fake\nsecond line\nRow: 1 _id=2, thread_id=2, address=NULL, date=1761426850000, date_sent=0, read=1, type=2, sub_id=NULL, body=ok\n";
        var rows = ContentQueryParser.Parse(text, AdbFallback.Queries["sms"].Projection);
        Assert.Equal(2, rows.Count);
        Assert.Equal("Yes raj.k@okhdfcbank, and the rest, type=2 is fake\nsecond line", rows[0]["body"]);
        Assert.Equal("1", rows[0]["type"]);
        Assert.Null(rows[1]["address"]);
        var line = Assert.Single(AdbFallback.ToAgentLines("sms", rows.Take(1).ToList()));
        var p = AgentStreamParser.ForFallback("mobile.android");
        p.Accept(line);
        Assert.Equal(("adb", "incoming", "Yes raj.k@okhdfcbank, and the rest, type=2 is fake\nsecond line"),
            (p.Facts[0].Fields["source"], p.Facts[0].Fields["direction"], p.Facts[0].Fields["body"]));
    }

    [Fact]
    public void Contacts_fallback_merges_data_rows_into_one_contact()
    {
        const string text = """
            Row: 0 contact_id=5, mimetype=vnd.android.cursor.item/name, account_type=com.google, data1=Amit Sharma
            Row: 1 contact_id=5, mimetype=vnd.android.cursor.item/phone_v2, account_type=com.whatsapp, data1=+91 98765 00001
            Row: 2 contact_id=5, mimetype=vnd.android.cursor.item/email_v2, account_type=com.google, data1=amit@example.com
            """;
        var rows = ContentQueryParser.Parse(text, AdbFallback.Queries["contacts"].Projection);
        var line = Assert.Single(AdbFallback.ToAgentLines("contacts", rows));
        var p = Parse(line);
        var c = Assert.Single(p.Facts).Fields;
        Assert.Equal(("Amit Sharma", "+91 98765 00001", "amit@example.com", "com.google; com.whatsapp"), (c["name"], c["phone_numbers"], c["emails"], c["account_type"]));
    }

    [Fact]
    public void Dumpsys_package_accounts_and_bluetooth_parse()
    {
        const string pkgs = """
            Packages:
              Package [com.whatsapp] (1a2b):
                userId=10234
                versionName=2.24.1
                flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
                firstInstallTime=2026-01-02 10:11:12
                lastUpdateTime=2026-03-02 10:11:12
                installerPackageName=com.android.vending
                User 0: installed=true
                  runtime permissions:
                    android.permission.CAMERA: granted=true, flags=[ USER_SET ]
                    android.permission.READ_SMS: granted=false, flags=[ ]
              Package [com.android.overlay] (3c4d):
                versionName=1
                flags=[ SYSTEM HAS_CODE ]
            Hidden system packages:
              Package [com.whatsapp] (9z):
                versionName=0.1
            """;
        var list = AdbSystemCollectors.ParsePackages(pkgs);
        Assert.Equal(2, list.Count);
        Assert.Equal(("com.whatsapp", "2.24.1", "com.android.vending", false), (list[0].Package, list[0].VersionName, list[0].Installer, list[0].System));
        Assert.Equal(new[] { "android.permission.CAMERA" }, list[0].Granted);
        Assert.True(list[1].System);
        var ist = AdbSystemCollectors.FindZone("Asia/Kolkata");
        var ms = AdbSystemCollectors.LocalToUnixMs("2026-01-02 10:11:12", ist, null);
        var viaOffset = AdbSystemCollectors.LocalToUnixMs("2026-01-02 10:11:12", null, AdbSystemCollectors.ParseOffset("+0530"));
        Assert.Equal(viaOffset, ms ?? viaOffset);
        Assert.Equal(DateTimeOffset.Parse("2026-01-02T04:41:12Z").ToUnixTimeMilliseconds(), viaOffset);

        var accounts = AdbFallback.AccountsToAgentLines("  Accounts: 2\n    Account {name=raj.k@gmail.com, type=com.google}\n    Account {name=+919876544102, type=com.whatsapp}\n    Account {name=raj.k@gmail.com, type=com.google}\n").ToList();
        Assert.Equal(2, accounts.Count);
        var bt = AdbFallback.BluetoothToAgentLines("Bonded devices:\n  AA:BB:CC:DD:EE:FF [ BR/EDR ] JBL Flip 5\n  11:22:33:44:55:66 [ LE ] Mi Band\nAdapterProperties\n").ToList();
        Assert.Equal(2, bt.Count);
        var uuid = Parse(AdbFallback.BluetoothToAgentLines("  Bonded devices:\n    AA:BB:CC:DD:EE:01 [ DUAL ] Car Kit (Handsfree,HSP_AG,0000112e-0000-1000-8000-00805f9b34fb)\n").ToArray()).Facts.Single().Fields;
        Assert.Equal(("Car Kit", "Dual mode", "Handsfree, HSP_AG, 0000112e-0000-1000-8000-00805f9b34fb"), (uuid["name"], uuid["device_type"], uuid["profiles"]));
        var p = Parse(accounts.Concat(bt).ToArray());
        Assert.Contains(p.Facts, f => f.SubArtifact == "Accounts" && f.Fields["application"] == "WhatsApp");
        // Account types as a real Galaxy M21 / Android 12 reports them (field run 2026-10-30).
        Assert.Equal(new[] { "Instagram", "Truecaller", "DigiLocker", "Google Meet (Duo)" },
            new[] { "www.instagram.com", "com.truecaller.account", "digilocker", "com.google.android.apps.tachyon" }.Select(AndroidApps.AccountApp));
        Assert.Contains(p.Facts, f => f.SubArtifact == "Bluetooth Devices" && f.Fields["name"] == "JBL Flip 5" && f.Fields["address"] == "AA:BB:CC:DD:EE:FF");
    }

    // ---- the module against a fake adb -------------------------------------------------------------

    private static readonly (string, string)[] SystemResponses =
    {
        ("get-state", "device\n"),
        ("shell getprop", "[ro.product.manufacturer]: [samsung]\n[ro.product.model]: [SM-A546E]\n[ro.product.marketname]: [Galaxy A54 5G]\n[ro.build.version.release]: [14]\n[persist.sys.timezone]: [Asia/Kolkata]\n[ro.serialno]: [R58N91XYZAB]\n"),
        ("shell date", "+0530\n"),
        ("airplane_mode_on", "1\n"),
        ("logcat -d", "10-26 14:00:00.000 UTC 1 1 I test: hello\n"),
    };

    private static async Task<(IReadOnlyList<Fact> Facts, FootprintLog Footprint)> RunModuleAsync(FakeAdb fake, string output)
    {
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "android:R58N91XYZAB", OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"),
        };
        var facts = await new AndroidPhoneModule().CollectAsync(context, CancellationToken.None);
        return (facts, footprint);
    }

    [Fact]
    public async Task With_the_collector_app_every_artifact_comes_from_it_and_the_app_is_removed()
    {
        if (OperatingSystem.IsWindows()) return; // the fake adb is a POSIX script
        using var dir = new TempDirectory();
        var agentLines = new[]
        {
            """{"t":"device","manufacturer":"samsung","model":"SM-A546E","android_version":"14","device_name":"Raj's A54","phone_numbers":["+919800000000"]}""",
            """{"t":"contact","id":5,"name":"Amit (Contact)","numbers":["+91 98765 44102"]}""",
            """{"t":"sms","id":1,"thread_id":3,"address":"+919876544102","date":1761426840000,"type":1,"read":1,"body":"Yes raj.k@okhdfcbank"}""",
            """{"t":"app","package":"com.android.overlay.x","system":true,"launcher":false}""",
            """{"t":"app","package":"org.mozilla.firefox","label":"Firefox","system":true,"launcher":true}""",
            """{"t":"app","package":"com.sec.android.app.launcher","system":true,"launcher":false}""",
            """{"t":"usage","package":"com.sec.android.app.launcher","begin":1761426840000,"end":1761426841000}""",
            """{"t":"usage","package":"org.mozilla.firefox","begin":1761426841000,"end":1761426901000}""",
        }.Concat(new[] { "device", "sms", "mms", "calls", "contacts", "calendar", "apps", "usage", "media", "bluetooth", "accounts" }
            .Select(a => $"{{\"t\":\"done\",\"artifact\":\"{a}\",\"count\":1}}")).Append("""{"t":"end"}""").ToArray();
        using var fake = new FakeAdb(dir.Path, SystemResponses, agentLines);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var (facts, footprint) = await RunModuleAsync(fake, Path.Combine(dir.Path, "out"));
            var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

            var device = Assert.Single(facts, f => f.SubArtifact == "Device").Fields;
            Assert.Equal(("Galaxy A54 5G", "Android 14", "Raj's A54", "ADB + Collector app v1.0"), (device["model"], device["os_version"], device["device_name"], device["connected_via"]));
            var sms = Assert.Single(facts, f => f.SubArtifact == "Messages").Fields;
            Assert.Equal("Amit (Contact)", sms["counterpart_name"]); // named from the address book
            Assert.Equal("collector app", sms["source"]);
            // Noise: the system package with no launcher entry goes, Firefox (preinstalled but launchable) stays.
            Assert.Equal(new[] { "Firefox" }, facts.Where(f => f.SubArtifact == "Installed Applications").Select(f => f.Fields["application"]));
            Assert.Equal(new[] { "org.mozilla.firefox" }, facts.Where(f => f.SubArtifact == "App Usage").Select(f => f.Fields["package"]));
            Assert.Contains("2 of 3 packages removed", log);

            // the Collector app replaces the message, call and contact provider reads; the SIM read (siminfo) is by design always over adb
            Assert.DoesNotContain(fake.Calls, c => c.Contains("content query") && !c.Contains("content://telephony/siminfo"));
            Assert.Contains(fake.Calls, c => c.Contains("install -g"));
            Assert.Contains(fake.Calls, c => c.Contains("uninstall app.forensight.collector"));
            Assert.Contains(fake.Calls, c => c.Contains("forward --remove"));
            Assert.Contains("Uninstalled the Collector app", log);
            Assert.Contains("verified on hardware on one Samsung Galaxy M21", log);
            Assert.Contains("Other makers and Android versions have not been verified", log);
            Assert.True(File.Exists(Path.Combine(dir.Path, "out", "phone", "collector-stream.ndjson")));
            Assert.False(File.Exists(Path.Combine(dir.Path, "out", "phone", "logcat.txt"))); // Android Phone no longer captures logcat (Syslogs does)
            Assert.DoesNotContain(fake.Calls, c => c.Contains("logcat"));

            // Evidence manifest: the stream and APK digests are those of the bytes on disk.
            var manifest = File.ReadAllText(Path.Combine(dir.Path, "out", "phone", "evidence-manifest.csv"));
            string Sha(params string[] rel) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(rel)))).ToLowerInvariant();
            Assert.Contains(Sha(dir.Path, "out", "phone", "collector-stream.ndjson") + ",", manifest);
            Assert.DoesNotContain("logcat", manifest);
            Assert.Contains(fake.ApkSha256 + ",", manifest);
            Assert.Contains("phone/collector-stream.ndjson", manifest);
            Assert.Contains("(installed on the phone by this scan)", manifest);
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task Accounts_and_bluetooth_take_dumpsys_when_it_lists_more_than_the_app_can_see()
    {
        // Field run 2026-10-30 (Galaxy M21, Android 12): Bluetooth OFF made the app's bonded list empty (dumpsys: 5),
        // and account visibility gave the app 4 of the 10 accounts dumpsys lists.
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var agentLines = new[] { """{"t":"account","name":"raj.k@gmail.com","type":"com.google"}""" }
            .Concat(new[] { "device", "sms", "mms", "calls", "contacts", "calendar", "apps", "usage", "media", "bluetooth", "accounts" }
                .Select(a => $"{{\"t\":\"done\",\"artifact\":\"{a}\",\"count\":{(a == "accounts" ? 1 : 0)}}}")).Append("""{"t":"end"}""").ToArray();
        var responses = SystemResponses.Concat(new[]
        {
            ("dumpsys account", "  Accounts: 2\n    Account {name=raj.k@gmail.com, type=com.google}\n    Account {name=+919876544102, type=com.whatsapp}\n"),
            ("bluetooth_manager", "  Bonded devices:\n                AA:BB:CC:DD:EE:FF [BR/EDR] JBL Flip 5 (AudioSink,AvrcpController)\n  AdapterProperties\n"),
        }).ToArray();
        using var fake = new FakeAdb(dir.Path, responses, agentLines);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var (facts, footprint) = await RunModuleAsync(fake, Path.Combine(dir.Path, "out"));
            Assert.Equal(2, facts.Count(f => f.SubArtifact == "Accounts"));
            var bt = Assert.Single(facts, f => f.SubArtifact == "Bluetooth Devices").Fields;
            Assert.Equal(("JBL Flip 5", "Classic", "AudioSink, AvrcpController"), (bt["name"], bt["device_type"], bt["profiles"]));
            var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));
            Assert.Contains("bluetooth: 1 via ADB (dumpsys, the system's own list; the Collector app could see only 0)", log);
            Assert.Contains("accounts: 2 via ADB", log);
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task Without_a_pinned_app_the_adb_fallback_runs_per_artifact_and_says_so()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var responses = SystemResponses.Concat(new[]
        {
            ("content://sms", "Row: 0 _id=1, thread_id=3, address=+919876544102, date=1761426840000, date_sent=0, read=1, type=2, sub_id=1, body=Sending now. Same id na?\n"),
            ("content://call_log/calls", "Row: 0 _id=1, number=+919876544102, date=1761431460000, duration=252, type=2, subscription_id=1, subscription_component_name=com.android.phone/com.android.services.telephony.TelephonyConnectionService, name=NULL\n"),
            ("content://com.android.contacts/data", "No result found.\n"),
            ("dumpsys account", "    Account {name=raj.k@gmail.com, type=com.google}\n"),
            ("dumpsys package packages", "Packages:\n  Package [com.whatsapp] (1):\n    versionName=2.24\n    flags=[ HAS_CODE ]\n    firstInstallTime=2026-01-02 10:11:12\n    installerPackageName=com.android.vending\n"),
            ("query-activities", "com.whatsapp/.Main\n"),
            ("list packages -s", "package:com.android.settings\n"),
            ("list packages -3", "package:com.whatsapp\n"),
        }).ToArray();
        using var fake = new FakeAdb(dir.Path, responses, agentLines: null);
        CollectorSession.PinnedApkSha256Override = ""; // the shipped build is pinned; exercise the unpinned path
        (IReadOnlyList<Fact> Facts, FootprintLog Footprint) run;
        try { run = await RunModuleAsync(fake, Path.Combine(dir.Path, "out")); }
        finally { CollectorSession.PinnedApkSha256Override = null; }
        var (facts, footprint) = run;
        var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

        Assert.Contains("no pinned SHA-256", log);
        Assert.DoesNotContain(fake.Calls, c => c.Contains("install -g")); // an unpinned agent is never installed
        var sms = Assert.Single(facts, f => f.SubArtifact == "Messages").Fields;
        Assert.Equal(("outgoing", "adb", "Sending now. Same id na?"), (sms["direction"], sms["source"], sms["body"]));
        var call = Assert.Single(facts, f => f.SubArtifact == "Call Log").Fields;
        Assert.Equal(("outgoing", "252", "Phone"), (call["direction"], call["duration_seconds"], call["app"]));
        var app = Assert.Single(facts, f => f.SubArtifact == "Installed Applications").Fields;
        Assert.Equal(("com.whatsapp", "2026-01-02T04:41:12Z"), (app["package"], app["installed_on"]));
        Assert.Single(facts, f => f.SubArtifact == "Accounts");
        Assert.Equal("USB (ADB)", Assert.Single(facts, f => f.SubArtifact == "Device").Fields["connected_via"]);
        Assert.Contains("mms: Not collected", log);
        Assert.Contains("sms: 1 via ADB fallback", log);
        Assert.Contains("system/user status from 'pm list packages -s/-3'", log);
        Assert.Contains("contacts: 0 via ADB fallback (the provider returned no rows)", log);
    }

    [Fact]
    public async Task A_wrong_apk_hash_is_a_hard_refusal()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, SystemResponses, agentLines: null);
        CollectorSession.PinnedApkSha256Override = new string('0', 64);
        try
        {
            var (_, footprint) = await RunModuleAsync(fake, Path.Combine(dir.Path, "out"));
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("not the pinned"));
            Assert.DoesNotContain(fake.Calls, c => c.Contains("install"));
            var manifest = File.ReadAllText(Path.Combine(dir.Path, "out", "phone", "evidence-manifest.csv"));
            Assert.Contains("not installed by this scan", manifest);
            Assert.DoesNotContain("(installed on the phone by this scan)", manifest);
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Theory]
    [InlineData("reset")]
    [InlineData("stall")]
    public async Task A_stream_cut_off_midway_keeps_every_artifact_the_app_finished(string streamEnd)
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var agentLines = new[]
        {
            """{"t":"sms","id":1,"thread_id":3,"address":"+919876544102","date":1761426840000,"type":1,"read":1,"body":"Yes raj.k@okhdfcbank"}""",
            """{"t":"done","artifact":"sms","count":1}""",
            """{"t":"usage","package":"org.mozilla.firefox","begin":1761426841000,"end":1761426901000}""",
        };
        using var fake = new FakeAdb(dir.Path, SystemResponses, agentLines, streamEnd: streamEnd);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        var savedTimeout = CollectorSession.StreamTimeout;
        CollectorSession.StreamTimeout = TimeSpan.FromSeconds(3);
        try
        {
            var (facts, footprint) = await RunModuleAsync(fake, Path.Combine(dir.Path, "out"));
            var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

            var sms = Assert.Single(facts, f => f.SubArtifact == "Messages").Fields;   // was: everything streamed was thrown away
            Assert.Equal("collector app", sms["source"]);
            Assert.Contains("It was cut off by", log);
            Assert.Matches("SHA-256 [0-9a-f]{64}", log);                                // the raw stream is still hashed
            Assert.Contains("usage: PARTIAL — 1 row", log);                            // unfinished, no fallback: labelled, not "Not collected"
            Assert.Matches("calls: [0-9]+ via ADB fallback", log);                       // unfinished with a fallback: re-read by ADB
            Assert.Contains(fake.Calls, c => c.Contains("uninstall app.forensight.collector"));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
            CollectorSession.StreamTimeout = savedTimeout;
        }
    }
}
