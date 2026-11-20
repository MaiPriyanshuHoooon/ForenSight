using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Regression tests for the phone-safety review findings (docs/mobile/HANDOFF.md, blocking 1–8):
/// what ForenSight may and may not leave behind on a phone and on the examiner's computer.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileSafetyTests
{
    private const string Serial = "R58N91XYZAB";

    private static readonly (string, string)[] Ready =
    {
        ("get-state", "device\n"),
        ("airplane_mode_on", "1\n"),
    };

    private static CollectionContext Context(FakeAdb fake, string output, FootprintLog footprint) => new()
    {
        TargetPath = "android:" + Serial, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
        SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.AndroidDevice, Serial),
    };

    private static string Log(FootprintLog footprint) => string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

    [Fact]
    public async Task A_collector_package_already_on_the_phone_is_never_replaced_or_removed()
    {
        if (OperatingSystem.IsWindows()) return; // the fake adb is a POSIX script
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: new[] { """{"t":"end"}""" }, preinstalled: true);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);

            Assert.Contains(fake.Calls, c => c.Contains("pm path app.forensight.collector"));
            Assert.DoesNotContain(fake.Calls, c => c.Contains(" install "));
            Assert.DoesNotContain(fake.Calls, c => c.Contains("uninstall"));
            Assert.DoesNotContain(fake.Calls, c => c.Contains("force-stop"));
            Assert.True(fake.CollectorInstalled); // someone else's copy is left exactly as it was
            Assert.Contains("already installed", Log(footprint));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task An_install_cancelled_midway_is_probed_and_removed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: null, installHangs: true);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            var context = Context(fake, Path.Combine(dir.Path, "out"), footprint);
            var adb = AdbClient.Create(fake.Sidecar, Serial, footprint, "mobile.android")!;
            using var cts = new CancellationTokenSource();
            var run = new CollectorSession(adb, context, "mobile.android").RunAsync(Path.Combine(dir.Path, "out", "phone"), cts.Token);
            for (var i = 0; i < 200 && !fake.CollectorInstalled; i++)
                await Task.Delay(50);
            Assert.True(fake.CollectorInstalled); // the install reached the phone but has not returned
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);

            Assert.Contains(fake.Calls, c => c.Contains("uninstall app.forensight.collector"));
            Assert.False(fake.CollectorInstalled);
            Assert.Contains("Uninstalled the Collector app", Log(footprint));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task An_ios_encryption_on_that_is_cancelled_still_turns_encryption_off()
    {
        if (OperatingSystem.IsWindows()) return;
        const string udid = "00008110-001A2B3C4D5E";
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, udid, encryptionOnHangs: true);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, udid),
        };
        using var cts = new CancellationTokenSource();
        var run = new IosPhoneModule().CollectAsync(context, cts.Token);
        for (var i = 0; i < 200 && !File.Exists(fake.PasswordSetFile); i++)
            await Task.Delay(50);
        Assert.True(File.Exists(fake.PasswordSetFile)); // the phone has the password; the call has not returned
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);

        Assert.Contains(fake.Calls, c => c.Contains("encryption off"));
        Assert.Contains("turned off again", Log(footprint));
    }

    [Fact]
    public async Task Every_adb_spawn_has_mdns_off_and_the_server_is_stopped_at_the_end()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: null);
        var footprint = new FootprintLog();
        await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);

        Assert.NotEmpty(fake.Environments);
        Assert.All(fake.Environments, e => Assert.Equal("ADB_MDNS=0 ADB_MDNS_AUTO_CONNECT=0", e));
        Assert.Equal("kill-server", fake.Calls[^1]);
        var log = Log(footprint);
        Assert.Contains("127.0.0.1:5037", log);
        Assert.Contains("adbkey", log);
        Assert.Contains("stopped with 'adb kill-server'", log);
        Assert.Contains("any program or user signed in to this computer can connect to 127.0.0.1:5037", log);
    }

    [Fact]
    public void The_collector_app_bounds_how_long_a_connection_may_stay_silent_before_its_secret()
    {
        // Source tripwire: the Kotlin is not compiled in CI. Without the timeout, one silent connection to the forward
        // holds the app's only listener until the host's own stream timeout (30 min).
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        var kt = File.ReadAllText(Path.Combine(dir!.FullName, "android-collector/app/src/main/java/app/forensight/collector/CollectorActivity.kt"));
        var check = kt[kt.IndexOf("private fun checkSecret", StringComparison.Ordinal)..];
        Assert.True(check.IndexOf("socket.soTimeout = SECRET_TIMEOUT_MS", StringComparison.Ordinal) is var set and >= 0
                    && set < check.IndexOf("input.read()", StringComparison.Ordinal), "the read timeout must be set before the first read");
        Assert.Matches(@"SECRET_TIMEOUT_MS = [1-9]_?\d{3}\b", kt);
        Assert.Contains("catch (_: java.io.IOException)", kt);
    }

    [Fact]
    public void The_pinned_apk_hash_matches_the_medium_apk_and_the_manifest_asks_for_no_network()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        Assert.Matches("^[0-9a-f]{64}$", CollectorSession.PinnedApkSha256);
        // The APK is gitignored (sidecar/mobile/), so the hash check runs only where it has been built.
        var apk = Path.Combine(dir!.FullName, "sidecar", "mobile", CollectorSession.ApkFileName);
        if (File.Exists(apk))
            Assert.Equal(CollectorSession.PinnedApkSha256,
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(apk))).ToLowerInvariant());
        var manifest = File.ReadAllText(Path.Combine(dir.FullName, "android-collector/app/src/main/AndroidManifest.xml"));
        Assert.DoesNotContain("android.permission.INTERNET\"", manifest);
        // "--" inside an XML comment is invalid and failed the first real build.
        Assert.All(System.Text.RegularExpressions.Regex.Matches(manifest, "<!--(.*?)-->", System.Text.RegularExpressions.RegexOptions.Singleline),
            m => Assert.DoesNotContain("--", m.Groups[1].Value));
    }

    [Fact]
    public async Task Discovery_records_the_host_footprint_and_stops_the_adb_server()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: null, withApk: false);
        var footprint = new FootprintLog();
        var result = await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(fake.Sidecar, footprint, CancellationToken.None);
        Assert.Single(result.Devices);
        Assert.Contains(fake.Calls, c => c == "kill-server");
        Assert.Contains("127.0.0.1:5037", Log(footprint));
    }

    [Fact]
    public async Task A_phone_on_network_adb_is_refused_by_discovery_and_by_the_module()
    {
        if (OperatingSystem.IsWindows()) return;
        const string wifi = "192.168.1.20:5555";
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: null, serial: wifi, devicesProps: "product:a54x model:SM_A546E device:a54x transport_id:2");

        var found = Assert.Single((await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(fake.Sidecar, new FootprintLog(), CancellationToken.None)).Devices);
        Assert.False(found.Ready);
        Assert.Equal("Network (ADB over TCP)", found.ConnectedVia);
        Assert.DoesNotContain(fake.Calls, c => c.Contains("getprop")); // not even identity is read over the network

        var footprint = new FootprintLog();
        var context = Context(fake, Path.Combine(dir.Path, "out"), footprint) with { Device = new DeviceTarget(TargetKind.AndroidDevice, wifi) };
        var facts = await new AndroidPhoneModule().CollectAsync(context, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains("USB cable only", Log(footprint));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("getprop") || c.Contains("install") || c.Contains("content query"));
    }

    [Theory]
    [InlineData("R58N91XYZAB", "usb:1-1 model:x", false, "Usb")]
    [InlineData("R58N91XYZAB", "model:x transport_id:1", true, "Usb")]      // Windows adb never prints usb:
    [InlineData("R58N91XYZAB", "model:x transport_id:1", false, "Network")] // elsewhere, no usb: means no cable
    [InlineData("10.0.0.5:5555", "model:x", true, "Network")]
    [InlineData("adb-R58N91XYZAB-AbCd._adb-tls-connect._tcp", "model:x", true, "Network")]
    [InlineData("emulator-5554", "model:x", true, "Network")]
    public void Adb_transport_is_usb_only_when_the_cable_is_evident(string serial, string props, bool windows, string expected)
    {
        var line = Assert.Single(AdbText.ParseDevices($"List of devices attached\n{serial} device {props}\n"));
        Assert.Equal(expected, AdbText.Transport(line, windows).ToString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Iphone_discovery_checks_trust_without_ever_starting_a_lockdown_session_on_an_untrusted_phone(bool trusted)
    {
        if (OperatingSystem.IsWindows()) return;
        const string udid = "00008110-001A2B3C4D5E";
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, udid, trusted: trusted);

        var phone = Assert.Single((await ForenSight.Modules.Mobile.DeviceDiscovery.ListAsync(fake.Sidecar, new FootprintLog(), CancellationToken.None)).Devices);

        Assert.Contains(fake.Calls, c => c == $"idevicepair -u {udid} validate");
        Assert.Equal("iPhone 13", phone.Model); // named either way
        if (trusted)
            Assert.True(phone.Ready);
        else
        {
            Assert.False(phone.Ready);
            Assert.Equal("Not trusted by this computer", phone.State);
            // Only the session-less query may reach an untrusted phone: plain ideviceinfo would pop "Trust".
            Assert.All(fake.Calls.Where(c => c.StartsWith("ideviceinfo", StringComparison.Ordinal)), c => Assert.EndsWith(" -s", c));
        }
    }

    [Theory]
    [InlineData("ERROR: Could not connect to lockdownd on device 00008110-17AB0019: Invalid HostID (-21)", "Not trusted by this computer")]
    [InlineData("ERROR: Could not connect to lockdownd: Password protected (-17)", "Locked")]
    [InlineData("ERROR: Could not connect to lockdownd: Pairing dialog response pending (-19)", "Waiting for \"Trust\"")]
    [InlineData("No device found with udid 00008110-0019-0018-0017.", "Not reachable")]
    public void Lockdown_errors_match_codes_only_in_parentheses(string stderr, string state)
    {
        Assert.Equal(state, ForenSight.Modules.Mobile.Ios.IdeviceText.DescribeLockdownError(stderr).State);
    }

    [Fact]
    public async Task The_stream_needs_the_hosts_secret_is_saved_byte_exact_and_caps_line_length()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var agentLines = new[]
        {
            """{"t":"account","name":"raj.k@gmail.com","type":"com.google"}""" + "\r",          // raw CRLF must survive into the saved stream
            "{\"t\":\"sms\",\"id\":1,\"body\":\"" + new string('x', CollectorSession.MaxLineBytes) + "\"}", // longer than the host reads
            """{"t":"account","name":"+919876544102","type":"com.whatsapp"}""",
            """{"t":"done","artifact":"accounts","count":2}""",
            """{"t":"end"}""",
        };
        using var fake = new FakeAdb(dir.Path, Ready, agentLines);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            var output = Path.Combine(dir.Path, "out");
            var facts = await new AndroidPhoneModule().CollectAsync(Context(fake, output, footprint), CancellationToken.None);
            var log = Log(footprint);

            // The secret crossed only the forwarded connection; 'am start' carried its hash.
            Assert.True(fake.SecretMatched);
            var amStart = Assert.Single(fake.Calls, c => c.Contains("am start"));
            Assert.Contains("--es auth ", amStart);
            Assert.DoesNotContain(fake.ReceivedSecret!, amStart);
            Assert.DoesNotContain(fake.ReceivedSecret!, log);

            Assert.Equal(2, facts.Count(f => f.SubArtifact == "Accounts")); // the line after the oversized one still parses
            Assert.Contains("longer than 16 MiB were not parsed", log);

            var saved = File.ReadAllBytes(Path.Combine(output, "phone", "collector-stream.ndjson"));
            Assert.Contains("com.google\"}\r\n", System.Text.Encoding.UTF8.GetString(saved));
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(saved)).ToLowerInvariant();
            Assert.Contains($"SHA-256 {hash}", log);
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task A_refused_usage_stats_grant_is_disclosed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, Ready, agentLines: new[] { """{"t":"end"}""" }, failing: new[] { "appops set" });
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
            Assert.Contains("usage-stats app-op could not be granted", Log(footprint));
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task A_backup_that_times_out_keeps_identity_apps_and_crash_reports_and_turns_encryption_off()
    {
        if (OperatingSystem.IsWindows()) return;
        const string udid = "00008110-001A2B3C4D5E";
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, udid, backupHangs: true);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, udid),
        };
        IosPhoneModule.BackupTimeout = TimeSpan.FromSeconds(2);
        try
        {
            var facts = await new IosPhoneModule().CollectAsync(context, CancellationToken.None);
            Assert.Single(facts, f => f.SubArtifact == "Device");
            Assert.Single(facts, f => f.SubArtifact == "Installed Applications");
            Assert.Single(facts, f => f.SubArtifact == "Crash Logs");
            var log = Log(footprint);
            Assert.Contains("backup step failed — TimeoutException", log);
            Assert.Contains("turned off again", log);
        }
        finally
        {
            IosPhoneModule.BackupTimeout = TimeSpan.FromHours(4);
        }
    }

    [Fact]
    public async Task An_android_identity_step_that_fails_does_not_lose_the_scan()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var responses = Ready.Concat(new[] { ("dumpsys account", "    Account {name=raj.k@gmail.com, type=com.google}\n") }).ToArray();
        using var fake = new FakeAdb(dir.Path, responses, agentLines: null, failing: new[] { "shell getprop" });
        var footprint = new FootprintLog();
        var facts = await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
        Assert.Single(facts, f => f.SubArtifact == "Device");
        Assert.Single(facts, f => f.SubArtifact == "Accounts"); // the fallback still ran
    }

    [Fact]
    public async Task The_collector_apps_own_rows_are_removed_and_its_writes_are_disclosed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var agentLines = new[]
        {
            """{"t":"app","package":"app.forensight.collector","label":"ForenSight Collector","installer":"com.android.shell","system":false,"launcher":true}""",
            """{"t":"app","package":"com.whatsapp","label":"WhatsApp","installer":"com.android.vending","system":false,"launcher":true}""",
            """{"t":"usage","package":"app.forensight.collector","begin":1761426840000,"end":1761426841000}""",
            """{"t":"done","artifact":"apps","count":2}""",
            """{"t":"end"}""",
        };
        using var fake = new FakeAdb(dir.Path, Ready, agentLines);
        CollectorSession.PinnedApkSha256Override = fake.ApkSha256;
        try
        {
            var footprint = new FootprintLog();
            var facts = await new AndroidPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
            Assert.Equal(new[] { "com.whatsapp" }, facts.Where(f => f.SubArtifact == "Installed Applications").Select(f => f.Fields["package"]));
            Assert.DoesNotContain(facts, f => f.SubArtifact == "App Usage");
            var log = Log(footprint);
            Assert.Contains("2 row(s) about ForenSight's own Collector app", log);
            Assert.Contains("installing it writes to the phone", log);
            Assert.DoesNotContain("ForenSight writes nothing to the phone", log);
        }
        finally
        {
            CollectorSession.PinnedApkSha256Override = null;
        }
    }

    [Fact]
    public async Task The_temporary_password_file_is_private_and_argv_exposure_is_disclosed()
    {
        if (OperatingSystem.IsWindows()) return;
        const string udid = "00008110-001A2B3C4D5E";
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, udid);
        var footprint = new FootprintLog();
        var output = Path.Combine(dir.Path, "out");
        var context = new CollectionContext
        {
            TargetPath = "ios:" + udid, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, udid),
        };
        await new IosPhoneModule().CollectAsync(context, CancellationToken.None);
        var pw = Path.Combine(output, "phone", IosPhoneModule.TemporaryPasswordFile);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(pw));
        var log = Log(footprint);
        Assert.Contains("process list", log);
        Assert.Contains("not overwritten", log); // decrypted scratch copies are deleted, not wiped
    }

    [Fact]
    public void A_backup_password_never_prints_through_the_context_record()
    {
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = "/tmp/x", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            IosBackupPassword = new RedactedSecret("hunter2-owner-secret"),
        };
        Assert.DoesNotContain("hunter2", context.ToString());
        Assert.Contains("<redacted>", context.ToString());
        Assert.Equal("hunter2-owner-secret", context.IosBackupPassword!.Value);
    }

    [Fact]
    public void Phone_databases_open_with_trusted_schema_off()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "x.db");
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "CREATE TABLE t (a)";
            cmd.ExecuteNonQuery();
        }
        using var conn = IosBackup.OpenReadOnly(db);
        using var q = conn.CreateCommand();
        q.CommandText = "PRAGMA trusted_schema";
        Assert.Equal(0L, q.ExecuteScalar());
    }

    [Fact]
    public void Device_ids_are_made_printable_before_they_reach_a_terminal()
    {
        Assert.Equal("R58?[31mX", ForenSight.Modules.Mobile.DeviceDiscovery.Printable("R58\u001b[31mX"));
        Assert.Equal(81, ForenSight.Modules.Mobile.DeviceDiscovery.Printable(new string('a', 200)).Length);
    }
}
