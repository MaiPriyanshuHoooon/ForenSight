using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>iPhone triage (Gateway #27): the decryptor against a backup the test encrypts itself, the database
/// parsers, and the module against fake libimobiledevice tools. Pipeline proof only — unverified on hardware.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileIosTests
{
    private const string Password = "test-password-1";
    internal const string Udid = "00008110-001A2B3C4D5E";

    [Fact]
    public void Aes_key_unwrap_matches_the_RFC_3394_test_vector()
    {
        // RFC 3394 §4.1: 128-bit key data with a 128-bit KEK.
        var kek = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        var wrapped = Convert.FromHexString("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        Assert.Equal("00112233445566778899AABBCCDDEEFF", Convert.ToHexString(AesKeyWrap.Unwrap(kek, wrapped)));
        wrapped[5] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => AesKeyWrap.Unwrap(kek, wrapped));
    }

    [Fact]
    public void An_encrypted_backup_decrypts_and_a_wrong_password_is_refused()
    {
        using var dir = new TempDirectory();
        var backup = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backup, Password);

        var opened = IosBackup.Open(backup, Password, Path.Combine(dir.Path, "scratch"));
        Assert.True(opened.Encrypted);
        Assert.Equal("iPhone14,5", opened.Lockdown["ProductType"]);
        var sms = opened.Extract("HomeDomain", "Library/SMS/sms.db");
        Assert.NotNull(sms);
        Assert.Equal("SQLite format 3\0", System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(sms!), 0, 16));
        Assert.Null(opened.Extract("HomeDomain", "Library/Nope.db"));

        Assert.ThrowsAny<CryptographicException>(() => IosBackup.Open(backup, "wrong", Path.Combine(dir.Path, "scratch2")));
    }

    [Fact]
    public void Mbfile_records_decode_their_class_key_and_size()
    {
        var wrapped = new byte[44];
        wrapped[0] = 3;
        var (cls, key, size) = BackupDecryptor.ReadFileRecord(IosBackupFixture.MbFileArchive(wrapped, 3, 1234));
        Assert.Equal((3u, 44, 1234L), (cls, key!.Length, size!.Value));
    }

    [Fact]
    public void Core_data_time_pins_to_2001_epoch_in_seconds_and_nanoseconds()
    {
        Assert.Equal("2001-01-01T00:00:00Z", PhoneFacts_FromApple(0.0001));
        Assert.Equal("2025-10-25T21:14:00Z", PhoneFacts_FromApple(IosBackupFixture.T0));
        Assert.Equal("2025-10-25T21:14:00Z", PhoneFacts_FromApple(IosBackupFixture.T0 * 1e9));
        Assert.Null(PhoneFacts_FromApple(0));
    }

    private static string? PhoneFacts_FromApple(double v) =>
        typeof(ForenSight.Modules.Mobile.Ios.IosParsers).Assembly.GetType("ForenSight.Modules.Mobile.PhoneFacts")!
            .GetMethod("FromAppleTime")!.Invoke(null, new object?[] { v }) as string;

    [Fact]
    public void Parsers_read_the_decrypted_databases_into_the_shared_vocabulary()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + Udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            Device = new DeviceTarget(TargetKind.IosDevice, Udid),
        };
        var facts = new IosPhoneModule().ParseBackup(context, backupDir, Password).Facts;

        var msgs = facts.Where(f => f.SubArtifact == "Messages").ToList();
        Assert.Equal(2, msgs.Count);
        Assert.Equal(("incoming", "iMessage", "2025-10-25T21:14:00Z", "+919876544102", "1", "IMG_1.jpg"),
            (msgs[0].Fields["direction"], msgs[0].Fields["app"], msgs[0].Fields["timestamp_utc"], msgs[0].Fields["counterpart"], msgs[0].Fields["attachment_count"], msgs[0].Fields["attachment_names"]));
        Assert.Equal(("outgoing", "Sending now. Same id na?"), (msgs[1].Fields["direction"], msgs[1].Fields["body"])); // from attributedBody

        var calls = facts.Where(f => f.SubArtifact == "Call Log").ToList();
        Assert.Equal(("incoming", "WhatsApp", "1023", "+447700900123"), (calls[0].Fields["direction"], calls[0].Fields["app"], calls[0].Fields["duration_seconds"], calls[0].Fields["counterpart"]));
        Assert.Equal(("missed", "Phone"), (calls[1].Fields["direction"], calls[1].Fields["app"]));

        var contact = Assert.Single(facts, f => f.SubArtifact == "Contacts").Fields;
        Assert.Equal(("Amit Sharma", "+91 98765 44102", "amit@example.com"), (contact["name"], contact["phone_numbers"], contact["emails"]));

        var history = facts.Where(f => f.SubArtifact == "Browsing History").ToList();
        Assert.Equal(2, history.Count);                       // three visits to one title on one host are one row
        Assert.Equal("News", history[0].Fields["title"]);    // newest first
        var upi = history[1].Fields;
        Assert.Equal(("3", "2025-10-25T21:14:30Z"), (upi["visit_count"], upi["visit_time_utc"]));
        Assert.Equal(2, upi["other_visits_utc"]!.Split('\n').Length); // each visit keeps its own time
        Assert.All(facts, f => Assert.Equal("encrypted backup", f.Fields["source"]));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("Messages (sms.db): 2"));
    }

    [Fact]
    public void Crash_reports_are_always_copied_with_keep()
    {
        Assert.Contains("-k", IosPhoneModule.CrashReportArgs("/x"));
    }

    [Fact]
    public void Ideviceinstaller_listing_parses_both_formats()
    {
        var facts = IosParsers.InstalledApps("mobile.ios", "CFBundleIdentifier, CFBundleShortVersionString, CFBundleDisplayName\nnet.whatsapp.WhatsApp, \"24.20.1\", \"WhatsApp\"\ncom.x.y - My App 1.2\nTotal: 2\n");
        Assert.Equal(new[] { ("net.whatsapp.WhatsApp", "WhatsApp", "24.20.1"), ("com.x.y", "My App", "1.2") },
            facts.Select(f => (f.Fields["package"]!, f.Fields["application"]!, f.Fields["version"]!)));
    }

    // ---- the module against fake idevice* tools ----------------------------------------------------

    private static CollectionContext Context(FakeIdevice fake, string output, FootprintLog footprint) => new()
    {
        TargetPath = "ios:" + Udid, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
        SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, Udid),
    };

    [Fact]
    public async Task An_older_ideviceinstaller_that_only_knows_dash_l_still_lists_apps()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: true, legacyInstaller: true);
        var facts = await new IosPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), new FootprintLog()), CancellationToken.None);
        Assert.Single(facts, f => f.SubArtifact == "Installed Applications");
    }

    [Fact]
    public async Task A_backup_start_refused_while_the_passcode_prompt_is_open_is_retried_until_the_phone_accepts()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, backupRefusals: 2);
        var (window, delay) = (IosPhoneModule.BackupStartWindow, IosPhoneModule.BackupStartRetryDelay);
        (IosPhoneModule.BackupStartWindow, IosPhoneModule.BackupStartRetryDelay) = (TimeSpan.FromSeconds(30), TimeSpan.FromMilliseconds(100));
        try
        {
            var footprint = new FootprintLog();
            var facts = await new IosPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
            Assert.Equal(3, fake.Calls.Count(c => c.Contains("backup --full")));
            Assert.Equal(2, facts.Count(f => f.SubArtifact == "Messages"));                 // was: nothing parsed (runs 3 and 4)
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("refused 2 start(s)"));
        }
        finally { (IosPhoneModule.BackupStartWindow, IosPhoneModule.BackupStartRetryDelay) = (window, delay); }
    }

    [Fact]
    public async Task A_phone_that_drops_off_usb_still_gets_its_temporary_password_removed_and_the_failure_is_explained()
    {
        // Seen on a real iPhone 15 Pro (docs/MOBILE-DEVICE-PROGRESS.md): the backup failed mid-way, the single 'encryption off'
        // ran while the phone was briefly unreachable, and the password stayed on the phone. The backup's reason was on stdout.
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false, offFailures: 2, backupFailsSaying: "ERROR: Device disconnected");
        var (window, delay) = (IosPhoneModule.CleanupWindow, IosPhoneModule.CleanupRetryDelay);
        (IosPhoneModule.CleanupWindow, IosPhoneModule.CleanupRetryDelay) = (TimeSpan.FromSeconds(20), TimeSpan.FromMilliseconds(100));
        try
        {
            var footprint = new FootprintLog();
            await new IosPhoneModule().CollectAsync(Context(fake, Path.Combine(dir.Path, "out"), footprint), CancellationToken.None);
            var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));
            Assert.Equal(3, fake.Calls.Count(c => c.Contains("encryption off")));
            Assert.Contains("turned off again", log);
            Assert.DoesNotContain("still set", log);
            Assert.Contains("ERROR: Device disconnected", log);                       // was: "did not complete (exit 255): ."
            Assert.DoesNotContain("5% (1 MB", log);                                    // progress lines are not the reason
        }
        finally { (IosPhoneModule.CleanupWindow, IosPhoneModule.CleanupRetryDelay) = (window, delay); }
    }

    [Fact]
    public async Task Full_flow_sets_a_temporary_password_backs_up_decrypts_and_removes_it()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: false);
        var output = Path.Combine(dir.Path, "out");
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + Udid, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, Udid),
        };
        var facts = await new IosPhoneModule().CollectAsync(context, CancellationToken.None);
        var log = string.Join("\n", footprint.Snapshot().Select(e => e.Detail));

        var device = Assert.Single(facts, f => f.SubArtifact == "Device").Fields;
        Assert.Equal(("iPhone 13", "iOS 18.1", "Raj's iPhone"), (device["model"], device["os_version"], device["device_name"]));
        Assert.Equal(2, facts.Count(f => f.SubArtifact == "Messages"));
        Assert.Equal("Amit Sharma", facts.First(f => f.SubArtifact == "Messages").Fields["counterpart_name"]);
        Assert.Equal("WhatsApp", Assert.Single(facts, f => f.SubArtifact == "Installed Applications").Fields["application"]); // U+200E stripped
        Assert.Contains(fake.Calls, c => c.Contains("ideviceinstaller -u " + Udid + " list --user")); // the 1.2.0 form
        Assert.Single(facts, f => f.SubArtifact == "Crash Logs");

        var pwFile = Path.Combine(output, "phone", IosPhoneModule.TemporaryPasswordFile);
        var password = File.ReadAllText(pwFile).Trim();
        Assert.StartsWith("FS-", password);
        Assert.DoesNotContain(password, log);                                  // never in the footprint log
        Assert.Contains(fake.Calls, c => c.Contains("encryption on " + password));
        Assert.Contains(fake.Calls, c => c.Contains("encryption off " + password));
        Assert.Contains(fake.Calls, c => c.StartsWith("idevicecrashreport -u " + Udid + " -k -e"));
        Assert.Contains("turned off again", log);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("encryption on <redacted>"));
    }

    [Fact]
    public async Task An_owner_password_that_is_not_supplied_skips_the_backup_and_says_why()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeIdevice(dir.Path, willEncrypt: true);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:" + Udid, OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = fake.Sidecar, Device = new DeviceTarget(TargetKind.IosDevice, Udid),
        };
        var facts = await new IosPhoneModule().CollectAsync(context, CancellationToken.None);
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Messages");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("password required"));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("encryption on"));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("backup --full"));
    }
}

/// <summary>Fake libimobiledevice: one POSIX script per tool, replaying canned output and logging argv. The fake
/// <c>idevicebackup2 backup</c> copies a test-encrypted backup into the requested folder, but only after
/// <c>encryption on</c> was called — so the test proves the order of operations.</summary>
internal sealed class FakeIdevice : IDisposable
{
    public string Sidecar { get; }
    private readonly string _dir;
    public string CallsLog => Path.Combine(_dir, "calls.log");

    /// <param name="encryptionOnHangs">'idevicebackup2 encryption on' accepts the password and then never returns.</param>
    /// <param name="trusted">Whether this computer holds a pairing record the phone accepts ('idevicepair validate').</param>
    /// <param name="backupHangs">'idevicebackup2 backup' never returns (a step timeout or a stuck phone).</param>
    public FakeIdevice(string root, bool willEncrypt, string udid = "00008110-001A2B3C4D5E", bool encryptionOnHangs = false, bool trusted = true,
        bool backupHangs = false, string? willEncryptAnswer = null, bool legacyInstaller = false, int offFailures = 0, string? backupFailsSaying = null, int backupRefusals = 0)
    {
        Sidecar = Path.Combine(root, "sidecar");
        var tools = Path.Combine(Sidecar, "mobile", "libimobiledevice", ForenSight.Modules.Mobile.MobileTools.Rid);
        Directory.CreateDirectory(tools);
        _dir = Path.Combine(root, "fake-idevice");
        Directory.CreateDirectory(_dir);
        var log = $"printf '%s %s\\n' \"$(basename \"$0\")\" \"$*\" >> '{CallsLog}'\n";
        var pwFile = Path.Combine(_dir, "pw");
        var prepared = Path.Combine(_dir, "prepared");

        Write(tools, "idevice_id", log + $"echo {udid}\n");
        Write(tools, "ideviceinfo", log + $"""
            case "$*" in
              *WillEncrypt*) {willEncryptAnswer ?? "echo " + (willEncrypt ? "true" : "false")};;
              *) printf 'DeviceName: Raj%ss iPhone\nProductType: iPhone14,5\nProductVersion: 18.1\nSerialNumber: F2LX0000\nUniqueDeviceID: {udid}\n' "'";;
            esac

            """);
        Write(tools, "idevicepair", log + (trusted
            ? $"echo 'SUCCESS: Validated pairing with device {udid}'\n"
            : $"echo 'ERROR: Device {udid} is not paired with this host' >&2; exit 1\n"));
        // 1.2.0 (pinned) knows only 'list'; 1.1.x knows only '-l' — each rejects the other, as the real builds do.
        Write(tools, "ideviceinstaller", log + $$"""
            case "$*" in
              *"{{(legacyInstaller ? " -l" : " list --user")}}"*) printf 'CFBundleIdentifier, CFBundleShortVersionString, CFBundleDisplayName\nnet.whatsapp.WhatsApp, "24.20.1", "\342\200\216WhatsApp"\n';;
              *) echo "ideviceinstaller: invalid option" >&2; exit 2;;
            esac

            """);
        Write(tools, "idevicecrashreport", log + """
            for last; do :; done
            mkdir -p "$last" && printf '{}' > "$last/WhatsApp-2025-10-25-211400.ips"

            """);
        Write(tools, "idevicebackup2", log + $"""
            case "$*" in
              *"encryption on"*) shift 4; printf '%s' "$1" > '{pwFile}'; {(encryptionOnHangs ? "sleep 60;" : "")} echo 'Backup encryption has been enabled successfully.';;
              *"encryption off"*) n=$(cat '{_dir}/off-tries' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{_dir}/off-tries'
                 if [ $n -le {offFailures} ]; then echo 'ERROR: Could not connect to lockdownd (-8)'; exit 255; fi
                 echo 'Backup encryption has been disabled successfully.';;
              *"backup --full"*)
                 b=$(cat '{_dir}/backup-tries' 2>/dev/null || echo 0); b=$((b+1)); echo $b > '{_dir}/backup-tries'
                 if [ $b -le {backupRefusals} ]; then echo 'Could not perform backup protocol version exchange, error code -1.'; exit 255; fi
                 {(backupHangs ? "sleep 60; exit 1" : ":")}
                 {(backupFailsSaying is null ? ":" : $"echo '[==   ]  5% (1 MB/9 MB)'; echo '{backupFailsSaying}'; exit 255")}
                 for last; do :; done
                 [ -f '{pwFile}' ] || exit 1
                 '{prepared}.sh' "$(cat '{pwFile}')" "$last/{udid}" || exit 1
                 echo '100% Finished';;
            esac

            """);
        // The backup is built by the test process (C#) when the script asks for it: a tiny watcher would be
        // overkill, so the script calls back into a prepared shell step that copies a pre-built backup.
        _udid = udid;
        _preparedRoot = prepared;
        File.WriteAllText(prepared + ".sh", $"#!/bin/sh\npw=\"$1\"; dest=\"$2\"\ni=0; while [ ! -f '{prepared}.pw' ] && [ $i -lt 300 ]; do sleep 0.05; i=$((i+1)); done\nmkdir -p \"$dest\" && cp -R '{prepared}'/. \"$dest\"/\n[ \"$pw\" = \"$(cat '{prepared}.pw')\" ] || exit 1\n");
        File.SetUnixFileMode(prepared + ".sh", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        _pwFile = pwFile;
        _watch = Task.Run(PrepareWhenPasswordKnownAsync);
    }

    private readonly string _udid;
    private readonly string _preparedRoot;
    private readonly string _pwFile;
    private readonly Task _watch;
    private readonly CancellationTokenSource _stop = new();

    /// <summary>The module generates the temporary password at run time; once the fake sees it set, the
    /// backup it will "take" is encrypted with exactly that password.</summary>
    private async Task PrepareWhenPasswordKnownAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            if (File.Exists(_pwFile) && !File.Exists(_preparedRoot + ".pw"))
            {
                var pw = File.ReadAllText(_pwFile);
                IosBackupFixture.Build(_preparedRoot, pw, _udid);
                File.WriteAllText(_preparedRoot + ".pw", pw);
            }
            try { await Task.Delay(20, _stop.Token); } catch (OperationCanceledException) { }
        }
    }

    public string PasswordSetFile => _pwFile;

    public string[] Calls => File.Exists(CallsLog) ? File.ReadAllLines(CallsLog) : Array.Empty<string>();

    private static void Write(string dir, string name, string body)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, "#!/bin/sh\n" + body);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public void Dispose()
    {
        _stop.Cancel();
        try { _watch.Wait(TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
    }
}
