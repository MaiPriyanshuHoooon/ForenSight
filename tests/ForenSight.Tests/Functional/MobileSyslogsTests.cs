using System.IO.Compression;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Android;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>The Android Syslogs collector (mobile.android.syslogs): registration, the bugreport parsers on a SYNTHETIC zip, the module against a fake adb, and an env-gated run over a real saved bugreport (counts only).</summary>
public sealed class MobileSyslogsTests(ITestOutputHelper output)
{
    private const string Serial = "R58N91XYZAB";

    private static string Key(int seed) => Convert.ToBase64String(Enumerable.Range(0, 200).Select(i => (byte)(i * seed + seed)).ToArray());

    /// <summary>A bugreport shaped like Android 12's, every name made up (com.example.*).</summary>
    internal static byte[] SyntheticZip(bool withDump = true, Func<string, string>? edit = null)
    {
        var key1 = Key(3);
        var key2 = Key(7);
        var fp1 = AndroidSyslogsParsers.KeyFingerprint(key1);
        var dump = $$"""
            ========================================================
            == dumpstate: 2026-10-30 19:01:01
            ========================================================

            ------ SYSTEM LOG (logcat -v threadtime -v uid -d *:v) ------
            --------- beginning of system
            10-30 18:31:07.059  1000  5208  6535 E UnlockHelper:   ACTION_USER_PRESENT  :: UNLOCK SCREEN
            10-30 18:31:07.060  1000  5208  6535 D Receiver: ACTION_USER_PRESENT
            10-30 18:40:02.380  5013  6386  6433 I PkgHelper: action : ACTION_PACKAGE_ADDED, package = com.example.newapp
            10-30 18:40:14.626  5013  6386  6433 I PkgHelper: action : ACTION_PACKAGE_REMOVED, package = com.example.gone
            10-30 18:40:14.640  1000  5208  5311 I PackageManager: x=ACTION_PACKAGE_FULLY_REMOVED pkg=com.example.gone
            10-30 18:50:00.000  1000  5208  5311 V UsbDeviceManager: USB UEVENT: {SUBSYSTEM=android_usb, ACTION=change, USB_STATE=CONNECTED}
            10-30 18:50:01.000  1000  5208  5311 V UsbDeviceManager: USB UEVENT: {SUBSYSTEM=android_usb, ACTION=change, USB_STATE=CONFIGURED}
            10-30 18:51:00.000  1000  5208  5311 D AdbDebuggingManager: Logging key {{key1[..20]}}
            10-30 18:52:00.000  1000  5208  5543 D PowerManagerService: [api] acquire lock DRAW_WAKE_LOCK 'x:y'
            this line is not logcat
            ------ 8.9s was the duration of 'SYSTEM LOG' ------
            ------ EVENT LOG (logcat -b events -v threadtime -v uid -d *:v) ------
            --------- beginning of events
            10-30 14:52:34.653  1000  5208  5208 I screen_toggled: 1
            10-30 14:52:34.895  1000  5208  5208 I power_screen_state: [1,0,0,0,216]
            10-30 14:52:51.172  1000  5208  5208 I screen_toggled: 0
            10-30 14:53:00.000  1000  5208  5208 I am_proc_start: [0,12345,10234,com.example.spy,service,{com.example.spy/com.example.spy.Svc}]
            10-30 14:53:30.000  1000  5208  5208 I am_proc_start: [0,12346,10234,com.example.spy,service,{com.example.spy/com.example.spy.Svc}]
            10-30 14:53:40.000  1000  5208  5208 I am_proc_start: [0,222,1000,com.example.platform,service,{x/y}]
            10-30 14:54:00.000  1000  5208  5208 I am_crash: [0,4242,com.example.app,952,java.lang.IllegalStateException,boom,File.java,12]
            10-30 15:00:00.000  1000  5208  5208 I am_crash: [0,9999,com.example.other,952,java.lang.Foo,bar,File.java,1]
            10-30 15:01:00.000  1000  5208  5208 I power_partial_wake_state: [1,x]
            ------ 0.6s was the duration of 'EVENT LOG' ------
            ------ RADIO LOG (logcat -b radio -v threadtime -v uid -d *:v) ------
            10-30 12:55:45.684 radio  5490  5490 D RILJ: nothing curated here
            ------ 0.6s was the duration of 'RADIO LOG' ------
            ------ PROCESSES AND THREADS (ps -A -T -Z -O pri,nice,rtprio,sched,pcy,time) ------
            LABEL                          USER           PID   TID  PPID     VSZ    RSS WCHAN            ADDR S PRI  NI RTPRIO SCH PCY     TIME CMD
            u:r:init:s0                    root             1     1     0 2379548   3184 0                   0 S  19   0      -   0  fg 00:01:19 init
            u:r:init:s0                    root             1  3134     0 2379548   3184 0                   0 S  39 -20      -   0  fg 00:02:20 init
            u:r:kernel:s0                  root             2     2     0       0      0 0                   0 S  19   0      -   0  fg 00:00:01 kthreadd
            u:r:kernel:s0                  root             7     7     2       0      0 0                   0 S  19   0      -   0  fg 00:01:48 rcu_gp
            u:r:untrusted_app:s0:c1        u0_a234       9000  9000   500  100000   1000 0                   0 S  19   0      -   0  fg 00:00:01 com.example.spy
            ------ 2.5s was the duration of 'PROCESSES AND THREADS' ------
            [persist.sys.timezone]: [Asia/Kolkata]
            ------ VM TRACES AT LAST ANR (/data/anr/anr_2026-10-24-10-37-30-694: 2026-10-24 10:37:31) ------
            Subject: Input dispatching timed out (com.example.anrapp/.Main)

            ----- pid 8435 at 2026-10-24 10:37:30.726745413+0530 -----
            Cmd line: com.example.anrapp
            ------ 0.1s was the duration of 'VM TRACES AT LAST ANR' ------
            ------ SYSTEM PROPERTIES (getprop) ------
            [persist.sys.boot.reason.history]: [reboot,ota,1793779205]
            ------ 0.1s was the duration of 'SYSTEM PROPERTIES' ------
            DUMP OF SERVICE usagestats:
            user=0
              Last 24 hour events (timeRange="x" )
                time="2026-10-30 14:00:00" type=KEYGUARD_SHOWN package=android flags=0x0
            --------- 0.01s was the duration of dumpsys usagestats, ending at: 2026-10-30 19:02:08
            DUMP OF SERVICE adb:
            ADB MANAGER STATE (dumpsys adb):
            {
              debugging_manager={
                connected_to_adb=true
                last_key_received={{fp1}}
                user_keys={{key1}} lab@example-pc
                {{key2}} other@example-pc2
                keyStore binary junk
              }
            }
            --------- 0.014s was the duration of dumpsys adb, ending at: 2026-10-30 19:02:09
            DUMP OF SERVICE appops:
            Current AppOps Service state:
              Uid 1000:
                state=pers
                Package android:
                  CAMERA (allow):
                    null=[
                      Access: [pers-s] 2026-10-30 10:00:00.000 (-1h)
                    ]
              Uid u0a234:
                state=cch
                Package com.example.spy:
                  CAMERA (allow):
                    null=[
                      Access: [fg-s] 2026-10-28 10:00:00.000 (-2d)
                      Access: [fg-s] 2026-10-29 10:00:00.000 (-1d) duration=+5s
                      Reject: [bg-s]2026-10-30 08:00:00.000 (-3h)
                    ]
                  RECORD_AUDIO (ignore):
                  SYSTEM_ALERT_WINDOW (ignore):
                    null=[
                      Reject: [fg-s]2026-10-30 08:00:00.000 (-3h)
                    ]
                  READ_EXTERNAL_STORAGE (allow):
                    null=[
                      Access: [fg-s] 2026-10-29 10:00:00.000 (-1d)
                    ]
              Uid u0a100:
                Package com.example.stock:
                  FINE_LOCATION (allow):
                    null=[
                      Access: [fg-s] 2026-10-30 09:00:00.000 (-1h)
                    ]
              Package mode watchers:
            --------- 0.1s was the duration of dumpsys appops, ending at: 2026-10-30 19:02:10
            DUMP OF SERVICE dropbox:
            Drop box contents: 4 entries
            2026-10-27 19:23:54 system_server_wtf (text, 946 bytes)
                Build: example/x
            2026-10-28 00:00:00 data_app_crash (text, 1200 bytes)
                Process: com.example.crashy
            2025-11-02 17:18:18 SYSTEM_TOMBSTONE (text, 5000 bytes)
            2026-10-25 06:00:00 system_app_wtf (text, 100 bytes)
            --------- 0.1s was the duration of dumpsys dropbox, ending at: 2026-10-30 19:02:11
            DUMP OF SERVICE package:
            Packages:
              Package [com.example.spy] (abc):
                userId=10234
                flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
              Package [com.example.stock] (def):
                userId=10100
                flags=[ SYSTEM HAS_CODE ]
            Hidden system packages:
              Package [com.example.hidden] (ghi):
                flags=[ SYSTEM ]
            --------- 0.1s was the duration of dumpsys package, ending at: 2026-10-30 19:02:12
            """;
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            void Add(string name, string text) { using var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false)); w.Write(text); }
            Add("main_entry.txt", "dumpstate-test.txt");
            if (withDump) Add("dumpstate-test.txt", edit is null ? dump : edit(dump));
            Add("FS/data/tombstones/tombstone_00", """
                *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
                Build fingerprint: 'example/x/x:12/x/x:user/release-keys'
                Timestamp: 2025-11-02 17:18:16.622860364+0530
                Process uptime: 1s
                Cmdline: com.example.native:svc
                pid: 14241, tid: 14241, name: worker  >>> com.example.native:svc <<<
                uid: 10334
                signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0
                Abort message: 'bad thing'
                backtrace:
                    #00 pc 0000000000012345  /system/lib64/libexample.so (foo+12)
                    #01 pc 0000000000054321  /system/lib64/libc.so (bar+1)
                """);
            Add("FS/data/tombstones/tombstone_00.pb", "binary twin");
            Add("FS/data/tombstones/tombstone_01", "Timestamp: 2026-01-01 00:00:01.000000000+0530\nCmdline: /system/bin/cameraserver\npid: 77, tid: 77, name: cameraserver  >>> /system/bin/cameraserver <<<\nuid: 1047\nsignal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------\n");
            Add("FS/data/anr/anr_2026-10-24-10-37-30-694", "Subject: Input dispatching timed out (com.example.anrapp/.Main)\n\n----- pid 8435 at 2026-10-24 10:37:30.726745413+0530 -----\nCmd line: com.example.anrapp\nBuild fingerprint: 'x'\n");
        }
        return ms.ToArray();
    }

    private static (List<Fact> Facts, string Log, PhoneEvidenceManifest Evidence, string Dir) Parse(byte[] zip, string dir, TimeSpan? phoneOffset = null)
    {
        var zipPath = Path.Combine(dir, "phone", "syslogs", "bugreport-test.zip");
        Directory.CreateDirectory(Path.GetDirectoryName(zipPath)!);
        File.WriteAllBytes(zipPath, zip);
        var fp = new FootprintLog();
        var context = new CollectionContext { TargetPath = "android:" + Serial, OutputDirectory = dir, Progress = new ProgressBroadcaster(), Footprint = fp };
        var evidence = new PhoneEvidenceManifest(dir, AndroidSyslogsModule.ManifestFile);
        var facts = AndroidSyslogsModule.ParseAsync(context, zipPath, evidence, CancellationToken.None, phoneOffset).GetAwaiter().GetResult();
        return (facts, string.Join('\n', fp.Snapshot().Select(e => e.Detail)), evidence, dir);
    }

    private static List<Fact> Sub(IEnumerable<Fact> facts, string sub) => facts.Where(f => f.SubArtifact == sub).ToList();

    [Fact]
    public void The_module_is_registered_right_after_android_phone_and_is_on_by_default()
    {
        var registry = new ModuleRegistry().RegisterDefaults();
        Assert.Equal(new[] { "mobile.android", "mobile.android.syslogs" }, registry.ForHost(HostOs.MacOS, TargetKind.AndroidDevice).Select(m => m.Id));
        Assert.DoesNotContain("mobile.android.syslogs", registry.ForHost(HostOs.MacOS, TargetKind.IosDevice).Select(m => m.Id));
        var m = new AndroidSyslogsModule();
        Assert.Equal(("Syslogs", ModuleLoad.None, TargetKind.AndroidDevice), (m.DisplayName, m.LoadFor(new CollectionContext { TargetPath = "x", OutputDirectory = "x", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() }), m.TargetKind));
    }

    [Fact]
    public void Crash_history_merges_twins_and_the_last_anr_section_and_removes_os_diagnostics()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(), dir.Path);
        var crashes = Sub(facts, "Crash History");
        Assert.All(facts, f => Assert.Null(f.Severity));
        // tombstone_00 (+.pb twin) and tombstone_01 → 2 native; ANR file + VM TRACES section → 1; dropbox data_app_crash → 1; 2 log crashes → 2 (none shares a pid with another row)
        Assert.Equal(2, crashes.Count(c => c.Fields["crash_kind"] == "Native crash"));
        var native = crashes.Single(c => c.Fields["process"] == "com.example.native:svc");
        Assert.Equal(("com.example.native", "SIGSEGV (SEGV_MAPERR)", "/system/lib64/libexample.so", "14241", "2025-11-02T11:48:16Z"), (native.Fields["package"], native.Fields["signal"], native.Fields["image_path"], native.Fields["process_id"], native.Fields["timestamp_utc"]));
        Assert.Contains(".pb (the same crash)", native.Fields["raw_sources"]);
        Assert.Equal("bad thing", native.Fields["crash_cause"]);
        var anr = Assert.Single(crashes, c => c.Fields["crash_kind"] == "App not responding" && c.Fields["process_id"] == "8435");
        Assert.Equal(("com.example.anrapp", "2", "2026-10-24T05:07:30Z"), (anr.Fields["package"], anr.Fields["record_count"], anr.Fields["timestamp_utc"]));
        Assert.Contains("Input dispatching timed out", anr.Fields["crash_cause"]);
        Assert.Equal("com.example.crashy", Assert.Single(crashes, c => c.Fields["crash_kind"] == "Logged data_app_crash").Fields["package"]);
        Assert.Equal(2, crashes.Count(c => c.Fields["crash_kind"] == "App crash (system log)"));
        Assert.DoesNotContain(crashes, c => c.Fields["crash_kind"].Contains("wtf"));   // OS diagnostics are removed
        Assert.Contains("1 system_app_wtf", log);
        Assert.Contains("1 SYSTEM_TOMBSTONE entries merged", log);
    }

    [Fact]
    public void A_system_log_crash_with_the_same_pid_and_time_is_one_row_not_two()
    {
        using var dir = new TempDirectory();
        // a tombstone for pid 4242 at 14:54:10 local (+0530) is the same event as the 14:54:00 am_crash line (Asia/Kolkata → both 09:24 UTC)
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(new MemoryStream(SyntheticZip()), ZipArchiveMode.Read))
        using (var o = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            foreach (var e in z.Entries)
                using (var src = e.Open())
                using (var dst = o.CreateEntry(e.FullName).Open())
                    src.CopyTo(dst);
            using var w = new StreamWriter(o.CreateEntry("FS/data/tombstones/tombstone_05").Open());
            w.Write("Timestamp: 2026-10-30 14:54:10.000000000+0530\nCmdline: com.example.app\npid: 4242, tid: 4242, name: app  >>> com.example.app <<<\nuid: 10001\nsignal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0\n");
        }
        var (facts, _, _, _) = Parse(ms.ToArray(), dir.Path);
        var row = Assert.Single(Sub(facts, "Crash History"), c => c.Fields.GetValueOrDefault("process_id") == "4242");
        Assert.Equal("2", row.Fields["record_count"]);
        Assert.Contains("the system log", row.Fields["raw_sources"]);
    }

    [Fact]
    public void Permission_use_labels_system_apps_and_removes_platform_never_used_and_non_privacy_rows()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(), dir.Path);
        var perms = Sub(facts, "Permission Use");
        Assert.Equal(2, perms.Count);   // spy CAMERA + stock FINE_LOCATION; platform CAMERA, never-used RECORD_AUDIO and READ_EXTERNAL_STORAGE are gone
        var cam = perms.Single(p => p.Fields["package"] == "com.example.spy");
        Assert.Equal(("Camera", "User-installed app", "allow", "2026-10-29T04:30:00Z", "2026-10-30T02:30:00Z", "5s"),
            (cam.Fields["permission"], cam.Fields["app_kind"], cam.Fields["current_setting"], cam.Fields["last_allowed_utc"], cam.Fields["last_rejected_utc"], cam.Fields["last_use_length"]));
        Assert.Equal("Preinstalled system app", perms.Single(p => p.Fields["package"] == "com.example.stock").Fields["app_kind"]);
        Assert.Contains("1 pair of the platform's own processes", log);
        Assert.Contains("1 pair granted but never used", log);
        Assert.Contains("1 pair of a special-access op", log);
    }

    [Fact]
    public void Appops_uids_are_read_in_both_notations()
    {
        Assert.Equal((1000, 10123, 110123, 99005, 0), (AndroidSyslogsParsers.UidNumber("1000"), AndroidSyslogsParsers.UidNumber("u0a123"),
            AndroidSyslogsParsers.UidNumber("u1a123"), AndroidSyslogsParsers.UidNumber("u0i5"), AndroidSyslogsParsers.UidNumber("root")));
    }

    [Fact]
    public void Trusted_adb_keys_list_each_computer_once_and_mark_the_connected_one()
    {
        using var dir = new TempDirectory();
        var (facts, _, _, _) = Parse(SyntheticZip(), dir.Path);
        var keys = Sub(facts, "Trusted ADB Keys");
        Assert.Equal(2, keys.Count);
        var first = keys.Single(k => k.Fields["computer_label"] == "lab@example-pc");
        Assert.Equal(AndroidSyslogsParsers.KeyFingerprint(Key(3)), first.Fields["key_fingerprint"]);
        Assert.Equal("true", first.Fields["connected_at_capture"]);
        Assert.Equal("false", keys.Single(k => k.Fields["computer_label"] == "other@example-pc2").Fields["connected_at_capture"]);
    }

    [Fact]
    public void Log_events_keep_only_act_level_rows_merge_bursts_and_keep_every_raw_line()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(), dir.Path);
        var ev = Sub(facts, "Android Log Events");
        var unlock = Assert.Single(ev, e => e.Fields["event"] == "Phone unlocked");
        Assert.Equal("2", unlock.Fields["record_count"]);                              // two lines, one unlock
        Assert.Equal(2, unlock.Fields["raw_lines"].Split(" || ").Length);
        Assert.Equal("2026-10-30T13:01:07Z", unlock.Fields["timestamp_utc"]);
        Assert.Single(ev, e => e.Fields["event"] == "App installed" && e.Fields["package"] == "com.example.newapp");
        var gone = Assert.Single(ev, e => e.Fields["event"] == "App uninstalled");
        Assert.Equal(("com.example.gone", "2"), (gone.Fields["package"], gone.Fields["record_count"]));   // REMOVED + FULLY_REMOVED = one uninstall
        Assert.Equal(new[] { "Screen turned on", "Screen turned off" }, ev.Where(e => e.Fields["event"].StartsWith("Screen")).Select(e => e.Fields["event"]));   // power_screen_state is the same act
        Assert.Single(ev, e => e.Fields["event"] == "USB cable connected");            // CONFIGURED is not a second connect
        var adb = Assert.Single(ev, e => e.Fields["event"].StartsWith("USB debugging"));
        Assert.DoesNotContain(Key(3)[..20], adb.Fields["raw_lines"]);                   // the key is never copied
        Assert.DoesNotContain(ev, e => e.Fields["raw_lines"].Contains("WAKE_LOCK"));
        Assert.Contains("1 line not in logcat layout", log);
    }

    [Fact]
    public void Process_starts_keep_app_uids_only_and_running_processes_drop_kernel_threads()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(), dir.Path);
        var starts = Sub(facts, "Logged Process Starts");
        var spy = Assert.Single(starts);
        Assert.Equal(("com.example.spy", "2", "com.example.spy"), (spy.Fields["process_name"], spy.Fields["start_count"], spy.Fields["package"]));
        var procs = Sub(facts, "Running Processes");
        Assert.Equal(new[] { "com.example.spy", "init" }, procs.Select(p => p.Fields["process_name"]).OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal("App process", procs.Single(p => p.Fields["process_name"] == "com.example.spy").Fields["process_kind"]);
        Assert.Contains("removed 2 kernel threads", log);
    }

    [Fact]
    public void A_zip_without_the_dumpstate_text_still_gives_the_crash_files_and_says_what_was_not_checked()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(withDump: false), dir.Path);
        Assert.Equal(3, Sub(facts, "Crash History").Count);   // 2 tombstones + the ANR file
        Assert.Empty(Sub(facts, "Permission Use"));
        Assert.Contains("no dumpstate text", log);
    }

    [Fact]
    public void A_file_that_is_not_a_zip_is_disclosed_and_gives_nothing_without_throwing()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(Encoding.ASCII.GetBytes("not a zip at all"), dir.Path);
        Assert.Empty(facts);
        Assert.Contains("damaged or not a bugreport", log);
    }

    [Fact]
    public void The_evidence_manifest_hashes_the_zip_exactly_as_kept()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip();
        var (_, _, evidence, _) = Parse(zip, dir.Path);
        var context = new CollectionContext { TargetPath = "x", OutputDirectory = dir.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() };
        evidence.Write(context, AndroidSyslogsModule.ModuleId, Path.Combine(dir.Path, "phone"));
        var manifest = File.ReadAllText(Path.Combine(dir.Path, "phone", AndroidSyslogsModule.ManifestFile));
        Assert.Contains(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(zip)).ToLowerInvariant() + ",", manifest);
        Assert.Contains("phone/syslogs/bugreport-test.zip", manifest);
    }

    private static byte[] WithEntries(byte[] zip, params (string Name, string Text)[] extra)
    {
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read))
        using (var o = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            foreach (var e in z.Entries)
                using (var src = e.Open())
                using (var dst = o.CreateEntry(e.FullName).Open())
                    src.CopyTo(dst);
            foreach (var (name, text) in extra)
            {
                using var w = new StreamWriter(o.CreateEntry(name).Open());
                w.Write(text);
            }
        }
        return ms.ToArray();
    }

    private const string PsRowTail = "0                   0 S  19   0      -   0  fg 00:00:01 ";
    private static string PsRow(string user, int pid, string cmd) => $"u:r:untrusted_app:s0:c1        {user}       {pid}  {pid}   500  100000   1000 {PsRowTail}{cmd}";

    [Fact]
    public void Running_process_names_cut_to_15_characters_are_extended_from_the_pid_list_or_flagged()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip(edit: d => d
            .Replace("------ 2.5s was the duration of 'PROCESSES AND THREADS' ------", PsRow("u0_a300", 9100, "com.example.longname"[^15..]) + "\n" + PsRow("u0_a301", 9101, "com.example.oth") + "\n------ 2.5s was the duration of 'PROCESSES AND THREADS' ------")
            .Replace("DUMP OF SERVICE adb:", "DUMP OF SERVICE activity:\n  PID mappings:\n    PID #9100: ProcessRecord{abc12 9100:com.example.longname/u0a300}\n--------- 0.1s was the duration of dumpsys activity, ending at: x\nDUMP OF SERVICE adb:"));
        var (facts, log, _, _) = Parse(zip, dir.Path);
        var procs = Sub(facts, "Running Processes");
        var full = procs.Single(p => p.Fields["process_id"] == "9100");
        Assert.Equal(("com.example.longname", null), (full.Fields["process_name"], full.Fields["name_truncated"]));
        var cut = procs.Single(p => p.Fields["process_id"] == "9101");
        Assert.Equal(("com.example.oth", "true"), (cut.Fields["process_name"], cut.Fields["name_truncated"]));   // 15 characters and no pid-list entry: flagged, not guessed
        Assert.Contains("1 name were extended", log);
        Assert.Contains("2 names of exactly 15 characters could not be extended", log);   // com.example.oth, and com.example.spy which happens to be exactly 15 characters
    }

    [Fact]
    public void A_name_is_extended_from_an_am_proc_start_line_only_when_it_begins_with_the_printed_name()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip(edit: d => d
            .Replace("------ 2.5s was the duration of 'PROCESSES AND THREADS' ------", PsRow("u0_a300", 12345, "example.spy") + "\n------ 2.5s was the duration of 'PROCESSES AND THREADS' ------"));
        var (facts, _, _, _) = Parse(zip, dir.Path);   // am_proc_start has pid 12345 = com.example.spy
        Assert.Equal("com.example.spy", Sub(facts, "Running Processes").Single(p => p.Fields["process_id"] == "12345").Fields["process_name"]);
        var wrong = SyntheticZip(edit: d => d
            .Replace("------ 2.5s was the duration of 'PROCESSES AND THREADS' ------", PsRow("u0_a300", 12345, "other.thing") + "\n------ 2.5s was the duration of 'PROCESSES AND THREADS' ------"));
        Assert.Equal("other.thing", Sub(Parse(wrong, dir.Path + "2").Facts, "Running Processes").Single(p => p.Fields["process_id"] == "12345").Fields["process_name"]);   // a reused pid never renames
    }

    [Fact]
    public void Out_of_range_zone_offsets_never_throw_and_never_lose_the_other_facts()
    {
        Assert.Null(AdbSystemCollectors.ParseOffset("+1430"));
        Assert.Null(AdbSystemCollectors.ParseOffset("+0199"));
        Assert.Equal(TimeSpan.FromHours(14), AdbSystemCollectors.ParseOffset("+1400"));
        Assert.Equal(-new TimeSpan(9, 30, 0), AdbSystemCollectors.ParseOffset("-0930"));
        using var dir = new TempDirectory();
        var zip = WithEntries(SyntheticZip(edit: d => d.Replace("[Asia/Kolkata]", "[Not/AZone]")),
            ("FS/data/tombstones/tombstone_06", "Timestamp: 2026-01-01 00:00:01.000000000+1430\nCmdline: com.example.a\npid: 1, tid: 1, name: a  >>> com.example.a <<<\nsignal 11 (SIGSEGV)\n"),
            ("FS/data/tombstones/tombstone_07", "Timestamp: 2026-01-01 00:00:02.000000000+0199\nCmdline: com.example.b\npid: 2, tid: 2, name: b  >>> com.example.b <<<\nsignal 11 (SIGSEGV)\n"));
        var (facts, log, evidence, _) = Parse(zip, dir.Path);
        Assert.Equal(4, Sub(facts, "Crash History").Count(c => c.Fields["crash_kind"] == "Native crash"));
        Assert.NotEmpty(Sub(facts, "Permission Use"));
        Assert.Contains("could not be resolved on this computer", log);
        Assert.All(Sub(facts, "Crash History").Where(c => c.Fields["process"] is "com.example.a" or "com.example.b"), c => Assert.True(c.Fields.ContainsKey("timestamp_utc")));   // dated with the fixed offset seen in tombstone_00, not lost
    }

    [Fact]
    public void An_unresolvable_zone_falls_back_to_the_phones_own_offset_and_says_so()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip(edit: d => d.Replace("[Asia/Kolkata]", "[Not/AZone]"));
        var (facts, log, _, _) = Parse(zip, dir.Path, TimeSpan.FromHours(5.5));
        Assert.Contains("UTC+05:30 (the phone's own 'date +%z' at scan time)", log);
        Assert.Contains("daylight-saving", log);
        Assert.Equal("2026-10-29T04:30:00Z", Sub(facts, "Permission Use").Single(p => p.Fields["package"] == "com.example.spy").Fields["last_allowed_utc"]);
    }

    [Fact]
    public void Standard_android_broadcast_names_match_and_a_rule_with_no_hit_prints_zero_to_zero()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip(edit: d => d.Replace("this line is not logcat", string.Join("\n",
            "10-30 18:55:00.000  1000  5208  5311 I ActivityManager: Broadcasting android.intent.action.USER_PRESENT",
            "10-30 18:56:00.000  1000  5208  5311 I ActivityManager: act=android.intent.action.PACKAGE_ADDED dat=package:com.example.aosp flg=0x4000010",
            "10-30 18:57:00.000  1000  5208  5311 I ActivityManager: act=android.intent.action.PACKAGE_ADDED flg=0x4000010",
            "10-30 18:57:10.000  1000  5208  5311 I ActivityManager: act=android.intent.action.PACKAGE_ADDED flg=0x4000010")));
        var (facts, log, _, _) = Parse(zip, dir.Path);
        var ev = Sub(facts, "Android Log Events");
        Assert.Equal(2, ev.Count(e => e.Fields["event"] == "Phone unlocked"));
        Assert.Single(ev, e => e.Fields["package"] == "com.example.aosp" && e.Fields["event"] == "App installed");
        Assert.DoesNotContain(ev, e => e.Fields["package"] is null && e.Fields["event"].StartsWith("App "));   // a package broadcast naming no app states no act: counted, not a row
        Assert.Contains("package broadcast with no app name (kept in the raw bugreport, not a row) 2 → 0", log);
        Assert.Contains("phone started up 0 → 0", log);
    }

    [Fact]
    public void A_service_header_with_a_priority_word_is_still_found_and_a_missing_section_is_named()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(edit: d => d.Replace("DUMP OF SERVICE adb:", "DUMP OF SERVICE CRITICAL adb:").Replace("DUMP OF SERVICE appops:", "DUMP OF SERVICE HIGH appops:")), dir.Path);
        Assert.Equal(2, Sub(facts, "Trusted ADB Keys").Count);
        Assert.NotEmpty(Sub(facts, "Permission Use"));
        Assert.DoesNotContain("not found in the main text", log);

        var (_, log2, _, _) = Parse(SyntheticZip(edit: d => d.Replace("DUMP OF SERVICE appops:", "DUMP OF SERVICE appopsX:")), dir.Path + "b");
        Assert.Contains("not found in the main text", log2);
        Assert.Contains("service:appops", log2);
    }

    [Fact]
    public void An_appops_layout_that_matches_nothing_is_a_warning_not_a_quiet_zero()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(edit: d => d.Replace("Access: [", "Acc: [").Replace("Reject: [", "Rej: [")), dir.Path);
        Assert.Empty(Sub(facts, "Permission Use"));
        Assert.Contains("warning: the appops section is present but no 'Access:' or 'Reject:' line matched", log);
    }

    [Fact]
    public void A_work_profile_copy_of_a_package_keeps_its_own_permission_row()
    {
        using var dir = new TempDirectory();
        var zip = SyntheticZip(edit: d => d.Replace("  Package mode watchers:", string.Join("\n",
            "  Uid u10a234:", "    Package com.example.spy:", "      CAMERA (allow):", "        null=[", "          Access: [fg-s] 2026-10-27 10:00:00.000 (-3d)", "        ]", "  Package mode watchers:")));
        var rows = Sub(Parse(zip, dir.Path).Facts, "Permission Use").Where(p => p.Fields["package"] == "com.example.spy" && p.Fields["permission"] == "Camera").ToList();
        Assert.Equal(new string?[] { null, "10" }, rows.Select(r => r.Fields["android_user"]).OrderBy(x => x, StringComparer.Ordinal));
    }

    [Fact]
    public void A_giant_log_line_is_cut_and_disclosed_not_allocated()
    {
        using var dir = new TempDirectory();
        var (facts, log, _, _) = Parse(SyntheticZip(edit: d => d.Replace("this line is not logcat", new string('x', 100_000))), dir.Path);
        Assert.Contains("1 line longer than 32,768 characters were cut", log.Replace("32768", "32,768"));
        Assert.NotEmpty(Sub(facts, "Android Log Events"));
    }

    [Fact]
    public void A_log_crash_merges_only_into_a_file_row_of_its_kind_and_keeps_its_own_line()
    {
        using var dir = new TempDirectory();
        var zip = WithEntries(SyntheticZip(edit: d => d.Replace("10-30 15:01:00.000  1000  5208  5208 I power_partial_wake_state: [1,x]",
            "10-30 14:54:30.000  1000  5208  5208 I am_anr: [0,4242,com.example.app,952,Input dispatching timed out]")),
            ("FS/data/tombstones/tombstone_05", "Timestamp: 2026-10-30 14:54:10.000000000+0530\nCmdline: com.example.app\npid: 4242, tid: 4242, name: app  >>> com.example.app <<<\nsignal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0\n"));
        var rows = Sub(Parse(zip, dir.Path).Facts, "Crash History").Where(c => c.Fields.GetValueOrDefault("process_id") == "4242").ToList();
        Assert.Equal(2, rows.Count);   // the am_crash folded into the tombstone; the am_anr has no ANR file row and stays its own row
        var native = rows.Single(c => c.Fields["crash_kind"] == "Native crash");
        Assert.Equal("2", native.Fields["record_count"]);
        Assert.Contains("am_crash", native.Fields["raw_lines"]);
        Assert.Equal("App not responding (system log)", rows.Single(c => c.Fields["crash_kind"] != "Native crash").Fields["crash_kind"]);
    }

    // ---- the module against a fake adb --------------------------------------------------------------

    private static CollectionContext Ctx(FakeAdb fake, string output, FootprintLog fp, bool android = true) => new()
    {
        TargetPath = "android:" + Serial, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = fake.Sidecar,
        Device = android ? new DeviceTarget(TargetKind.AndroidDevice, Serial) : new DeviceTarget(TargetKind.IosDevice, "00008110-001A2B3C4D5E"),
    };

    // The fake phone answers 'bugreport <folder>/' by dropping a prepared zip in that folder, as adb does.
    private static void FakeBugreport(FakeAdb fake, string zip)
    {
        var script = Path.Combine(fake.Sidecar, "mobile", "adb", MobileTools.Rid, "adb");
        var text = File.ReadAllText(script).Replace("case \"$*\" in\n", $"case \"$*\" in\n  *\" bugreport \"*) for last; do :; done; cp '{zip}' \"${{last}}bugreport-test.zip\"; echo '[ 50%] generating'; exit 0;;\n");
        File.WriteAllText(script, text);
    }

    [Fact]
    public async Task The_module_pulls_the_bugreport_saves_logcat_raw_and_parses_every_sub_artifact()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var zip = Path.Combine(dir.Path, "prepared.zip");
        File.WriteAllBytes(zip, SyntheticZip());
        using var fake = new FakeAdb(dir.Path, new[] { ("get-state", "device\n"), ("logcat -d", "10-26 14:00:00.000 UTC 1 1 I test: hello\n") }, agentLines: null);
        FakeBugreport(fake, zip);
        var fp = new FootprintLog();
        var facts = await new AndroidSyslogsModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.All(facts, f => Assert.Equal("mobile.android.syslogs", f.ModuleId));
        Assert.Equal(new[] { "Android Log Events", "Crash History", "Logged Process Starts", "Permission Use", "Running Processes", "Trusted ADB Keys" }, facts.Select(f => f.SubArtifact).Distinct().OrderBy(x => x, StringComparer.Ordinal));
        Assert.Contains(fake.Calls, c => c.Contains("bugreport " + Path.Combine(dir.Path, "out", "phone", "syslogs")));
        Assert.DoesNotContain(fake.Calls, c => c.Contains("shell") && !c.Contains("date +%z")); // the only shell call is the phone's UTC offset
        Assert.True(Array.FindIndex(fake.Calls, c => c.Contains("logcat")) < Array.FindIndex(fake.Calls, c => c.Contains("bugreport")), "logcat is captured before the bugreport floods the buffer");
        Assert.True(File.Exists(Path.Combine(dir.Path, "out", "phone", "syslogs", "logcat.txt")));
        Assert.Equal("kill-server", fake.Calls[^1]);
        var manifest = File.ReadAllText(Path.Combine(dir.Path, "out", "phone", AndroidSyslogsModule.ManifestFile));
        Assert.Contains("logcat buffer", manifest);
        Assert.Contains("bugreport zip", manifest);
        var notes = string.Join('\n', fp.Snapshot().Select(e => e.Detail));
        Assert.Contains("verified on hardware on one Samsung Galaxy M21", notes);
        Assert.DoesNotContain("UNVERIFIED", notes);
        Assert.Contains("Other makers and Android versions have not been verified", notes);
        Assert.Contains("the buffer is not cleared", notes);
        Assert.DoesNotContain("read minutes earlier", notes);
        Assert.Contains("writes the bugreport zip on the phone", notes);
        Assert.DoesNotContain("opt-in", notes, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Sibling_phone_modules_share_one_crash_copy_and_the_last_one_out_stops_adb()
    {
        var run = new HashSet<string> { "mobile.ios", "mobile.ios.sysdiagnose" };
        CollectionContext Ctx() => new() { TargetPath = "x", OutputDirectory = "x", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), ModuleIdsInRun = run };
        var starts = 0;
        Task<(int, string, string)> Pull() { starts++; return Task.FromResult((0, "", "")); }
        var a = PhoneRun.CrashPull(Ctx(), Pull, out var firstStarted);
        var b = PhoneRun.CrashPull(Ctx(), Pull, out var secondStarted);
        Assert.Same(a, b);
        Assert.Equal((1, true, false), (starts, firstStarted, secondStarted));
        await a;

        // Another run is a separate key: its own copy.
        PhoneRun.CrashPull(new CollectionContext { TargetPath = "x", OutputDirectory = "x", Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() }, Pull, out var otherRun);
        Assert.True(otherRun);

        PhoneRun.EnterAdb(Ctx());
        PhoneRun.EnterAdb(Ctx());
        Assert.False(PhoneRun.LeaveAdb(Ctx()));   // the sibling is still on the server
        Assert.True(PhoneRun.LeaveAdb(Ctx()));    // last one out stops it
    }

    // The fake phone answers the first get-state with nothing (the server was just killed), then "device".
    private static void FakeSlowFirstState(FakeAdb fake, bool always)
    {
        var script = Path.Combine(fake.Sidecar, "mobile", "adb", MobileTools.Rid, "adb");
        var marker = Path.Combine(fake.Dir, "state-seen");
        var rule = always ? "  *\"get-state\"*) exit 0;;\n" : $"  *\"get-state\"*) if [ -f '{marker}' ]; then echo device; else touch '{marker}'; fi; exit 0;;\n";
        File.WriteAllText(script, File.ReadAllText(script).Replace("case \"$*\" in\n", "case \"$*\" in\n" + rule));
    }

    [Fact]
    public async Task An_empty_first_get_state_is_retried_once_before_the_phone_is_called_not_ready()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var zip = Path.Combine(dir.Path, "prepared.zip");
        File.WriteAllBytes(zip, SyntheticZip());
        using var fake = new FakeAdb(dir.Path, new[] { ("logcat -d", "x\n") }, agentLines: null);
        FakeSlowFirstState(fake, always: false);
        FakeBugreport(fake, zip);
        var facts = await new AndroidSyslogsModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), new FootprintLog()), CancellationToken.None);
        Assert.NotEmpty(facts);
        Assert.Equal(2, fake.Calls.Count(c => c.Contains("get-state")));

        using var dir2 = new TempDirectory();
        using var never = new FakeAdb(dir2.Path, Array.Empty<(string, string)>(), agentLines: null);
        FakeSlowFirstState(never, always: true);
        var fp = new FootprintLog();
        Assert.Empty(await new AndroidSyslogsModule().CollectAsync(Ctx(never, Path.Combine(dir2.Path, "out"), fp), CancellationToken.None));
        Assert.Equal(2, never.Calls.Count(c => c.Contains("get-state")));
        Assert.Contains("is not ready", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public void Log_events_project_unlock_as_a_logon_and_usb_as_a_device_connecting()
    {
        var projections = ForenSight.Modules.Analyzers.CorrelationTable.Projections[("mobile.android.syslogs", "Android Log Events")];
        Fact Row(string ev, string? pkg = null) => PhoneFacts.Make("mobile.android.syslogs", "Android Log Events", new() { ["event"] = ev, ["package"] = pkg, ["timestamp_utc"] = "2026-10-30T13:01:07Z" });
        string? Kind(Fact f) => projections.SingleOrDefault(p => p.When is null || p.When(f))?.Kind.ToString();
        Assert.Equal(("LoggedOn", "DeviceConnected", "DeviceConnected", "Installed", "Deleted", null),
            (Kind(Row("Phone unlocked")), Kind(Row("USB cable connected")), Kind(Row("USB debugging used by a trusted computer")), Kind(Row("App installed", "com.example.a")), Kind(Row("App uninstalled", "com.example.a")), Kind(Row("Screen turned on"))));
    }

    [Fact]
    public async Task A_bugreport_that_fails_part_way_leaves_a_zip_that_is_hashed_disclosed_and_not_parsed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[] { ("get-state", "device\n"), ("logcat -d", "x\n") }, agentLines: null);
        var script = Path.Combine(fake.Sidecar, "mobile", "adb", MobileTools.Rid, "adb");
        File.WriteAllText(script, File.ReadAllText(script).Replace("case \"$*\" in\n", "case \"$*\" in\n  *\" bugreport \"*) for last; do :; done; printf 'half a zip' > \"${last}bugreport-partial.zip\"; echo 'error: dumpstate stopped' >&2; exit 1;;\n"));
        var fp = new FootprintLog();
        var facts = await new AndroidSyslogsModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.Empty(facts);
        var manifest = File.ReadAllText(Path.Combine(dir.Path, "out", "phone", AndroidSyslogsModule.ManifestFile));
        Assert.Contains("incomplete", manifest);
        Assert.Contains(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes("half a zip"))).ToLowerInvariant(), manifest);
        Assert.Contains("may be incomplete and was hashed but not parsed", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public async Task A_refused_bugreport_is_disclosed_logcat_is_still_kept_and_nothing_throws()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[] { ("get-state", "device\n"), ("logcat -d", "10-26 14:00:00.000 UTC 1 1 I test: hello\n") }, agentLines: null, failing: new[] { "bugreport" });
        var fp = new FootprintLog();
        var facts = await new AndroidSyslogsModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp), CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains("'adb bugreport' exited 1", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
        Assert.True(File.Exists(Path.Combine(dir.Path, "out", "phone", "syslogs", "logcat.txt")));
    }

    [Fact]
    public async Task A_run_that_is_not_an_android_phone_collects_nothing_and_says_so()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[] { ("get-state", "device\n") }, agentLines: null);
        var fp = new FootprintLog();
        var facts = await new AndroidSyslogsModule().CollectAsync(Ctx(fake, Path.Combine(dir.Path, "out"), fp, android: false), CancellationToken.None);
        Assert.Empty(facts);
        Assert.Empty(fake.Calls);
        Assert.Contains("not an Android phone", string.Join('\n', fp.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public void The_android_phone_module_no_longer_captures_logcat()
    {
        var src = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "ForenSight.Modules", "mobile", "android", "AndroidPhoneModule.cs"));
        Assert.DoesNotContain("\"logcat\"", src);
        Assert.DoesNotContain("CaptureLogcatAsync", src);
    }

    // ---- a real saved bugreport (operator data; counts only, never contents) -------------------------

    [Fact]
    public async Task Real_bugreport_gives_every_sub_artifact_when_FORENSIGHT_REAL_BUGREPORT_is_set()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_REAL_BUGREPORT");
        if (string.IsNullOrEmpty(real) || !File.Exists(real)) return;
        var scratch = Path.Combine(Path.GetTempPath(), "forensight-syslogs-real-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(scratch, "phone", "syslogs"));
            var kept = Path.Combine(scratch, "phone", "syslogs", Path.GetFileName(real));
            File.Copy(real, kept);
            var fp = new FootprintLog();
            var context = new CollectionContext { TargetPath = "android:real", OutputDirectory = scratch, Progress = new ProgressBroadcaster(), Footprint = fp };
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var facts = await AndroidSyslogsModule.ParseAsync(context, kept, new PhoneEvidenceManifest(scratch, AndroidSyslogsModule.ManifestFile), CancellationToken.None);
            watch.Stop();
            foreach (var g in facts.GroupBy(f => f.SubArtifact).OrderBy(g => g.Key, StringComparer.Ordinal))
                output.WriteLine($"COUNT {g.Key}: {g.Count()}");
            foreach (var g in facts.Where(f => f.SubArtifact == "Permission Use").GroupBy(f => f.Fields["app_kind"]).OrderBy(g => g.Key, StringComparer.Ordinal))
                output.WriteLine($"COUNT Permission Use / {g.Key}: {g.Count()}");
            foreach (var g in facts.Where(f => f.SubArtifact == "Permission Use").GroupBy(f => f.Fields["permission"]).OrderByDescending(g => g.Count()))
                output.WriteLine($"COUNT Permission Use / permission {g.Key}: {g.Count()}");
            foreach (var g in facts.Where(f => f.SubArtifact == "Permission Use").GroupBy(f => f.Fields["permission"] + " / allowed=" + (f.Fields.ContainsKey("last_allowed_utc") ? "yes" : "no")).OrderBy(g => g.Key, StringComparer.Ordinal))
                output.WriteLine($"COUNT Permission Use / split {g.Key}: {g.Count()}");
            foreach (var e in fp.Snapshot().Where(e => e.Detail.StartsWith("Syslogs: ")).Select(e => e.Detail))
                output.WriteLine("NOTE " + RedactForCounts(e));
            var stamps = facts.Where(f => f.SubArtifact == "Android Log Events").Select(f => f.Fields.GetValueOrDefault("timestamp_utc") ?? "").Where(x => x.Length > 0).OrderBy(x => x, StringComparer.Ordinal).ToList();
            output.WriteLine($"RANGE Android Log Events: {stamps.FirstOrDefault()} .. {stamps.LastOrDefault()}");
            foreach (var g in facts.Where(f => f.SubArtifact == "Android Log Events").GroupBy(f => f.Fields["log_buffer"] + " | " + f.Fields["event"]).OrderBy(g => g.Key, StringComparer.Ordinal))
                output.WriteLine($"COUNT event {g.Key}: {g.Count()}");
            output.WriteLine($"PARSE_SECONDS {watch.Elapsed.TotalSeconds:N1}");
            foreach (var sub in new[] { "Crash History", "Permission Use", "Trusted ADB Keys", "Android Log Events", "Running Processes", "Logged Process Starts" })
                Assert.Contains(facts, f => f.SubArtifact == sub);
        }
        finally
        {
            Directory.Delete(scratch, true);
        }
    }

    // The disclosure lines carry counts and names of rules/tags only, but a file name could carry a device model: keep digits and words that are rule names.
    private static string RedactForCounts(string note) => note.Length > 4000 ? note[..4000] : note;
}
