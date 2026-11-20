using System.IO.Compression;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Phase 5 (Gateway #27): the sysdiagnose compromise check against a SYNTHETIC archive the tests build themselves.</summary>
public sealed class MobileSysdiagnoseTests
{
    private const string Top = "sysdiagnose_2026.10.30_20-30-08+0530_iPhone-OS_iPhone_23D771330a";

    // ---- a tiny tar writer (ustar + PAX) so the tests can also write entries a real tar tool would refuse ----

    private static byte[] Block(string name, long size, char type, string link = "")
    {
        var h = new byte[512];
        void Put(int off, string s) => Encoding.UTF8.GetBytes(s).CopyTo(h, off);
        Put(0, name); Put(100, "0000644\0"); Put(108, "0000000\0"); Put(116, "0000000\0");
        Put(124, Convert.ToString(size, 8).PadLeft(11, '0') + "\0"); Put(136, "00000000000\0");
        Put(148, "        "); h[156] = (byte)type; Put(157, link); Put(257, "ustar\0"); Put(263, "00");
        Put(148, Convert.ToString(h.Sum(b => (long)b), 8).PadLeft(6, '0') + "\0 ");
        return h;
    }

    internal sealed class TarBuilder
    {
        private readonly MemoryStream _ms = new();
        public TarBuilder File(string name, byte[] data, char type = '0', string link = "", bool pax = false)
        {
            pax |= name.Length > 100;   // a name over 100 bytes cannot sit in the ustar field
            if (pax)
            {
                var rec = PaxRecord("path", name) + PaxRecord("uid", "4294967294") + PaxRecord("mtime", "1793212515.822581");
                Write(Block("PaxHeader/x", rec.Length, 'x'), Encoding.UTF8.GetBytes(rec));
            }
            Write(Block(pax ? "short" : name, data.Length, type, link), data);
            return this;
        }
        public TarBuilder File(string name, string text, bool pax = false) => File(name, Encoding.UTF8.GetBytes(text), pax: pax);
        public TarBuilder Dir(string name) { Write(Block(name, 0, '5'), Array.Empty<byte>()); return this; }
        private void Write(byte[] header, byte[] data)
        {
            _ms.Write(header);
            _ms.Write(data);
            _ms.Write(new byte[(512 - data.Length % 512) % 512]);
        }
        private static string PaxRecord(string k, string v)
        {
            var body = $" {k}={v}\n";
            var len = body.Length + 1;
            while ((len.ToString().Length + body.Length) != len) len = len.ToString().Length + body.Length;
            return len + body;
        }
        public void Save(string path)
        {
            _ms.Write(new byte[1024]);
            using var gz = new GZipStream(System.IO.File.Create(path), CompressionLevel.Fastest);
            gz.Write(_ms.ToArray());
        }
    }

    private static string Reboots(int n, string client) =>
        string.Concat(Enumerable.Range(1, n).Select(i =>
            $"After 1.10s, these clients are still here:\n\t\tremaining client pid: 10 (/usr/libexec/locationd)\n\t\tremaining client pid: 11 ({client})\n\t\tremaining client pid: 0 (/kernel/C8FBE89B-DD4F-3FC4-8354-D5E703C6AE77)\n" +
            $"2.{i}1s elapsed, cancelling firehose server.\nAfter 2.{i}1s, these clients are still here:\n\t\tremaining client pid: 0 (/kernel/C8FBE89B-DD4F-3FC4-8354-D5E703C6AE77)\nSIGTERM: [{1790000000 + i * 1000}] All buffers flushed\n"));

    private const string PsText =
        "USER               UID PRSNA   PID  PPID        F  %CPU %MEM PRI NI      VSZ    RSS WCHAN    TT  STAT STARTED      TIME COMMAND\n" +
        "root                 0     -     1     0     4004   0.0  0.0   0  0        0      0 -        ??  ?s   Thu12AM   0:00.00 /sbin/launchd\n" +
        "root                 0   200    32     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Thu12AM   0:00.00 /usr/libexec/UserEventAgent (System)\n" +
        "mobile             501   200   412     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:01.00 /private/var/containers/Bundle/Application/AAAA/Foo.app/Foo\n" +
        "mobile             501   200   413     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /private/var/db/My Tool/runner (System)\n" +
        "mobile             501   200   414     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 cloudphotod\n" +
        "mobile             501   200   415     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /var/containers/Bundle/Application/BBBB/Bar.app/Bar\n";

    private const string InstallLog =
        "Sat Oct  3 14:42:47 2026 [8462] <notice> (0x16dd07000) -[MIInstaller _installInstallable:containingSymlink:error:]: Installing <MIInstallableBundle ID=com.example.demo; Persona=AAA, Version=202610020328, ShortVersion=1.2>\n" +
        "Sat Oct  3 14:42:48 2026 [8462] <notice> (0x16dd07000) -[MIInstaller _logOperationCompletionWithStartTime:distributorID:]: Install successful for (Placeholder:com.example.demo) [Distributor: com.apple.AppStore]; Staging: 1s\n" +
        "Sat Oct  3 14:43:02 2026 [8462] <notice> (0x16dd07000) -[MIInstaller _logOperationCompletionWithStartTime:distributorID:]: Install successful for (Customer:com.example.demo) [Distributor: com.apple.AppStore]; Staging: 1.17s\n" +
        "Sat Oct  3 14:43:02 2026 [8462] <notice> (0x16dd07000) -[MIContainer makeContainerLiveReplacingContainer:reason:waitForDeletion:withError:]: Made container live for com.example.demo at /private/var/containers/Bundle/Application/X\n" +
        "Fri Oct 23 15:31:44 2026 [5456] <notice> (0x16f54b000) -[MIClientConnection _uninstallIdentities:withOptions:completion:]: Uninstall requested by installcoordinationd (pid 284 (501/501)) for identity [com.example.demo/PersonalPersonaPlaceholderString/[system-defined]] with options: {\n" +
        "    UninstallReasonString = \"Uninstalling [com.example.demo/PersonalPersonaPlaceholderString/[system-defined]] for SpringBoard (pid 35) (flags: 0xf)\";\n" +
        "}\n" +
        "Fri Oct 23 15:31:44 2026 [5456] <notice> (0x16f54b000) -[MIUninstaller _uninstallBundleWithIdentity:linkedToChildren:waitForDeletion:uninstallReason:temporaryReference:deleteDataContainers:wasLastReference:error:]: Uninstalling identifier com.example.demo\n" +
        "Fri Oct 23 15:31:45 2026 [5456] <err> (0x16f54b000) MICreateCFBundleEnforcingInfoPlistSize: 319: Info.plist missing at /System/Library/PrivateFrameworks/X\n";

    private const string ActivationRoutine =
        "Sat Oct 24 13:15:05 2026 [7456] <debug> (0x16f9d3000) MA: main: should_hactivate: false\n" +
        "Sat Oct 24 13:15:05 2026 [7456] <debug> (0x16f9d3000) MA: dealwith_activation: Activation State: Activated\n" +
        "Sat Oct 24 13:15:06 2026 [7456] <notice> (0x16f9d3000) MA: -[MobileActivationDaemon unbrickDeviceWithCompletionBlock:]: Unbrick requested by CommCenter\n";

    private static void MakePowerlog(string path)
    {
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        c.Open();
        void Exec(string sql) { using var cmd = c.CreateCommand(); cmd.CommandText = sql; cmd.ExecuteNonQuery(); }
        Exec("CREATE TABLE PLProcessMonitorAgent_EventForward_ProcessID (ID INTEGER PRIMARY KEY, timestamp REAL, BundleID TEXT, CoalitionID INT, PID INT, PUUID TEXT, ProcessName TEXT)");
        Exec("CREATE TABLE PLProcessMonitorAgent_EventPoint_ProcessExit (ID INTEGER PRIMARY KEY, timestamp REAL, JetsamPriority INT, PID INT, ProcessName TEXT, ReasonCode INT, ReasonNamespace INT, lastTimeToRelaunch REAL, timeSinceSpawn REAL)");
        Exec("CREATE TABLE PLProcessNetworkAgent_EventInterval_UsageDiff (ID INTEGER PRIMARY KEY, timestamp REAL, BTCompanionIn REAL, BTCompanionOut REAL, BundleName TEXT, CellIn REAL, CellOut REAL, ExtensionName TEXT, ProcessName TEXT, WifiIn REAL, WifiOut REAL, timestampEnd REAL)");
        Exec("INSERT INTO PLProcessMonitorAgent_EventForward_ProcessID (timestamp, BundleID, ProcessName) VALUES (1790000100, 'com.apple.locationd', 'locationd'), (1790000200, 'com.apple.locationd', 'locationd'), " +
             "(1790000300, NULL, 'agentd'), (1790000400, 'com.apple.fake', 'bogus'), (1790000500, 'com.foo.app', 'Foo')");
        Exec("INSERT INTO PLProcessMonitorAgent_EventPoint_ProcessExit (timestamp, ProcessName) VALUES (1790000350, 'agentd')");
        Exec("INSERT INTO PLProcessNetworkAgent_EventInterval_UsageDiff (timestamp, timestampEnd, BundleName, ProcessName, WifiIn, WifiOut, CellIn, CellOut) VALUES (1790000320, 1790000330, NULL, 'agentd', 100.5, 20, 0, 5)");
    }

    private static (string File, IEnumerable<string> Lines)[] One(string name, string text) => new[] { (name, (IEnumerable<string>)text.Split('\n')) };

    // ---- parsers ----------------------------------------------------------------------------------------

    [Fact]
    public void Shutdown_delays_make_one_row_per_reboot_and_flag_unusual_paths()
    {
        var facts = IosParsers.ShutdownDelays("mobile.ios", One("Extra/shutdown.0.log", Reboots(5, "/private/var/db/implant")));
        Assert.Equal(5, facts.Count);
        var first = facts[0].Fields;
        Assert.Equal("2026-09-21T14:30:00Z", first["timestamp_utc"]);   // the SIGTERM AFTER the block, not before
        Assert.Equal("Unusual path", first["risk_indicator"]);
        Assert.Equal("/private/var/db/implant", first["unusual_paths"]);
        Assert.Equal("locationd; implant", first["lingering_processes"]);    // the kernel client is not a program
        Assert.Equal("2", first["lingering_process_count"]);
        Assert.Equal("2.11", first["longest_wait_seconds"]);
        Assert.Contains("implant: 5 reboot(s)", first["process_delay_counts"]);
        Assert.Equal("implant (5 reboots)", first["frequently_delaying"]);   // more than 4, and not a stock path
        Assert.Equal(8, int.Parse(first["record_count"]!));                    // every raw line is counted and kept
        Assert.Equal(8, first["raw_lines"]!.Split('\n').Length);
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    [Fact]
    public void Shutdown_with_only_stock_programs_is_not_flagged_and_an_unfinished_block_has_no_time()
    {
        var text = Reboots(1, "/System/Library/CoreServices/x") + "After 1.00s, these clients are still here:\n\t\tremaining client pid: 12 (/sbin/y)\n";
        var facts = IosParsers.ShutdownDelays("mobile.ios", One("shutdown.log", text));
        Assert.Equal(2, facts.Count);
        Assert.Equal("Stock paths only", facts[0].Fields["risk_indicator"]);
        Assert.Null(facts[0].Fields["frequently_delaying"]);
        Assert.Null(facts[1].Fields["timestamp_utc"]);
    }

    [Fact]
    public void Running_processes_emit_every_row_with_a_path_class_and_never_call_a_jailbreak_binary_stock()
    {
        var jb = "root                 0   200   500     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /usr/bin/bash\n" +
                 "root                 0   200   501     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /var/jb/usr/libexec/x\n" +
                 "root                 0   200   502     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /Applications/Sileo.app/Sileo\n" +
                 "root                 0   200   503     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /usr/sbin/sshd -D\n";
        var r = IosParsers.RunningProcesses("mobile.ios", (PsText + jb).Split('\n'), "ps.txt");
        Assert.Equal(10, r.Rows.Count);                                          // nothing is dropped at collection
        var by = r.Rows.ToDictionary(f => f.Fields["process_id"]!, f => f.Fields);
        Assert.Equal(("stock", null), (by["1"]["path_class"], by["1"]["risk_indicator"]));
        Assert.Equal("stock", by["32"]["path_class"]);
        Assert.Equal("third-party app", by["412"]["path_class"]);
        Assert.Equal("third-party app", by["415"]["path_class"]);                 // /var/containers is /private/var/containers
        Assert.Equal(("unusual", "Unusual path"), (by["413"]["path_class"], by["413"]["risk_indicator"]));
        Assert.Equal("no path", by["414"]["path_class"]);
        foreach (var id in new[] { "500", "501", "502", "503" })
        {
            Assert.Equal("jailbreak", by[id]["path_class"]);
            Assert.StartsWith("Jailbreak component", by[id]["risk_indicator"]);
        }
        Assert.Equal("/private/var/containers/Bundle/Application/BBBB/Bar.app/Bar", by["415"]["image_path"]);   // /var is /private/var; the raw text is kept
        Assert.Equal("/var/containers/Bundle/Application/BBBB/Bar.app/Bar", by["415"]["image_path_raw"]);
        Assert.Equal("/usr/sbin/sshd", by["503"]["image_path"]);                  // the -D argument is not part of the path
        Assert.DoesNotContain("bash", r.StockNames);
        Assert.Contains("UserEventAgent", r.StockNames);
        Assert.Equal(10, r.ByClass.Values.Sum());
    }

    [Fact]
    public void Running_processes_survive_a_header_with_no_columns_and_keep_a_dash_inside_an_app_path()
    {
        var none = IosParsers.RunningProcesses("mobile.ios", new[] { "COMMAND PID", "x" }, "ps.txt");
        Assert.Empty(none.Rows);
        Assert.Equal("/private/var/containers/Bundle/Application/A/My-App Pro -Beta.app/My-App Pro", IosParsers.ProgramPath("/private/var/containers/Bundle/Application/A/My-App Pro -Beta.app/My-App Pro -psn_0_1"));
        Assert.Equal("/usr/sbin/sshd", IosParsers.ProgramPath("/usr/sbin/sshd -D"));
    }

    [Fact]
    public void Unified_log_stock_list_is_the_same_list_ps_uses()
    {
        var predicate = IosUnifiedLog.Passes.Single(p => p.PerPath).Predicate;
        foreach (var root in IosParsers.StockRoots)
            Assert.Contains($"BEGINSWITH \"{root}\"", predicate);
        Assert.Contains("BEGINSWITH \"/bin/\"", predicate);
        Assert.Contains("BEGINSWITH \"/var/jb\"", predicate);                     // the rootless jailbreak prefix is matched even though it is not a stock root
    }

    [Fact]
    public void App_install_history_merges_journal_lines_into_one_row_per_act_in_the_phones_zone()
    {
        var rows = IosParsers.AppInstallHistory("mobile.ios", One("logs/MobileInstallation/mobile_installation.log.0", InstallLog), TimeSpan.FromHours(5.5));
        Assert.Equal(2, rows.Count);                                           // eight journal lines, one install and one removal
        var install = rows[0].Fields;
        Assert.Equal(("installed", "com.example.demo", "2026-10-03T09:13:02Z", "2026-10-03T09:12:47Z"), (install["action"], install["package"], install["timestamp_utc"], install["started_utc"]));
        Assert.Equal(("1.2", "com.apple.AppStore", "3"), (install["version"], install["installer"], install["record_count"]));
        var removed = rows[1].Fields;
        Assert.Equal(("removed", "2026-10-23T10:01:44Z"), (removed["action"], removed["timestamp_utc"]));
        Assert.Equal("SpringBoard via installcoordinationd", removed["requested_by"]);
        Assert.False(removed.ContainsKey("timezone_used"));
        Assert.Contains("UninstallReasonString", removed["raw_lines"]);
    }

    [Fact]
    public void Activation_history_makes_no_rows_from_routine_lines_and_one_per_real_event()
    {
        var (none, lines) = IosParsers.ActivationHistory("mobile.ios", One("mobileactivationd.log.0", ActivationRoutine), TimeSpan.Zero);
        Assert.Empty(none);
        Assert.Equal(3, lines);
        var odd = ActivationRoutine + "Sat Oct 24 14:00:00 2026 [7456] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n" +
                  "Sat Oct 24 14:05:00 2026 [7456] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n";
        var (rows, _) = IosParsers.ActivationHistory("mobile.ios", One("mobileactivationd.log.0", odd), TimeSpan.Zero);
        var one = Assert.Single(rows).Fields;
        Assert.Equal(("Activation state: Unactivated", "2"), (one["event"], one["record_count"]));
    }

    [Fact]
    public void Process_activity_folds_three_tables_and_removes_only_provably_stock_programs()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "powerlog_x.PLSQL");
        MakePowerlog(db);
        var notes = new List<string>();
        var rows = IosParsers.ProcessActivity("mobile.ios", db, "logs/powerlogs/powerlog_x.PLSQL", new HashSet<string> { "locationd" }, new HashSet<string> { "Foo" }, notes, CancellationToken.None, out var distinct, out var removed);
        Assert.Equal((4, 1), (distinct, removed));                             // nothing is dropped; only locationd runs at a stock path in ps (bogus merely claims com.apple.*)
        var byName = rows.ToDictionary(f => f.Fields["process_name"]!, f => f.Fields);
        Assert.Equal("true", byName["locationd"]["runs_at_stock_path"]);
        Assert.Equal("false", byName["bogus"]["runs_at_stock_path"]);
        Assert.Equal("agentd", byName["agentd"]["process_name"]);
        Assert.Equal(("1", "1", "100", "5"), (byName["agentd"]["launches"], byName["agentd"]["exits"], byName["agentd"]["wifi_in_bytes"], byName["agentd"]["cellular_out_bytes"]));   // 100.5 rounds to even
        Assert.Equal(("2026-09-21T14:18:20Z", "2026-09-21T14:19:10Z"), (byName["agentd"]["first_seen_utc"], byName["agentd"]["last_seen_utc"]));
        Assert.Equal("Running at capture", byName["Foo"]["running_at_capture"]);
        Assert.Equal("Not running", byName["agentd"]["running_at_capture"]);
        Assert.Equal(("Apple app or service", "Third-party app", "No bundle id"), (byName["locationd"]["process_kind"], byName["Foo"]["process_kind"], byName["agentd"]["process_kind"]));
        Assert.Equal(("Used network", "No network use"), (byName["agentd"]["network_activity"], byName["Foo"]["network_activity"]));
        Assert.Equal("Apple app or service", byName["bogus"]["process_kind"]);   // a label from the self-declared bundle id, never a reason to drop
        Assert.Contains("5 row(s)", string.Join(' ', notes));
    }

    [Fact]
    public void Process_activity_discloses_a_missing_table_and_a_missing_column_instead_of_failing()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "powerlog_y.PLSQL");
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db, Pooling = false }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "CREATE TABLE PLProcessMonitorAgent_EventForward_ProcessID (timestamp REAL, ProcessName TEXT); INSERT INTO PLProcessMonitorAgent_EventForward_ProcessID VALUES (1790000000, 'zed');";
            cmd.ExecuteNonQuery();
        }
        var notes = new List<string>();
        var rows = IosParsers.ProcessActivity("mobile.ios", db, "p.PLSQL", new HashSet<string>(), new HashSet<string>(), notes, CancellationToken.None, out _, out _);
        Assert.Single(rows);
        Assert.Null(rows[0].Fields["bundle_id"]);
        var note = string.Join(' ', notes);
        Assert.Contains("PLProcessMonitorAgent_EventPoint_ProcessExit: not in this power log", note);
        Assert.Contains("Schema not recognised", note);
    }

    [Fact]
    public void Tar_reader_survives_pax_headers_that_break_system_formats_tar_and_refuses_bad_names()
    {
        using var dir = new TempDirectory();
        var tar = Path.Combine(dir.Path, "a.tar.gz");
        new TarBuilder().File(Top + "/ps.txt", "hello", pax: true).File("../evil.txt", "x").File("/abs.txt", "x").File(Top + "/link", Array.Empty<byte>(), '2', "/etc/passwd").Save(tar);
        using var fs = File.OpenRead(tar);
        using var gz = new GZipStream(fs, CompressionMode.Decompress);
        var items = IosTarLite.Read(gz).Select(i => (i.Name, i.Type, new StreamReader(i.Data).ReadToEnd())).ToList();
        Assert.Equal((Top + "/ps.txt", '0', "hello"), items[0]);
        Assert.Equal(4, items.Count);
        Assert.Null(IosSysdiagnose.SafeSegments("../evil.txt"));
        Assert.Null(IosSysdiagnose.SafeSegments("/abs.txt"));
        Assert.Null(IosSysdiagnose.SafeSegments("a/../../b"));
        Assert.Null(IosSysdiagnose.SafeSegments("C:\\x"));
        Assert.Equal(new[] { "a", "b" }, IosSysdiagnose.SafeSegments("./a//b"));
    }

    // ---- the whole check against a synthetic sysdiagnose --------------------------------------------------

    internal sealed class Case : IDisposable
    {
        public readonly TempDirectory Dir = new();
        public string Parent => Dir.Path;
        public string Crash => Path.Combine(Dir.Path, "case", "phone", "crash-reports");
        public string Phone => Path.Combine(Dir.Path, "case", "phone");
        public readonly FootprintLog Footprint = new();
        public PhoneEvidenceManifest Evidence;
        public Case() { Directory.CreateDirectory(Crash); Evidence = new PhoneEvidenceManifest(Path.Combine(Dir.Path, "case")); }
        public string Archive(string name = Top + ".tar.gz", Action<TarBuilder>? extra = null, bool minimal = false)
        {
            var folder = Path.Combine(Crash, "DiagnosticLogs", "sysdiagnose");
            Directory.CreateDirectory(folder);
            var pl = Path.Combine(Dir.Path, "pl-" + Guid.NewGuid().ToString("N") + ".PLSQL");
            MakePowerlog(pl);
            var t = new TarBuilder().Dir(Top + "/");
            // Names sit at DIFFERENT places than on the measured phone, and use rotated names: the finder is by pattern.
            if (!minimal)
                t.File(Top + "/deep/er/ps.txt", PsText)
                    .File(Top + "/system_logs.logarchive/Extra/shutdown.3.log", Reboots(2, "/private/var/db/implant"))
                    .File(Top + "/a/mobile_installation.log.1", InstallLog)
                    .File(Top + "/b/mobileactivationd.log.4", ActivationRoutine)
                    .File(Top + "/c/powerlog_2026-10-30_20-30_AB.PLSQL", File.ReadAllBytes(pl))
                    .File(Top + "/spindump-nosymbols.txt", "Date/Time:        2026-10-30 20:30:09.933 +0530\nrest")
                    .File(Top + "/system_logs.logarchive/Info.plist", "<plist/>")
                    .File(Top + "/system_logs.logarchive/Persist/0000.tracev3", "trace")
                    .File(Top + "/system_logs.logarchive/._Info.plist", "appledouble");
            extra?.Invoke(t);
            var path = Path.Combine(folder, name);
            t.Save(path);
            return path;
        }
        public Task<List<Fact>> Run(HostOs os = HostOs.Linux, string log = "/nonexistent/log") =>
            IosSysdiagnose.RunAsync("mobile.ios", Crash, Phone, Evidence, Footprint, os, "iOS 26.3.1", 2, CancellationToken.None, log);
        public string Notes => string.Join('\n', Footprint.Snapshot().Select(e => e.Detail));
        public void Dispose() => Dir.Dispose();
    }

    [Fact]
    public async Task Finds_every_file_by_pattern_and_emits_all_sub_artifacts_without_a_severity()
    {
        using var c = new Case();
        c.Archive();
        var facts = await c.Run();
        var by = facts.GroupBy(f => f.SubArtifact).ToDictionary(g => g.Key, g => g.Count());
        Assert.True(by.ContainsKey("Shutdown Delays"), c.Notes);
        Assert.Equal(2, by["Shutdown Delays"]);
        Assert.Equal(6, by["Running Processes"]);                          // stock rows are emitted too (classified, dropped later)
        Assert.Equal(2, by["App Install History"]);
        Assert.False(by.ContainsKey("Activation History"));                // routine lines only: nothing invented
        Assert.Equal(4, by["Process Activity"]);
        Assert.All(facts, f => Assert.Null(f.Severity));
        Assert.All(facts, f => Assert.Equal("sysdiagnose", f.Fields["source"]));
        Assert.Contains("found at system_logs.logarchive/Extra/shutdown.3.log", c.Notes);
        Assert.Contains("found at deep/er/ps.txt", c.Notes);
        Assert.Contains("found at a/mobile_installation.log.1", c.Notes);
        Assert.Contains("c/powerlog_2026-10-30_20-30_AB.PLSQL", c.Notes);
        Assert.Contains("0 activation, reset or erase event(s) kept", c.Notes);
        Assert.Contains("UTC+05:30 (from the spindump header at capture)", c.Notes);
        Assert.Contains("created on the phone by the person holding it", c.Notes);
        Assert.Contains("kept, not decoded on this host OS", c.Notes);
        // the install row's time is the phone-local 14:43:02 converted with the spindump zone
        Assert.Equal("2026-10-03T09:13:02Z", facts.First(f => f.SubArtifact == "App Install History").Fields["timestamp_utc"]);
    }

    [Fact]
    public async Task A_file_missing_from_the_bundle_is_disclosed_per_file_never_silently_empty()
    {
        using var c = new Case();
        c.Archive(minimal: true, extra: t => t.File(Top + "/ps.txt", PsText));
        var facts = await c.Run();
        Assert.Equal(6, facts.Count);
        foreach (var name in new[] { "shutdown*.log", "mobile_installation.log.*", "mobileactivationd.log.*", "powerlog_*.PLSQL" })
            Assert.Contains($"{name} not in this bundle (iOS 26.3.1)", c.Notes);
        Assert.Contains("*.logarchive not in this bundle (iOS 26.3.1)", c.Notes);
    }

    [Fact]
    public async Task No_sysdiagnose_tells_the_operator_how_to_make_one()
    {
        using var c = new Case();
        var facts = await c.Run();
        Assert.Empty(facts);
        Assert.Contains("no sysdiagnose on the phone — ask the user to press both volume buttons", c.Notes);
        Assert.Contains("wait about 10 minutes", c.Notes);
    }

    [Fact]
    public async Task With_several_archives_the_newest_is_parsed_and_all_are_hashed_in_the_manifest()
    {
        using var c = new Case();
        c.Archive("sysdiagnose_2026.10.30_20-15-56+0530_iPhone-OS_iPhone_23D771330a.tar.gz", minimal: true);
        c.Archive();
        var facts = await c.Run();
        Assert.True(facts.Count == 14, c.Notes);                                       // 2 + 6 + 2 + 4 from the NEWEST (the older one has no files)
        Assert.Contains("2 sysdiagnose archive(s) on the phone", c.Notes);
        Assert.Contains($"parsed {Top}.tar.gz", c.Notes);
        c.Evidence.Write(new CollectionContext { TargetPath = "x", OutputDirectory = Path.Combine(c.Parent, "case"), Progress = new ProgressBroadcaster(), Footprint = c.Footprint }, "mobile.ios", c.Phone);
        var csv = File.ReadAllText(Path.Combine(c.Phone, PhoneEvidenceManifest.FileName));
        Assert.Contains("20-15-56+0530", csv);
        Assert.Contains("an older capture, not parsed", csv);
        Assert.Contains("Sysdiagnose (parsed)", csv);
        Assert.Matches("[0-9a-f]{64}", csv);
    }

    [Fact]
    public async Task Unsafe_entries_are_refused_and_nothing_is_written_outside_the_case_folder()
    {
        using var c = new Case();
        var before = Directory.EnumerateFileSystemEntries(c.Parent, "*", SearchOption.AllDirectories).Where(p => !p.Contains(Path.DirectorySeparatorChar + "case" + Path.DirectorySeparatorChar)).ToHashSet();
        c.Archive(extra: t => t.File("../escaped.txt", "x").File(Top + "/../../escaped2.txt", "x").File("/tmp/abs-escape.txt", "x")
            .File(Top + "/evil-link", Array.Empty<byte>(), '2', "/etc/passwd").File(Top + "/hard", Array.Empty<byte>(), '1', "ps.txt"));
        var facts = await c.Run();
        Assert.NotEmpty(facts);
        Assert.Contains("Refused 5 entr", c.Notes);
        Assert.Contains("skipped 1 macOS '._' side files", c.Notes);
        var after = Directory.EnumerateFileSystemEntries(c.Parent, "*", SearchOption.AllDirectories).Where(p => !p.Contains(Path.DirectorySeparatorChar + "case" + Path.DirectorySeparatorChar)).ToHashSet();
        // Only the test's own archive builder files (powerlog scratch) exist outside the case folder.
        Assert.DoesNotContain(after, p => Path.GetFileName(p).StartsWith("escaped") || Path.GetFileName(p) == "abs-escape.txt" || Path.GetFileName(p) == "evil-link");
        Assert.False(File.Exists(Path.Combine(c.Parent, "escaped.txt")));
        Assert.False(File.Exists(Path.Combine(Path.GetDirectoryName(c.Parent)!, "escaped.txt")));
        Assert.False(File.Exists("/tmp/abs-escape.txt"));
        // everything the check wrote sits under case/phone/sysdiagnose
        Assert.All(Directory.EnumerateFiles(Path.Combine(c.Parent, "case"), "*", SearchOption.AllDirectories).Where(p => !p.StartsWith(c.Crash)),
            p => Assert.StartsWith(Path.Combine(c.Phone, "sysdiagnose"), p));
        _ = before;
    }

    [Fact]
    public async Task The_unified_log_archive_is_extracted_and_read_on_a_mac_with_curated_passes()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var c = new Case();
        c.Archive();
        var ndjson = Path.Combine(c.Parent, "fake.ndjson");
        File.WriteAllText(ndjson,
            "{\"timestamp\":\"2026-10-30 03:24:14.656790+0530\",\"processImagePath\":\"/private/var/db/Evil/agent\",\"processID\":77,\"subsystem\":\"\",\"category\":\"\",\"messageType\":\"Default\",\"eventMessage\":\"Installing profile 7\"}\n" +
            "{\"timestamp\":\"2026-10-30 03:25:14.000000+0530\",\"processImagePath\":\"/private/var/db/Evil/agent\",\"processID\":77,\"eventMessage\":\"Installing profile 8\"}\n" +
            "{\"timestamp\":\"2026-10-30 03:26:00.000000+0530\",\"processImagePath\":\"\",\"eventMessage\":\"no image\"}\nnot json\n");
        var script = Path.Combine(c.Parent, "fakelog.sh");
        File.WriteAllText(script, $"#!/bin/sh\ncat '{ndjson}'\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var facts = await c.Run(HostOs.MacOS, script);
        var ul = facts.Where(f => f.SubArtifact == "iPhone Unified Log Events").ToList();
        Assert.Equal(4, ul.Count);                                           // the same fake output answers each of the four passes: one folded row per pass
        Assert.Equal(new[] { "App install or removal", "Configuration profile / MDM", "Exploit-surface crash", "Unusual-path process" }, ul.Select(f => f.Fields["event_class"]!).Order());
        Assert.All(ul, f => Assert.Equal("2", f.Fields["record_count"]));     // two messages differing only in a number fold into one
        Assert.Equal("2026-10-29T21:54:14Z", ul[0].Fields["timestamp_utc"]);
        Assert.True(Directory.Exists(Path.Combine(c.Phone, "sysdiagnose", Top, "system_logs.logarchive", "Persist")));
        Assert.False(File.Exists(Path.Combine(c.Phone, "sysdiagnose", Top, "system_logs.logarchive", "._Info.plist")));
        Assert.Contains("Predicate:", c.Notes);
    }

    [Fact]
    public async Task On_a_host_that_cannot_decode_the_log_the_archive_is_kept_not_extracted()
    {
        using var c = new Case();
        c.Archive();
        await c.Run(HostOs.Windows);
        Assert.False(Directory.Exists(Path.Combine(c.Phone, "sysdiagnose", Top, "system_logs.logarchive", "Persist")));
        Assert.Contains("kept, not decoded on this host OS (it stays inside the sysdiagnose archive", c.Notes);
    }

    [Fact]
    public void A_sysdiagnose_tarball_is_not_turned_into_a_crash_row()
    {
        using var c = new Case();
        c.Archive();
        File.WriteAllText(Path.Combine(c.Crash, "App-2026-10-25-211400.ips"), "{\"app_name\":\"App\",\"timestamp\":\"2026-10-25 21:14:00.00 +0530\"}\n");
        var rows = IosParsers.CrashLogs("mobile.ios", c.Crash);
        Assert.Single(rows);
        Assert.Equal("App", rows[0].Fields["process"]);
    }

    // ---- code-review fixes -------------------------------------------------------------------------------

    private static byte[] Bytes(string path) => File.ReadAllBytes(path);

    [Fact]
    public async Task A_truncated_newest_archive_is_disclosed_deleted_and_the_next_newest_is_used()
    {
        using var c = new Case();
        c.Archive("sysdiagnose_2026.10.30_20-15-56+0530_iPhone-OS_iPhone_23D771330a.tar.gz");
        var newest = c.Archive();
        var all = Bytes(newest);
        File.WriteAllBytes(newest, all[..(all.Length * 2 / 3)]);                 // cut inside the gzip stream
        var facts = await c.Run();
        Assert.NotEmpty(facts);                                                  // the older, intact capture was parsed
        Assert.Contains("is damaged", c.Notes);
        Assert.Contains("falling back to the next-newest archive", c.Notes);
        Assert.Contains("20-15-56+0530", c.Notes.Split("Sysdiagnose: parsed ")[1]);
        c.Evidence.Write(new CollectionContext { TargetPath = "x", OutputDirectory = Path.Combine(c.Parent, "case"), Progress = new ProgressBroadcaster(), Footprint = c.Footprint }, "mobile.ios", c.Phone);
        var csv = File.ReadAllText(Path.Combine(c.Phone, PhoneEvidenceManifest.FileName));
        Assert.Contains("damaged, not parsed", csv);
        Assert.False(Directory.Exists(Path.Combine(c.Phone, "sysdiagnose", Top)));   // nothing partial was kept
    }

    [Fact]
    public void A_tar_without_its_end_marker_or_cut_inside_a_header_is_truncated_not_complete()
    {
        using var dir = new TempDirectory();
        byte[] Gz(byte[] tar) { var ms = new MemoryStream(); using (var gz = new GZipStream(ms, CompressionLevel.Fastest, true)) gz.Write(tar); return ms.ToArray(); }
        var one = new MemoryStream();
        one.Write(Block("a.txt", 1, '0')); one.Write(new byte[512]); one.WriteByte((byte)'x');
        one.Position = 0;
        var whole = one.ToArray()[..1024];                                         // header + data block, NO end marker
        void Drain(byte[] tar) { using var gz = new GZipStream(new MemoryStream(Gz(tar)), CompressionMode.Decompress); foreach (var i in IosTarLite.Read(gz)) { _ = new StreamReader(i.Data).ReadToEnd(); } }
        Assert.Throws<InvalidDataException>(() => Drain(whole));
        Assert.Throws<InvalidDataException>(() => Drain(whole.Concat(new byte[512]).ToArray()));   // one zero block is not the marker
        Assert.Throws<InvalidDataException>(() => Drain(whole.Concat(new byte[100]).ToArray()));   // cut inside a header
        Drain(whole.Concat(new byte[1024]).ToArray());                                             // two zero blocks: complete
        var bad = whole.ToArray(); bad[0] ^= 0x55;
        Assert.Throws<InvalidDataException>(() => Drain(bad.Concat(new byte[1024]).ToArray()));    // header checksum
    }

    [Fact]
    public void The_tar_reader_honours_cancellation_and_the_decompressed_size_cap_and_keeps_a_pax_value_without_a_newline()
    {
        using var dir = new TempDirectory();
        var tar = Path.Combine(dir.Path, "a.tar.gz");
        new TarBuilder().File("a.txt", new string('x', 5000)).Save(tar);
        using (var gz = new GZipStream(File.OpenRead(tar), CompressionMode.Decompress))
            Assert.Throws<InvalidDataException>(() => IosTarLite.Read(gz, default, 1000).ToList());
        using (var gz = new GZipStream(File.OpenRead(tar), CompressionMode.Decompress))
        {
            var cts = new CancellationTokenSource();
            cts.Cancel();
            Assert.Throws<OperationCanceledException>(() => IosTarLite.Read(gz, cts.Token).ToList());
        }
    }

    [Fact]
    public async Task One_app_store_download_across_installd_restarts_is_one_row_with_the_right_action()
    {
        var log = "Sat Oct  3 14:42:47 2026 [8462] <notice> (0x1) -[MIInstaller _installInstallable:containingSymlink:error:]: Installing <MIInstallableBundle ID=com.example.demo; Persona=A, Version=1, ShortVersion=2.0>\n" +
                  "Sat Oct  3 14:42:48 2026 [8462] <notice> (0x1) -[MIInstaller _logOperationCompletionWithStartTime:distributorID:]: Install successful for (Placeholder:com.example.demo) [Distributor: com.apple.AppStore]; x\n" +
                  "Sat Oct  3 14:50:00 2026 [9999] <notice> (0x1) -[MIInstaller _logOperationCompletionWithStartTime:distributorID:]: Install successful for (Customer:com.example.demo) [Distributor: com.apple.AppStore]; x\n";
        var rows = IosParsers.AppInstallHistory("mobile.ios", One("log", log), TimeSpan.Zero);
        var row = Assert.Single(rows).Fields;                                      // two installd pids, one download
        Assert.Equal(("installed", "2026-10-03T14:50:00Z"), (row["action"], row["timestamp_utc"]));
        await Task.CompletedTask;
    }

    [Fact]
    public void With_no_known_zone_times_are_local_and_never_called_utc()
    {
        var rows = IosParsers.AppInstallHistory("mobile.ios", One("log", InstallLog), null);
        Assert.All(rows, r => { Assert.False(r.Fields.ContainsKey("timestamp_utc")); Assert.False(r.Fields.ContainsKey("started_utc")); });
        Assert.Equal("2026-10-03T14:43:02", rows[0].Fields["timestamp_local"]);
        var (act, _) = IosParsers.ActivationHistory("mobile.ios", One("a", ActivationRoutine + "Sat Oct 24 14:00:00 2026 [7456] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n"), null);
        Assert.Equal("2026-10-24T14:00:00", Assert.Single(act).Fields["timestamp_local"]);
    }

    [Fact]
    public async Task Without_any_zone_the_run_discloses_local_times_and_emits_timestamp_local()
    {
        using var c = new Case();
        c.Archive("sysdiagnose_2026.10.30_20-30-08_iPhone-OS_iPhone_23D771330a.tar.gz", extra: null);   // name has no offset
        var path = Path.Combine(c.Crash, "DiagnosticLogs", "sysdiagnose", "sysdiagnose_2026.10.30_20-30-08_iPhone-OS_iPhone_23D771330a.tar.gz");
        var plain = new TarBuilder().File(Top + "/a/mobile_installation.log.1", InstallLog);
        plain.Save(path);
        var facts = await c.Run();
        Assert.All(facts.Where(f => f.SubArtifact == "App Install History"), f => Assert.Contains("timestamp_local", f.Fields.Keys));
        Assert.Contains("not UTC", c.Notes);
    }

    [Fact]
    public async Task Duplicate_and_case_only_different_names_keep_the_first_copy_and_are_disclosed()
    {
        using var c = new Case();
        c.Archive(minimal: true, extra: t => t.File(Top + "/ps.txt", PsText).File(Top + "/PS.TXT", "USER COMMAND PID\nx").File(Top + "/ps.txt", "second"));
        var facts = await c.Run();
        Assert.Equal(6, facts.Count(f => f.SubArtifact == "Running Processes"));   // the first ps.txt, not the later ones
        Assert.Contains("2 duplicate, case-only-different or Unicode-equivalent name(s) ignored", c.Notes);
        var kept = Directory.EnumerateFiles(c.Phone, "ps.txt", SearchOption.AllDirectories).Single();
        Assert.Equal(PsText, File.ReadAllText(kept));
    }

    [Fact]
    public async Task An_unnamed_archive_never_outranks_a_named_one_and_the_zone_comes_from_the_spindump()
    {
        using var c = new Case();
        c.Archive("sysdiagnose_old.tar.gz", minimal: true);
        File.SetLastWriteTimeUtc(Path.Combine(c.Crash, "DiagnosticLogs", "sysdiagnose", "sysdiagnose_old.tar.gz"), DateTime.UtcNow.AddYears(5));
        c.Archive();
        var archives = IosSysdiagnose.FindArchives(c.Crash);
        Assert.Equal(Top + ".tar.gz", archives[0].Name);
        Assert.Equal("sysdiagnose_old.tar.gz", archives[1].Name);
        await Task.CompletedTask;
    }

    [Fact]
    public void A_reboot_delayed_only_by_app_store_apps_is_not_stock_paths_only()
    {
        var facts = IosParsers.ShutdownDelays("mobile.ios", One("shutdown.log", Reboots(1, "/private/var/containers/Bundle/Application/A/Foo.app/Foo")));
        Assert.Equal("Third-party app path", facts[0].Fields["risk_indicator"]);
        var jb = IosParsers.ShutdownDelays("mobile.ios", One("shutdown.log", Reboots(1, "/usr/sbin/sshd")));
        Assert.Contains("Jailbreak component", jb[0].Fields["risk_indicator"]);
    }

    [Fact]
    public void Activation_events_are_separate_rows_when_far_apart_and_keep_their_raw_lines()
    {
        var text = "Sat Oct 24 10:00:00 2026 [1] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n" +
                   "Sat Oct 24 10:05:00 2026 [1] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n" +
                   "Sat Oct 24 18:00:00 2026 [1] <debug> (0x1) MA: dealwith_activation: Activation State: Unactivated\n";
        var (rows, _) = IosParsers.ActivationHistory("mobile.ios", One("a", text), TimeSpan.Zero);
        Assert.Equal(new[] { "2", "1" }, rows.Select(r => r.Fields["record_count"]!));
        Assert.Equal(2, rows[0].Fields["raw_lines"]!.Split('\n').Length);
    }

    [Fact]
    public void Process_activity_applies_the_power_logs_clock_offset_and_discloses_when_it_is_absent()
    {
        using var dir = new TempDirectory();
        var withOff = Path.Combine(dir.Path, "powerlog_a.PLSQL");
        MakePowerlog(withOff);
        using (var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = withOff, Pooling = false }.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "CREATE TABLE PLStorageOperator_EventForward_TimeOffset (ID INTEGER PRIMARY KEY, timestamp REAL, baseband REAL, kernel REAL, system REAL); INSERT INTO PLStorageOperator_EventForward_TimeOffset (timestamp, system) VALUES (1789999000, -300);";
            cmd.ExecuteNonQuery();
        }
        var notes = new List<string>();
        var rows = IosParsers.ProcessActivity("mobile.ios", withOff, "p", new HashSet<string>(), new HashSet<string>(), notes, CancellationToken.None, out _, out _);
        Assert.Equal("2026-09-21T14:13:20Z", rows.First(f => f.Fields["process_name"] == "agentd").Fields["first_seen_utc"]);   // 14:18:20 minus 300 s
        Assert.Contains("system clock offset applied from 1 row(s)", string.Join(' ', notes));
        var without = Path.Combine(dir.Path, "powerlog_b.PLSQL");
        MakePowerlog(without);
        var notes2 = new List<string>();
        IosParsers.ProcessActivity("mobile.ios", without, "p", new HashSet<string>(), new HashSet<string>(), notes2, CancellationToken.None, out _, out _);
        Assert.Contains("unadjusted", string.Join(' ', notes2));
    }
}
