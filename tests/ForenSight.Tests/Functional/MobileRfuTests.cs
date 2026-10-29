using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>RFU e1-e5: backup file counts, parser registry, schema gaps, coverage, evidence manifest, parallel parse.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileRfuTests
{
    private const string Password = "test-password-1";

    [Fact]
    public void Domain_file_counts_come_from_the_manifest_without_decrypting()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[]
        {
            ("AppDomain-net.whatsapp.WhatsApp", "Documents/ChatStorage.sqlite", new byte[] { 1 }),
            ("AppDomain-net.whatsapp.WhatsApp", "Library/x.plist", new byte[] { 2 }),
        });
        var counts = IosBackup.Open(backupDir, Password, Path.Combine(dir.Path, "s")).DomainFileCounts();
        Assert.Equal(4, counts["HomeDomain"]);
        Assert.Equal(2, counts["AppDomain-net.whatsapp.WhatsApp"]);
    }

    [Fact]
    public void Every_ios_parser_has_a_schema_and_a_briefed_sub_artifact()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "ForenSight.sln")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("repo root not found");
        using var briefs = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "src", "report-template", "src", "modules", "sub-artifact-briefs.json")));
        Assert.NotEmpty(IosParsers.Registry);
        foreach (var p in IosParsers.Registry)
        {
            Assert.NotEmpty(p.Schema);
            Assert.All(p.Schema.Values, cols => Assert.NotEmpty(cols));
            Assert.True(briefs.RootElement.TryGetProperty(p.SubArtifact, out _), $"{p.SubArtifact} has no brief");
            Assert.False(string.IsNullOrWhiteSpace(p.VerifiedOn));
        }
        Assert.Equal(IosParsers.Registry.Count, IosParsers.Registry.Select(p => (p.Domain, p.Path)).Distinct().Count());
    }

    private static (List<Fact> Facts, string Parsed) ParseWith(params (string Domain, string Path, byte[] Bytes)[] extra)
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: extra);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        var facts = new IosPhoneModule().ParseBackup(context, backupDir, Password);
        return (facts, footprint.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents parsed")).Detail);
    }

    [Fact]
    public void A_missing_column_parses_and_is_disclosed_and_extra_columns_are_ignored()
    {
        // history_visits without title, plus an unknown extra column on history_items.
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER, brand_new_column TEXT);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);
            INSERT INTO history_items VALUES (1, 'https://example.com/', 1, 'x');
            """);
        var (_, line) = ParseWith(("HomeDomain", "Library/Safari/History.db", db));
        Assert.Contains("history_visits.title", line);
        Assert.Contains("SCHEMA NOT RECOGNISED", line);
        Assert.DoesNotContain("brand_new_column", line);
        Assert.Contains("Messages (sms.db): 2;", line); // the other databases are unaffected
    }

    [Fact]
    public void A_missing_table_is_not_parsed_and_random_bytes_are_not_sqlite()
    {
        var noTable = IosBackupFixture.SqliteBytes("CREATE TABLE ZSOMETHINGELSE (Z_PK INTEGER);");
        var (facts, line) = ParseWith(("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", noTable),
            ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", System.Security.Cryptography.RandomNumberGenerator.GetBytes(4096)));
        Assert.Contains("Call Log (CallHistory.storedata): SCHEMA NOT RECOGNISED — table(s) missing: ZCALLRECORD", line);
        Assert.Contains("Contacts (AddressBook.sqlitedb): not an SQLite database (4,096 bytes)", line);
        Assert.DoesNotContain(facts, f => f.SubArtifact is "Call Log" or "Contacts");
        Assert.Equal(2, facts.Count(f => f.SubArtifact == "Messages"));
    }

    private static Fact App(string id) => PhoneFacts_Make("Installed Applications", new() { ["package"] = id, ["application"] = id });

    private static Fact PhoneFacts_Make(string sub, Dictionary<string, string?> f) => new("mobile.ios", sub, FactClassification.SystemContextMetric, f);

    [Fact]
    public void Ios_coverage_states_cover_parsed_unparsed_and_absent_apps()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[]
        {
            ("AppDomain-net.whatsapp.WhatsApp", "Documents/ChatStorage.sqlite", new byte[] { 1 }),
            ("AppDomainGroup-group.net.whatsapp.WhatsApp.shared", "x", new byte[] { 2 }),
        }, applications: new[] { "net.whatsapp.WhatsApp", "org.whispersystems.signal" });
        BackupInventory? inv = null;
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        new IosPhoneModule().ParseBackup(context, backupDir, Password, inventory: i => inv = i);
        Assert.NotNull(inv);

        var facts = new List<Fact> { App("net.whatsapp.WhatsApp"), App("org.whispersystems.signal"), App("com.example.game"), App("com.apple.MobileSMS") };
        var line = PhoneCoverage.ApplyIos(facts, inv);
        string Cov(int i) => facts[i].Fields[PhoneCoverage.Field]!;
        Assert.Equal("in the backup, no parser yet (2 files)", Cov(0));
        Assert.StartsWith("not in the backup — Signal", Cov(1));
        Assert.Equal("not in the backup", Cov(2));
        Assert.StartsWith("parsed — Messages", Cov(3));
        Assert.Contains("WhatsApp (net.whatsapp.WhatsApp)", line);
        Assert.Contains("Signal (org.whispersystems.signal)", line);
        Assert.DoesNotContain("game", line);

        Assert.StartsWith("backup not read", PhoneCoverage.Ios("net.whatsapp.WhatsApp", null));
    }

    [Fact]
    public void Android_rows_carry_the_sandbox_constant_and_chat_apps_are_named()
    {
        var facts = new List<Fact> { App("com.whatsapp"), App("com.example.game") };
        var line = PhoneCoverage.ApplyAndroid(facts);
        Assert.All(facts, f => Assert.Equal(PhoneCoverage.AndroidSandbox, f.Fields[PhoneCoverage.Field]));
        Assert.Contains("WhatsApp (com.whatsapp)", line);
        Assert.DoesNotContain("game", line);
        Assert.Contains("logcat", PhoneCoverage.AndroidSandbox);
        Assert.Contains("Collector app's stream", PhoneCoverage.AndroidSandbox);
    }

    private static string Sha(byte[] b) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(b)).ToLowerInvariant();

    [Fact]
    public void Evidence_manifest_hashes_the_decrypted_copy_and_the_crash_report_and_neutralises_formulas()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "out", "phone", "ios-backup", "udid");
        IosBackupFixture.Build(backupDir, Password);
        var evidence = new PhoneEvidenceManifest(Path.Combine(dir.Path, "out"));
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        new IosPhoneModule().ParseBackup(context, backupDir, Password, evidence: evidence);

        var crashes = Path.Combine(dir.Path, "out", "phone", "crash-reports");
        Directory.CreateDirectory(crashes);
        var crash = System.Text.Encoding.UTF8.GetBytes("{\"app_name\":\"=cmd\",\"timestamp\":\"2025-10-25 21:14:00.00 +0530\"}\nbody");
        File.WriteAllBytes(Path.Combine(crashes, "=cmd-2025-10-25-211400.ips"), crash);
        IosParsers.CrashLogs("mobile.ios", crashes, evidence);

        evidence.Add("=HYPERLINK(\"x\")", "hostile name", new string('0', 64), 1, null, "formula check");
        evidence.Write(context, "mobile.ios", Path.Combine(dir.Path, "out", "phone"));
        var lines = File.ReadAllLines(Path.Combine(dir.Path, "out", "phone", PhoneEvidenceManifest.FileName));
        Assert.Equal("Phone Path,Object Hashed,SHA-256,Size (bytes),Stored As,Used For", lines[0]);

        // sms.db: the SHA-256 is of the decrypted bytes (re-extracted independently), stored_as is the encrypted blob in the case.
        var plain = File.ReadAllBytes(IosBackup.Open(backupDir, Password, Path.Combine(dir.Path, "s2")).Extract("HomeDomain", "Library/SMS/sms.db")!);
        var sms = Assert.Single(lines, l => l.StartsWith("HomeDomain/Library/SMS/sms.db,"));
        Assert.Contains("," + Sha(plain) + "," + plain.Length + ",phone/ios-backup/udid/", sms);
        Assert.EndsWith(",Messages", sms);
        Assert.Contains(lines, l => l.StartsWith("Manifest.db"));

        // the crash report: hashed as received, and a leading '=' in the file name is neutralised for a spreadsheet.
        var row = Assert.Single(lines, l => l.Contains(Sha(crash)));
        Assert.Contains(lines, l => l.StartsWith("\"'=HYPERLINK") || l.StartsWith("'=HYPERLINK"));
        Assert.Contains("phone/crash-reports/=cmd-2025-10-25-211400.ips", row);
    }

    [Fact]
    public void Parallel_parse_gives_the_same_facts_at_one_worker_and_at_default_and_a_corrupt_database_loses_only_itself()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[] { ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", new byte[] { 9, 9, 9 }) });
        List<string> Run(int? cap, out string line)
        {
            var fp = new FootprintLog();
            var context = new CollectionContext
            {
                TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out" + cap), Progress = new ProgressBroadcaster(), Footprint = fp,
                Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid), WorkerCap = cap,
            };
            var facts = new IosPhoneModule().ParseBackup(context, backupDir, Password);
            line = fp.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents parsed")).Detail;
            return facts.Select(f => f.SubArtifact + "|" + string.Join(",", f.Fields.OrderBy(k => k.Key).Select(k => k.Key + "=" + k.Value))).ToList();
        }
        var one = Run(1, out var line1);
        var many = Run(null, out var lineN);
        Assert.Equal(one, many);                       // same facts, same registry order
        Assert.Contains("1 worker(s)", line1);
        Assert.Contains("Contacts (AddressBook.sqlitedb): not an SQLite database", lineN);
        Assert.Equal(new[] { "Messages", "Call Log", "Browsing History" }, one.Select(r => r.Split('|')[0]).Distinct());
    }
}
