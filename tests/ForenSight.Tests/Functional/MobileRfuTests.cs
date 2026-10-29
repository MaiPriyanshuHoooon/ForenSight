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
    }
}
