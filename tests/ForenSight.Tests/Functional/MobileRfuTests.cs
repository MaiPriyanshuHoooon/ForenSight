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
        var (facts, line, _) = ParseAll(extra);
        return (facts, line);
    }

    private static (List<Fact> Facts, string Parsed, BackupInventory? Inventory) ParseAll(params (string Domain, string Path, byte[] Bytes)[] extra)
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
        var parsed = new IosPhoneModule().ParseBackup(context, backupDir, Password);
        return (parsed.Facts, footprint.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents were read")).Detail, parsed.Inventory);
    }

    [Fact]
    public void A_missing_column_parses_and_is_disclosed_and_extra_columns_are_ignored()
    {
        // history_visits without title, plus an unknown extra column on history_items.
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER, brand_new_column TEXT);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);
            INSERT INTO history_items VALUES (1, 'https://example.com/', 1, 'x');
            INSERT INTO history_visits VALUES (1, 1, 12345.0);
            """);
        var (_, line) = ParseWith(("HomeDomain", "Library/Safari/History.db", db));
        Assert.Contains("Browsing History (Safari History.db): 1 (", line); // the visit is parsed, only its title is empty
        Assert.Contains("history_visits.title", line);
        Assert.Contains("(those fields are empty)", line);
        Assert.Contains("iPhone 15 Pro, iOS 26.3.1", line); // names the layout the parser was verified on
        Assert.Contains("Schema not recognised", line);
        Assert.DoesNotContain("brand_new_column", line);
        Assert.Contains("Messages (sms.db): 2;", line); // the other databases are unaffected
    }

    [Fact]
    public void A_missing_table_is_not_parsed_and_random_bytes_are_not_sqlite()
    {
        var noTable = IosBackupFixture.SqliteBytes("CREATE TABLE ZSOMETHINGELSE (Z_PK INTEGER);");
        var (facts, line) = ParseWith(("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", noTable),
            ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", System.Security.Cryptography.RandomNumberGenerator.GetBytes(4096)));
        Assert.Contains("Call Log (CallHistory.storedata): Schema not recognised: table(s) missing: ZCALLRECORD", line);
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
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        var inv = new IosPhoneModule().ParseBackup(context, backupDir, Password).Inventory;
        Assert.NotNull(inv);

        var facts = new List<Fact> { App("net.whatsapp.WhatsApp"), App("org.whispersystems.signal"), App("com.example.game"), App("com.apple.MobileSMS") };
        var line = PhoneCoverage.ApplyIos(facts, inv);
        string Cov(int i) => facts[i].Fields[PhoneCoverage.Field]!;
        Assert.StartsWith("parser ready, but the database(s) it reads are not in the backup (2", Cov(0)); // WhatsApp has a parser; its databases are absent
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
            var facts = new IosPhoneModule().ParseBackup(context, backupDir, Password).Facts;
            line = fp.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents were read")).Detail;
            return facts.Select(f => f.SubArtifact + "|" + string.Join(",", f.Fields.OrderBy(k => k.Key).Select(k => k.Key + "=" + k.Value))).ToList();
        }
        var one = Run(1, out var line1);
        var many = Run(null, out var lineN);
        Assert.Equal(one, many);                       // same facts, same registry order
        Assert.Contains("1 worker", line1);
        Assert.Contains("Contacts (AddressBook.sqlitedb): not an SQLite database", lineN);
        Assert.Equal(new[] { "Messages", "Call Log", "Browsing History" }, one.Select(r => r.Split('|')[0]).Distinct());
    }

    [Fact]
    public void A_missing_optional_contacts_column_still_parses_the_contacts()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Last TEXT);
            CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
            INSERT INTO ABPerson VALUES (1, 'Amit', 'Sharma');
            """);
        var (facts, line) = ParseWith(("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", db));
        Assert.Equal("Amit Sharma", Assert.Single(facts, f => f.SubArtifact == "Contacts").Fields["name"]);
        Assert.Contains("ABPerson.Nickname", line);
    }

    [Fact]
    public void A_missing_key_column_fails_that_artifact_and_the_line_never_says_its_fields_are_empty()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, visit_count INTEGER);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 1);
            """);
        var (facts, line) = ParseWith(("HomeDomain", "Library/Safari/History.db", db));
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Browsing History");
        Assert.Contains("Browsing History (Safari History.db): failed", line);
        Assert.Contains("Schema not recognised", line);
        Assert.Contains("history_items.url", line);
        Assert.DoesNotContain("those fields are empty", line);
    }

    [Fact]
    public void A_drifted_attachment_column_loses_only_the_attachment_names_and_says_so()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
            CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT);
            CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, handle_id INTEGER, date INTEGER, date_read INTEGER, is_from_me INTEGER, service TEXT, is_read INTEGER);
            CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
            CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, renamed_transfer_name TEXT);
            CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
            INSERT INTO handle VALUES (1, '+919876544102', 'iMessage');
            INSERT INTO chat VALUES (1, '+919876544102', '');
            INSERT INTO message VALUES (1, 'hello', NULL, 1, 1, 0, 0, 'iMessage', 1);
            INSERT INTO chat_message_join VALUES (1, 1);
            INSERT INTO attachment VALUES (1, 'a.jpg', 'a.jpg');
            INSERT INTO message_attachment_join VALUES (1, 1);
            """);
        var (facts, line) = ParseWith(("HomeDomain", "Library/SMS/sms.db", db));
        var msg = Assert.Single(facts, f => f.SubArtifact == "Messages");
        Assert.Equal("hello", msg.Fields["body"]);
        Assert.Contains("Messages (sms.db): 1 (Schema not recognised", line);
        Assert.Contains("attachment.transfer_name", line);
    }

    private static byte[] CorruptBody()
    {
        var db = IosBackupFixture.SqliteBytes("CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT); CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);");
        for (var i = 100; i < db.Length; i++)
            db[i] = 0xFF; // the 100-byte header stays valid; the schema page is garbage
        return db;
    }

    [Fact]
    public void A_valid_header_with_a_corrupt_body_is_a_failed_read_not_a_non_sqlite_file_and_loses_only_its_slot()
    {
        var (facts, line, _) = ParseAll(("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", CorruptBody()));
        Assert.Contains("Contacts (AddressBook.sqlitedb): failed", line);
        Assert.DoesNotContain("not an SQLite database", line);
        Assert.Equal(2, facts.Count(f => f.SubArtifact == "Messages"));
    }

    [Fact]
    public void Coverage_prints_each_parsers_real_outcome_not_just_that_a_parser_exists()
    {
        var (_, _, inv) = ParseAll(("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", CorruptBody()),
            ("HomeDomain", "Library/Safari/History.db", IosBackupFixture.SqliteBytes("CREATE TABLE x (a);")));
        Assert.Equal("parsed — Messages (sms.db) (2 rows)", PhoneCoverage.Ios("com.apple.MobileSMS", inv));
        Assert.Contains("failed", PhoneCoverage.Ios("com.apple.MobileAddressBook", inv));
        Assert.DoesNotContain("parsed —", PhoneCoverage.Ios("com.apple.MobileAddressBook", inv));
        Assert.Contains("Schema not recognised", PhoneCoverage.Ios("com.apple.mobilesafari", inv));
    }

    [Fact]
    public void A_plugin_only_app_is_counted_and_a_longer_bundle_id_sharing_the_prefix_is_not()
    {
        var (_, _, inv) = ParseAll(
            ("AppDomainPlugin-net.whatsapp.WhatsApp.ShareExtension", "x", new byte[] { 1 }),
            ("AppDomainGroup-group.net.whatsapp.WhatsAppSMB.shared", "y", new byte[] { 2 }));
        Assert.StartsWith("parser ready, but the database(s) it reads are not in the backup (1", PhoneCoverage.Ios("net.whatsapp.WhatsApp", inv));
    }

    [Fact]
    public void A_null_domain_row_does_not_lose_the_file_counts_and_an_uncounted_list_has_its_own_wording()
    {
        var (_, _, inv) = ParseAll((null!, "orphan", new byte[] { 1 }), ("AppDomain-net.whatsapp.WhatsApp", "a", new byte[] { 2 }));
        Assert.NotNull(inv!.DomainFiles);
        Assert.Equal(1, inv.DomainFiles!["AppDomain-net.whatsapp.WhatsApp"]);
        var uncounted = new BackupInventory(null, Array.Empty<string>(), new Dictionary<string, string>());
        Assert.StartsWith("backup read, but its file list could not be counted", PhoneCoverage.Ios("net.whatsapp.WhatsApp", uncounted));
        Assert.StartsWith("backup not read", PhoneCoverage.Ios("net.whatsapp.WhatsApp", null));
    }

    [Fact]
    public void Manifest_plist_and_manifest_db_get_a_row_in_an_unencrypted_backup_too()
    {
        using var dir = new TempDirectory();
        var root = MobilePostureTests.PlainBackup(Path.Combine(dir.Path, "plain"), ("HomeDomain", "Library/x.plist", "<plist/>"));
        var evidence = new PhoneEvidenceManifest(dir.Path);
        var backup = IosBackup.Open(root, null, Path.Combine(dir.Path, "s"), evidence);
        backup.Extract("HomeDomain", "Library/x.plist");
        evidence.Write(new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = dir.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        }, "mobile.ios", Path.Combine(dir.Path, "phone"));
        var lines = File.ReadAllLines(Path.Combine(dir.Path, "phone", PhoneEvidenceManifest.FileName));
        var plist = Assert.Single(lines, l => l.StartsWith("Manifest.plist"));
        Assert.Contains("," + Sha(File.ReadAllBytes(Path.Combine(root, "Manifest.plist"))) + ",", plist);
        var db = Assert.Single(lines, l => l.StartsWith("Manifest.db"));
        Assert.Contains("," + Sha(File.ReadAllBytes(Path.Combine(root, "Manifest.db"))) + ",", db);
        Assert.Contains("stored copy (what ForenSight read; not decrypted)", Assert.Single(lines, l => l.StartsWith("HomeDomain/Library/x.plist")));
    }
}
