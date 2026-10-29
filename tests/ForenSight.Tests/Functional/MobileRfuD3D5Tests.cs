using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>RFU d3/d4: Accounts3.sqlite, interactionC.db and NoteStore.sqlite parsed from a synthetic encrypted backup.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileRfuD3D5Tests
{
    private const string Password = "test-password-1";

    private static (List<Fact> Facts, string Line) Parse(params (string Domain, string Path, byte[] Bytes)[] extra)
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
        return (parsed.Facts, footprint.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents parsed")).Detail);
    }

    [Fact]
    public void Accounts_keep_sign_ins_and_fold_service_bindings_into_services()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZACCOUNTTYPEDESCRIPTION TEXT);
            CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPE INTEGER, ZPARENTACCOUNT INTEGER, ZUSERNAME TEXT, ZOWNINGBUNDLEID TEXT, ZDATE REAL, ZACTIVE INTEGER, ZAUTHENTICATED INTEGER, ZVISIBLE INTEGER, ZEXTRA TEXT);
            INSERT INTO ZACCOUNTTYPE VALUES (1, 'com.apple.account.AppleAccount', 'iCloud'), (2, 'com.apple.account.CalDAV', 'CalDAV'), (3, 'com.apple.account.iTunesStore', 'iTunes Store'), (4, 'com.apple.account.HolidayCalendar', 'Holiday Calendar');
            INSERT INTO ZACCOUNT VALUES (1, 1, NULL, 'raj@example.com', 'com.apple.Preferences', 778000000, 1, 1, 1, 'x');
            INSERT INTO ZACCOUNT VALUES (2, 2, 1, NULL, 'com.apple.accounts.accountsd', 778000000, 1, 1, 1, 'x');
            INSERT INTO ZACCOUNT VALUES (3, 3, NULL, 'old@example.com', 'promotedcontentd', 778000000, 0, 0, 1, 'x');
            INSERT INTO ZACCOUNT VALUES (4, 4, NULL, NULL, 'dataaccessd', 778000000, 1, 1, 0, 'x');
            """);
        var (facts, line) = Parse(("HomeDomain", "Library/Accounts/Accounts3.sqlite", db));
        var acct = Assert.Single(facts, f => f.SubArtifact == "Accounts");
        Assert.Equal("raj@example.com", acct.Fields["account_name"]);
        Assert.Equal("com.apple.account.AppleAccount", acct.Fields["account_type"]);
        Assert.Equal("iCloud", acct.Fields["application"]);
        Assert.Equal("CalDAV", acct.Fields["services"]);
        Assert.Equal("com.apple.Preferences", acct.Fields["owning_app"]);
        Assert.StartsWith("2025-", acct.Fields["created_utc"]);
        Assert.Contains("Accounts (Accounts3.sqlite): 1 [3 of 4 account row(s) removed", line);
        Assert.DoesNotContain("SCHEMA NOT RECOGNISED", line);
    }

    [Fact]
    public void Accounts_with_a_drifted_column_still_parse_and_are_disclosed()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZACCOUNTTYPEDESCRIPTION TEXT);
            CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPE INTEGER, ZPARENTACCOUNT INTEGER, ZUSERNAME TEXT);
            INSERT INTO ZACCOUNTTYPE VALUES (1, 'com.apple.account.Google', 'Gmail');
            INSERT INTO ZACCOUNT VALUES (1, 1, NULL, 'a@example.com');
            """);
        var (facts, line) = Parse(("HomeDomain", "Library/Accounts/Accounts3.sqlite", db));
        Assert.Equal("Gmail", Assert.Single(facts, f => f.SubArtifact == "Accounts").Fields["application"]);
        Assert.Contains("ZACCOUNT.ZDATE", line);
    }

    [Fact]
    public void Interactions_merge_into_one_row_per_person_and_a_group_counts_once()
    {
        var db = IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZCONTACTS (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZDISPLAYNAME TEXT);
            CREATE TABLE ZINTERACTIONS (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID TEXT, ZMECHANISM INTEGER, ZDIRECTION INTEGER, ZSENDER INTEGER, ZGROUPNAME TEXT, ZSTARTDATE REAL, ZENDDATE REAL, ZNEWCOL TEXT);
            CREATE TABLE Z_2INTERACTIONRECIPIENT (Z_2RECIPIENTS INTEGER, Z_3INTERACTIONRECIPIENT INTEGER);
            INSERT INTO ZCONTACTS VALUES (1, '+919876544102', 'Asha'), (2, '+919876544103', NULL), (3, 'snap-user', 'Snap Friend');
            INSERT INTO ZINTERACTIONS VALUES (1, 'net.whatsapp.WhatsApp', 4, 1, NULL, NULL, 778000000, 778000000, 'x');
            INSERT INTO ZINTERACTIONS VALUES (2, 'net.whatsapp.WhatsApp', 4, 1, NULL, NULL, 778000100, 778000100, 'x');
            INSERT INTO ZINTERACTIONS VALUES (3, 'net.whatsapp.WhatsApp', 4, 1, NULL, 'Cricket group', 778000200, 778000200, 'x');
            INSERT INTO ZINTERACTIONS VALUES (4, 'com.toyopagroup.picaboo', 4, 0, 3, 'Weekend plan', 778000300, 778000300, 'x');
            INSERT INTO ZINTERACTIONS VALUES (5, 'com.apple.InCallService', 16, 1, NULL, NULL, 778000400, 778000460, 'x');
            INSERT INTO Z_2INTERACTIONRECIPIENT VALUES (1, 1), (1, 2), (1, 3), (2, 3), (1, 3);
            """);
        var (facts, line) = Parse(("HomeDomain", "Library/CoreDuet/People/interactionC.db", db));
        var rows = facts.Where(f => f.SubArtifact == "Contact Interactions").ToList();
        Assert.Equal(3, rows.Count); // Asha, the group, the Snapchat sender; the call has no recipient and is removed
        var asha = Assert.Single(rows, f => f.Fields["counterpart"] == "+919876544102");
        Assert.Equal("2", asha.Fields["record_count"]);
        Assert.Equal("WhatsApp", asha.Fields["app"]);
        Assert.Equal("outgoing", asha.Fields["direction"]);
        Assert.Equal("message", asha.Fields["kind"]);
        Assert.True(string.CompareOrdinal(asha.Fields["first_utc"], asha.Fields["last_utc"]) < 0);
        var group = Assert.Single(rows, f => f.Fields["chat_name"] == "Cricket group");
        Assert.Equal("1", group.Fields["record_count"]); // two members, one act
        Assert.Null(group.Fields["counterpart"]);
        var snap = Assert.Single(rows, f => f.Fields["app"] == "Snapchat");
        Assert.Equal(("incoming", "Snap Friend", "Weekend plan"), (snap.Fields["direction"], snap.Fields["counterpart_name"], snap.Fields["chat_name"])); // the sender survives beside the conversation name
        Assert.Contains("Contact Interactions (interactionC.db): 3 [1 of 5", line);
    }

    private static byte[] Proto(int field, byte[] payload) => new[] { (byte)(field << 3 | 2), (byte)payload.Length }.Concat(payload).ToArray();

    private static byte[] Gzip(byte[] raw)
    {
        var ms = new MemoryStream();
        using (var z = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionMode.Compress, true))
            z.Write(raw);
        return ms.ToArray();
    }

    [Fact]
    public void Notes_decode_the_body_flag_locked_and_deleted_and_drop_empty_shells()
    {
        var body = Gzip(Proto(2, Proto(3, Proto(2, System.Text.Encoding.UTF8.GetBytes("Shopping list\nmilk \uFFFC")))));
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "n.db");
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path}"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER, Z_NAME TEXT);
                INSERT INTO Z_PRIMARYKEY VALUES (12, 'ICNote'), (15, 'ICFolder');
                CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE1 TEXT, ZTITLE2 TEXT, ZNAME TEXT, ZFOLDER INTEGER, ZFOLDERTYPE INTEGER, ZACCOUNT7 INTEGER, ZCREATIONDATE3 REAL, ZMODIFICATIONDATE1 REAL, ZISPASSWORDPROTECTED INTEGER, ZMARKEDFORDELETION INTEGER);
                CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZNOTE INTEGER, ZDATA BLOB);
                INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZTITLE2, ZFOLDERTYPE) VALUES (1, 15, 'Notes', 0), (2, 15, 'Recently Deleted', 1);
                INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZNAME) VALUES (3, 14, 'iCloud');
                INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (10, 12, 'Shopping list', NULL, NULL, 1, NULL, 3, 778000000, 778000500, 0, 0);
                INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (11, 12, 'Secret', NULL, NULL, 1, NULL, 3, 778000000, 778000600, 1, 0);
                INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (12, 12, 'Old', NULL, NULL, 2, NULL, 3, 778000000, 778000700, 0, 0);
                INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (13, 12, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0);
                INSERT INTO ZICNOTEDATA (ZNOTE, ZDATA) VALUES (11, x'0102030405');
                """;
            cmd.ExecuteNonQuery();
            cmd.CommandText = "INSERT INTO ZICNOTEDATA (ZNOTE, ZDATA) VALUES (10, $b)";
            cmd.Parameters.AddWithValue("$b", body);
            cmd.ExecuteNonQuery();
        }
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var (facts, line) = Parse(("AppDomainGroup-group.com.apple.notes", "NoteStore.sqlite", File.ReadAllBytes(path)));
        var notes = facts.Where(f => f.SubArtifact == "Notes").ToDictionary(f => f.Fields["title"]!);
        Assert.Equal(3, notes.Count);
        Assert.Equal("Shopping list\nmilk ", notes["Shopping list"].Fields["body"]);
        Assert.Equal("1", notes["Shopping list"].Fields["attachment_count"]);
        Assert.Equal(("Notes", "iCloud", "false", "false"), (notes["Shopping list"].Fields["folder"], notes["Shopping list"].Fields["account"], notes["Shopping list"].Fields["locked"], notes["Shopping list"].Fields["deleted"]));
        Assert.Equal(("true", null), (notes["Secret"].Fields["locked"], notes["Secret"].Fields["body"]));
        Assert.Equal("true", notes["Old"].Fields["deleted"]);
        Assert.StartsWith("2025-", notes["Shopping list"].Fields["created_utc"]);
        Assert.Contains("Notes (NoteStore.sqlite): 3 [1 empty note record(s) removed", line);
    }

    [Fact]
    public void Note_text_decoding_rejects_garbage_and_oversized_data_without_throwing()
    {
        Assert.Null(IosParsers.NoteBody(null));
        Assert.Null(IosParsers.NoteBody(new byte[] { 0x1f, 0x8b, 0x08, 0xff, 0xff }));
        Assert.Null(IosParsers.NoteBody(Gzip(new byte[] { 0x12, 0xff, 0x01 }))); // length runs past the end
        Assert.Null(IosParsers.NoteBody(Gzip(new byte[5 * 1024 * 1024]))); // over the 4 MiB inflate cap
    }
}
