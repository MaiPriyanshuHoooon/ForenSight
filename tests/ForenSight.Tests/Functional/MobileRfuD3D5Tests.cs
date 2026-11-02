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

    private static (List<Fact> Facts, string Line) Parse(params (string Domain, string Path, byte[] Bytes)[] extra) => ParseAll(false, extra);

    private static (List<Fact> Facts, string Line) ParseAll(bool allLines, params (string Domain, string Path, byte[] Bytes)[] extra)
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
        return (parsed.Facts, allLines ? string.Join("\n", footprint.Snapshot().Select(e => e.Detail)) : footprint.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents parsed")).Detail);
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
            INSERT INTO ZACCOUNT VALUES (5, 1, 1, 'raj@example.com', 'com.apple.accounts.accountsd', 778000000, 1, 1, 1, 'x');
            INSERT INTO ZACCOUNT VALUES (6, 1, 1, 'P:+919000011111', 'com.apple.madrid', 778000000, 1, 1, 0, 'x');
            """);
        var (facts, line) = Parse(("HomeDomain", "Library/Accounts/Accounts3.sqlite", db));
        var all = facts.Where(f => f.SubArtifact == "Accounts").ToList();
        Assert.Equal(3, all.Count); // the parent, the signed-out account and the child with its own username
        Assert.Equal(("signed out", "iTunes Store"), (all.Single(f => f.Fields["account_name"] == "old@example.com").Fields["status"], all.Single(f => f.Fields["account_name"] == "old@example.com").Fields["application"]));
        Assert.Equal("signed in; hidden in Settings", all.Single(f => f.Fields["account_name"] == "P:+919000011111").Fields["status"]);
        var acct = all.Single(f => f.Fields["account_name"] == "raj@example.com");
        Assert.Equal("signed in", acct.Fields["status"]);
        Assert.Equal("com.apple.account.AppleAccount", acct.Fields["account_type"]);
        Assert.Equal("iCloud", acct.Fields["application"]);
        Assert.Equal("CalDAV; iCloud", acct.Fields["services"]);
        Assert.Equal("com.apple.Preferences", acct.Fields["owning_app"]);
        Assert.StartsWith("2025-", acct.Fields["created_utc"]);
        Assert.Contains("Accounts (Accounts3.sqlite): 3 [3 of 6 account row(s) removed", line);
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
        Assert.Equal(2, asha.Fields["times_utc"]!.Split("; ").Length); // every event time survives the merge
        var group = Assert.Single(rows, f => f.Fields["chat_name"] == "Cricket group");
        Assert.Equal("1", group.Fields["record_count"]); // two members, one act
        Assert.Null(group.Fields["counterpart"]);
        var snap = Assert.Single(rows, f => f.Fields["app"] == "Snapchat");
        Assert.Equal(("incoming", "Snap Friend", "Weekend plan"), (snap.Fields["direction"], snap.Fields["counterpart_name"], snap.Fields["chat_name"])); // the sender survives beside the conversation name
        Assert.Contains("Contact Interactions (interactionC.db): 3 [1 of 5", line);
    }

    private static (List<Fact> Facts, string Line) Interactions(string inserts) => Only("Contact Interactions", Parse(("HomeDomain", "Library/CoreDuet/People/interactionC.db", IosBackupFixture.SqliteBytes($"""
        CREATE TABLE ZCONTACTS (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZDISPLAYNAME TEXT);
        CREATE TABLE ZINTERACTIONS (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID TEXT, ZMECHANISM INTEGER, ZDIRECTION INTEGER, ZSENDER INTEGER, ZGROUPNAME TEXT, ZSTARTDATE REAL, ZENDDATE REAL);
        CREATE TABLE Z_7INTERACTIONRECIPIENT (Z_7RECIPIENTS INTEGER, Z_9INTERACTIONRECIPIENT INTEGER);
        INSERT INTO ZCONTACTS VALUES (1, '+919876544102', 'Asha'), (2, NULL, NULL), (3, NULL, NULL), (4, '+919876544104', NULL);
        {inserts}
        """))));

    private static (List<Fact> Facts, string Line) Only(string sub, (List<Fact> Facts, string Line) p) => (p.Facts.Where(f => f.SubArtifact == sub).ToList(), p.Line);

    [Fact]
    public void Interactions_find_the_join_table_by_name_count_each_drop_once_and_keep_a_zero_start_out_of_first_utc()
    {
        var (facts, line) = Interactions("""
            INSERT INTO ZINTERACTIONS VALUES (1, 'com.apple.MobileSMS', 4, 1, NULL, NULL, 0, 0);
            INSERT INTO ZINTERACTIONS VALUES (2, 'com.apple.MobileSMS', 4, 1, NULL, NULL, 778000100, 778000100);
            INSERT INTO ZINTERACTIONS VALUES (3, 'com.apple.MobileSMS', 4, 1, NULL, NULL, 778000200, 778000200);
            INSERT INTO ZINTERACTIONS VALUES (4, 'com.apple.MobileSMS', 4, 0, 4, NULL, 778000300, 778000300);
            INSERT INTO Z_7INTERACTIONRECIPIENT VALUES (1, 1), (1, 2), (1, 3), (2, 2), (2, 3), (2, 1), (3, 1);
            """);
        var asha = Assert.Single(facts, f => f.Fields.GetValueOrDefault("counterpart") == "+919876544102");
        Assert.Equal("3", asha.Fields["record_count"]);
        Assert.Equal(2, asha.Fields["times_utc"]!.Split("; ").Length); // the zero start is counted but is no time
        Assert.Equal(asha.Fields["times_utc"]!.Split("; ")[0], asha.Fields["first_utc"]);
        var incoming = Assert.Single(facts, f => f.Fields["direction"] == "incoming");
        Assert.Equal("+919876544104", incoming.Fields["counterpart"]); // an incoming one-to-one message keeps its sender
        Assert.Contains("[0 of 4 interaction(s) removed", line); // 3 unnamed recipients of one id, and the mixed one, drop nothing
    }

    [Fact]
    public void Interactions_with_only_unnamed_recipients_are_dropped_once_per_interaction()
    {
        var (facts, line) = Interactions("""
            INSERT INTO ZCONTACTS VALUES (5, NULL, NULL);
            INSERT INTO ZINTERACTIONS VALUES (1, 'com.apple.MobileSMS', 4, 1, NULL, NULL, 778000000, 778000000);
            INSERT INTO ZINTERACTIONS VALUES (2, 'com.apple.MobileSMS', 4, 1, NULL, NULL, 778000100, 778000100);
            INSERT INTO Z_7INTERACTIONRECIPIENT VALUES (2, 1), (3, 1), (5, 1), (2, 2), (4, 2);
            """);
        Assert.Single(facts, f => f.SubArtifact == "Contact Interactions");
        Assert.Contains("[1 of 2 interaction(s) removed", line);
    }

    private static (List<Fact> Facts, string Line) Notes(string sql) => Parse(("AppDomainGroup-group.com.apple.notes", "NoteStore.sqlite", IosBackupFixture.SqliteBytes(sql)));

    private const string NoteTables = """
        CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZNOTE INTEGER, ZDATA BLOB);
        """;

    [Fact]
    public void Notes_marked_for_deletion_are_flagged_deleted()
    {
        var (facts, _) = Notes(NoteTables + """
            CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER, Z_NAME TEXT);
            INSERT INTO Z_PRIMARYKEY VALUES (12, 'ICNote');
            CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE1 TEXT, ZFOLDER INTEGER, ZACCOUNT7 INTEGER, ZCREATIONDATE3 REAL, ZMODIFICATIONDATE1 REAL, ZISPASSWORDPROTECTED INTEGER, ZMARKEDFORDELETION INTEGER);
            INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (10, 12, 'Gone', NULL, NULL, 778000000, 778000500, 0, 1);
            """);
        Assert.Equal("true", Assert.Single(facts, f => f.SubArtifact == "Notes").Fields["deleted"]);
    }

    [Fact]
    public void Notes_survive_a_drifted_entity_number_and_drifted_column_suffixes_and_missing_optional_columns()
    {
        var (facts, line) = Notes(NoteTables + """
            CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER, Z_NAME TEXT);
            INSERT INTO Z_PRIMARYKEY VALUES (99, 'ICNote');
            CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE TEXT, ZFOLDER INTEGER, ZACCOUNT3 INTEGER, ZCREATIONDATE1 REAL, ZMODIFICATIONDATE REAL, ZNAME TEXT);
            INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 99, 'Plan', NULL, 2, 778000000, 778000500, NULL);
            INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (2, 14, NULL, NULL, NULL, NULL, NULL, 'iCloud');
            """);
        var note = Assert.Single(facts, f => f.SubArtifact == "Notes");
        Assert.Equal(("Plan", "iCloud"), (note.Fields["title"], note.Fields["account"]));
        Assert.StartsWith("2025-", note.Fields["created_utc"]);
        Assert.StartsWith("2025-", note.Fields["modified_utc"]);
        Assert.Contains("SCHEMA NOT RECOGNISED", line);
    }

    [Fact]
    public void Notes_without_an_ICNote_entity_report_a_failed_slot_not_zero_notes()
    {
        var (facts, line) = Notes(NoteTables + """
            CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER, Z_NAME TEXT);
            INSERT INTO Z_PRIMARYKEY VALUES (15, 'ICFolder');
            CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER);
            """);
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Notes");
        Assert.Contains("Notes (NoteStore.sqlite): FAILED", line);
        Assert.Contains("no ICNote entity", line);
    }

    [Fact]
    public void A_compressed_note_over_the_cap_is_listed_without_text_and_counted()
    {
        var (facts, line) = Notes(NoteTables + """
            CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER, Z_NAME TEXT);
            INSERT INTO Z_PRIMARYKEY VALUES (12, 'ICNote');
            CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE1 TEXT);
            INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 12, 'Big');
            INSERT INTO ZICNOTEDATA (ZNOTE, ZDATA) VALUES (1, zeroblob(5000000));
            """);
        Assert.Null(Assert.Single(facts, f => f.SubArtifact == "Notes").Fields["body"]);
        Assert.Contains("1 note(s) listed without text", line);
    }

    [Fact]
    public void Interactions_project_every_event_time_and_iOS_accounts_are_projected()
    {
        var p = ForenSight.Modules.Analyzers.CorrelationTable.Projections;
        var inter = Assert.Single(p[("mobile.ios", "Contact Interactions")]);
        Assert.Equal(ForenSight.Modules.Analyzers.TimeKind.List, inter.Time);
        Assert.Contains("times_utc", inter.TimeFields!);
        Assert.True(p.ContainsKey(("mobile.ios", "Accounts")));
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

    private static (List<Fact> Facts, string Line) Photos(string sql) => Parse(("CameraRollDomain", "Media/PhotoData/Photos.sqlite", IosBackupFixture.SqliteBytes(sql)));

    private const string PhotoTables = """
        CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZASSET INTEGER, ZORIGINALFILENAME TEXT, ZIMPORTEDBYDISPLAYNAME TEXT, ZIMPORTEDBYBUNDLEIDENTIFIER TEXT);
        CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDIRECTORY TEXT, ZKIND INTEGER, ZKINDSUBTYPE INTEGER, ZISDETECTEDSCREENSHOT INTEGER, ZDATECREATED REAL, ZADDEDDATE REAL,
            ZLATITUDE REAL, ZLONGITUDE REAL, ZHIDDEN INTEGER, ZFAVORITE INTEGER, ZTRASHEDSTATE INTEGER, ZTRASHEDDATE REAL);
        """;

    [Fact]
    public void Photos_decode_kind_type_time_and_gps_and_flag_deleted_and_hidden()
    {
        var (facts, line) = Photos(PhotoTables + """
            INSERT INTO ZASSET VALUES (1, 'IMG_0003.HEIC', 'DCIM/100APPLE', 0, 0, 0, 700000000, 700000100, 10.5, 20.25, 0, 1, 0, NULL);
            INSERT INTO ZASSET VALUES (2, 'IMG_0002.PNG', 'DCIM/100APPLE', 0, 10, 1, 700000300, 700000300, -180, -180, 1, 0, 1, 700009000);
            INSERT INTO ZASSET VALUES (3, 'IMG_0004.MOV', 'DCIM/100APPLE', 1, 103, 0, 700000400, 700000400, 0, 0, 0, 0, 0, NULL);
            INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (1, 1, 'IMG_0003.HEIC', 'Camera', 'com.apple.camera');
            INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (2, 2, 'Screenshot.png', NULL, 'com.apple.springboard');
            """);
        var photos = facts.Where(f => f.SubArtifact == "Photos").ToDictionary(f => f.Fields["file_name"]!);
        Assert.Equal(3, photos.Count);
        var shot = photos["IMG_0003.HEIC"].Fields;
        Assert.Equal(("Photo", null, "10.5", "20.25", "Camera (com.apple.camera)", "true"), (shot["kind"], shot["original_file_name"], shot["gps_latitude"], shot["gps_longitude"], shot["saved_by"], shot["favorite"]));
        Assert.Equal("2023-03-08T20:26:40Z", shot["taken_utc"]);
        var gone = photos["IMG_0002.PNG"].Fields;
        Assert.Equal(("Screenshot", "true", "true", "Screenshot.png", "com.apple.springboard"), (gone["type"], gone["deleted"], gone["hidden"], gone["original_file_name"], gone["saved_by"]));
        Assert.Null(gone["gps_latitude"]);
        Assert.NotNull(gone["deleted_utc"]);
        Assert.Equal(("Video", "Screen recording", null), (photos["IMG_0004.MOV"].Fields["kind"], photos["IMG_0004.MOV"].Fields["type"], photos["IMG_0004.MOV"].Fields["gps_latitude"]));
        Assert.Contains("2 of 3 asset(s) have no location", line);
        Assert.All(photos.Values, f => Assert.Null(f.Severity));
    }

    [Fact]
    public void Photos_without_optional_columns_or_the_attributes_table_still_list_the_asset()
    {
        var (facts, line) = Photos("""
            CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDATECREATED REAL);
            INSERT INTO ZASSET VALUES (1, 'IMG_1.JPG', 700000000);
            """);
        var f = Assert.Single(facts, f => f.SubArtifact == "Photos");
        Assert.Equal("IMG_1.JPG", f.Fields["file_name"]);
        Assert.NotNull(f.Fields["taken_utc"]);
        Assert.Null(f.Fields["gps_latitude"]);
        Assert.Contains("Photos (Photos.sqlite)", line);
    }

    [Fact]
    public void Photos_act_time_is_capture_time_for_the_camera_and_added_time_otherwise_and_pre_2001_dates_survive()
    {
        var (facts, _) = Photos(PhotoTables + """
            INSERT INTO ZASSET VALUES (1, 'IMG_1.HEIC', 'DCIM/100APPLE', 0, 0, 0, 700000000, 700000500, 1, 1, 0, 0, 0, NULL);
            INSERT INTO ZASSET VALUES (2, 'IMG_2.JPG', 'DCIM/100APPLE', 0, 0, 0, 700000000, 700001000, 1, 1, 0, 0, 0, NULL);
            INSERT INTO ZASSET VALUES (3, 'IMG_3.JPG', 'DCIM/100APPLE', 0, 0, 0, -600000000, 700002000, 1, 1, 0, 0, 0, NULL);
            INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (1, 1, 'IMG_1.HEIC', 'Camera', 'com.apple.camera');
            INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (2, 2, 'WhatsApp Image.jpg', '‎WhatsApp', 'net.whatsapp.WhatsApp');
            """);
        var by = facts.Where(f => f.SubArtifact == "Photos").ToDictionary(f => f.Fields["file_name"]!, f => f.Fields);
        Assert.Equal(by["IMG_1.HEIC"]["taken_utc"], by["IMG_1.HEIC"]["timestamp_utc"]);
        Assert.Equal(by["IMG_2.JPG"]["added_utc"], by["IMG_2.JPG"]["timestamp_utc"]);
        Assert.NotEqual(by["IMG_2.JPG"]["taken_utc"], by["IMG_2.JPG"]["timestamp_utc"]);
        Assert.Equal("WhatsApp (net.whatsapp.WhatsApp)", by["IMG_2.JPG"]["saved_by"]);
        Assert.StartsWith("1981-12-", by["IMG_3.JPG"]["taken_utc"]);
        Assert.Equal(by["IMG_3.JPG"]["added_utc"], by["IMG_3.JPG"]["timestamp_utc"]);
    }

    [Fact]
    public void Photos_leftover_trashed_date_with_state_zero_is_not_deleted_and_shared_assets_get_an_origin()
    {
        var (facts, line) = Photos("""
            CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDATECREATED REAL, ZADDEDDATE REAL, ZTRASHEDSTATE INTEGER, ZTRASHEDDATE REAL, ZSAVEDASSETTYPE INTEGER, ZLIBRARYSCOPE INTEGER, ZMOMENTSHARE INTEGER, ZCLOUDISMYASSET INTEGER);
            INSERT INTO ZASSET VALUES (1, 'restored.jpg', 700000000, 700000000, 0, 700009000, 3, NULL, NULL, NULL);
            INSERT INTO ZASSET VALUES (2, 'mine.jpg', 700000000, 700000000, 0, NULL, 3, NULL, NULL, NULL);
            INSERT INTO ZASSET VALUES (3, 'gone.jpg', 700000000, 700000000, 1, 700009000, 3, NULL, NULL, NULL);
            INSERT INTO ZASSET VALUES (4, 'lib.jpg', 700000000, 700000000, 0, NULL, 3, 7, NULL, NULL);
            INSERT INTO ZASSET VALUES (5, 'album.jpg', 700000000, 700000000, 0, NULL, 3, NULL, 2, NULL);
            INSERT INTO ZASSET VALUES (6, 'theirs.jpg', 700000000, 700000000, 0, NULL, 3, NULL, NULL, 0);
            INSERT INTO ZASSET VALUES (7, 'odd.jpg', 700000000, 700000000, 0, NULL, 9, NULL, NULL, 1);
            """);
        var by = facts.Where(f => f.SubArtifact == "Photos").ToDictionary(f => f.Fields["file_name"]!, f => f.Fields);
        Assert.Null(by["restored.jpg"]["deleted"]);
        Assert.Null(by["restored.jpg"]["deleted_utc"]);
        Assert.Equal(("true", true), (by["gone.jpg"]["deleted"], by["gone.jpg"]["deleted_utc"] is not null));
        Assert.Null(by["mine.jpg"]["origin"]);
        Assert.StartsWith("Shared library", by["lib.jpg"]["origin"]);
        Assert.Equal("Shared album", by["album.jpg"]["origin"]);
        Assert.Equal("Added by another iCloud user", by["theirs.jpg"]["origin"]);
        Assert.Equal("Other source (saved type 9)", by["odd.jpg"]["origin"]);
        Assert.Contains("4 asset(s) are shared or from another source", line);
    }

    [Fact]
    public void Photos_attributes_table_without_the_join_column_degrades_the_fields_not_the_read()
    {
        var (facts, _) = Photos("""
            CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZORIGINALFILENAME TEXT, ZIMPORTEDBYBUNDLEIDENTIFIER TEXT);
            INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (1, 'x.jpg', 'com.apple.camera');
            CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDATECREATED REAL);
            INSERT INTO ZASSET VALUES (1, 'IMG_1.JPG', 700000000);
            """);
        var f = Assert.Single(facts, f => f.SubArtifact == "Photos");
        Assert.Equal("IMG_1.JPG", f.Fields["file_name"]);
        Assert.Null(f.Fields["saved_by"]);
    }

    [Fact]
    public void Photos_names_with_hidden_direction_characters_are_kept_verbatim_and_flagged()
    {
        var (facts, _) = Photos("""
            CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDATECREATED REAL);
            INSERT INTO ZASSET VALUES (1, 'IMG_' || char(8238) || 'gpj.exe', 700000000);
            INSERT INTO ZASSET VALUES (2, 'plain.jpg', 700000000);
            """);
        var rows = facts.Where(f => f.SubArtifact == "Photos").ToDictionary(f => f.Fields["record_id"]!, f => f.Fields);
        Assert.Equal("IMG_\u202egpj.exe", rows["1"]["file_name"]);
        Assert.Contains("<U+202E>", rows["1"]["name_warning"]);
        Assert.Null(rows["2"]["name_warning"]);
    }

    [Fact]
    public void Photos_database_without_an_asset_table_reports_a_failed_slot_not_zero_photos()
    {
        var (facts, line) = Photos("CREATE TABLE ZSOMETHING (Z_PK INTEGER PRIMARY KEY);");
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Photos");
        Assert.Contains("Photos (Photos.sqlite)", line); Assert.Contains("SCHEMA NOT RECOGNISED", line); Assert.Contains("ZASSET", line);
    }

    [Theory]
    [InlineData(100, true)]
    [InlineData(2_621_445, true)]   // spans three 1 MiB chunks, not block-aligned
    [InlineData(2_621_445, false)]  // PKCS#7 removed without a recorded size
    [InlineData(1_048_576, false)]  // exactly one chunk; the padding block lands in the next read
    [InlineData(0, false)]
    public void Streamed_decryption_matches_the_in_memory_path_and_hashes_the_same_bytes(int length, bool withSize)
    {
        var key = new byte[32];
        new Random(7).NextBytes(key);
        var plain = new byte[length];
        new Random(9).NextBytes(plain);
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key;
        var cipher = aes.EncryptCbc(plain, new byte[16], System.Security.Cryptography.PaddingMode.PKCS7);
        long? size = withSize ? length : null;
        var expected = BackupDecryptor.DecryptCbc(key, cipher, size);
        using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var output = new MemoryStream();
        var written = BackupDecryptor.DecryptCbcTo(key, new MemoryStream(cipher), output, hash, size);
        Assert.Equal(expected, output.ToArray());
        Assert.Equal(expected.Length, written);
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(expected), hash.GetHashAndReset());
        Assert.Equal(plain, expected);
    }

    [Fact]
    public void A_write_ahead_log_beside_a_database_is_extracted_applied_and_disclosed()
    {
        using var dir = new TempDirectory();
        var src = Path.Combine(dir.Path, "src.sqlite");
        byte[] db, wal;
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={src};Pooling=False"))
        {
            c.Open();
            void Run(string sql) { using var cmd = c.CreateCommand(); cmd.CommandText = sql; cmd.ExecuteNonQuery(); }
            Run("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;");
            Run("CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZFILENAME TEXT, ZDATECREATED REAL); INSERT INTO ZASSET VALUES (1, 'main.jpg', 700000000);");
            Run("PRAGMA wal_checkpoint(TRUNCATE);");
            Run("INSERT INTO ZASSET VALUES (2, 'only_in_wal.jpg', 700000100);");
            File.Copy(src, src + ".copy");
            File.Copy(src + "-wal", src + ".walcopy");
            db = File.ReadAllBytes(src + ".copy");
            wal = File.ReadAllBytes(src + ".walcopy");
        }
        var (facts, line) = Parse(("CameraRollDomain", "Media/PhotoData/Photos.sqlite", db), ("CameraRollDomain", "Media/PhotoData/Photos.sqlite-wal", wal));
        var names = facts.Where(f => f.SubArtifact == "Photos").Select(f => f.Fields["file_name"]).ToList();
        Assert.Contains("only_in_wal.jpg", names);
        Assert.Contains("main.jpg", names);
        Assert.Contains("write-ahead log applied", line);
    }

    private static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(s));

    private static byte[] Plist(string body) => System.Text.Encoding.UTF8.GetBytes($"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>{body}</dict></plist>");

    private static string KnownEntry(string ssid, string extra = "") => $"""
        <key>wifi.network.ssid.{ssid}</key><dict>
          <key>SSID</key><data>{B64(ssid)}</data>
          <key>SupportedSecurityTypes</key><string>WPA2 Personal</string>
          <key>AddedAt</key><date>2023-01-02T00:00:00Z</date>
          <key>AddReason</key><string>WiFi Settings</string>
          <key>JoinedByUserAt</key><date>2023-01-02T01:00:00Z</date>
          <key>JoinedBySystemAt</key><date>2023-01-05T01:00:00Z</date>
          <key>CaptiveProfile</key><dict><key>CaptiveNetwork</key><true/></dict>
          <key>BSSList</key><array>
            <dict><key>BSSID</key><string>02:00:00:00:00:01</string><key>LastAssociatedAt</key><date>2023-01-02T01:00:00Z</date>
              <key>Location</key><dict><key>LocationLatitude</key><real>10.5</real><key>LocationLongitude</key><real>20.25</real><key>LocationTimestamp</key><date>2023-01-02T01:00:00Z</date></dict></dict>
            <dict><key>BSSID</key><string>02:00:00:00:00:02</string>
              <key>Location</key><dict><key>LocationLatitude</key><real>-180</real><key>LocationLongitude</key><real>-180</real><key>LocationTimestamp</key><date>2023-01-09T01:00:00Z</date></dict></dict>
          </array>
          <key>__OSSpecific__</key><dict><key>PRIVATE_MAC_ADDRESS</key><dict><key>PRIVATE_MAC_ADDRESS_VALUE</key><data>{Convert.ToBase64String(new byte[] { 2, 0, 0, 0, 0, 9 })}</data></dict></dict>
          {extra}
        </dict>
        """;

    private static string RemovedEntry(string ssid, string when) => $"""
        <key>wifi.network.ssid.{ssid}</key><dict><key>SSID</key><data>{B64(ssid)}</data><key>SupportedSecurityTypes</key><string>WPA2 Personal</string><key>RemovedAt</key><date>{when}</date></dict>
        """;

    [Fact]
    public void Wifi_one_row_per_network_across_known_removed_and_private_lists_with_no_password()
    {
        var (facts, line) = ParseAll(true,
            ("SystemPreferencesDomain", "com.apple.wifi.known-networks.plist", Plist(KnownEntry("TestNet-1"))),
            ("HomeDomain", "Library/Preferences/com.apple.wifi.removed-networks.plist", Plist(RemovedEntry("TestNet-2", "2023-02-01T00:00:00Z") + RemovedEntry("TestNet-1", "2022-01-01T00:00:00Z"))),
            ("SystemPreferencesDomain", "SystemConfiguration/com.apple.wifi.plist", Plist("<key>Version</key><integer>1</integer>")),
            ("HomeDomain", "Library/Preferences/com.apple.wifi.nearby-recommended-networks.plist", Plist("")));
        var rows = facts.Where(f => f.SubArtifact == "iPhone Wi-Fi Networks").ToDictionary(f => f.Fields["ssid"]!, f => f.Fields);
        Assert.Equal(2, rows.Count);
        var saved = rows["TestNet-1"];
        Assert.Equal(("Saved on the phone", "WPA2 Personal", "02:00:00:00:00:01; 02:00:00:00:00:02", "yes", "02:00:00:00:00:09", "2"),
            (saved["status"], saved["security_type"], saved["bssid"], saved["captive_portal"], saved["private_mac_address"], saved["record_count"]));
        Assert.Equal(("2023-01-02T01:00:00Z", "2023-01-05T01:00:00Z", "auto-joined by system", "2023-01-02T00:00:00Z"),
            (saved["user_joined_utc"], saved["auto_joined_utc"], saved["connect_mode"], saved["first_seen_utc"]));
        Assert.Equal(("10.5", "20.25", "2023-01-02T01:00:00Z"), (saved["gps_latitude"], saved["gps_longitude"], saved["location_utc"]));
        Assert.Equal("2022-01-01T00:00:00Z", saved["removed_utc"]);
        var gone = rows["TestNet-2"];
        Assert.Equal(("Removed from the phone's list", "2023-02-01T00:00:00Z", null), (gone["status"], gone["removed_utc"], gone["last_connected_utc"]));
        Assert.All(facts.Where(f => f.SubArtifact == "iPhone Wi-Fi Networks"), f => { Assert.Null(f.Severity); Assert.DoesNotContain("password", f.Fields.Keys); });
        Assert.Contains("1 saved, 2 removed", line);
        Assert.Contains("keychain", line);
    }

    [Fact]
    public void Wifi_entries_missing_expected_keys_are_disclosed_and_a_missing_file_is_not_a_failure()
    {
        var (facts, line) = ParseAll(true, ("SystemPreferencesDomain", "com.apple.wifi.known-networks.plist", Plist(
            "<key>wifi.network.ssid.TestNet-3</key><dict><key>SSID</key><data>" + B64("TestNet-3") + "</data></dict>")));
        var row = Assert.Single(facts, f => f.SubArtifact == "iPhone Wi-Fi Networks").Fields;
        Assert.Equal("TestNet-3", row["ssid"]);
        Assert.Null(row["security_type"]);
        Assert.Contains("1 entr(ies) without AddedAt, 1 without SupportedSecurityTypes", line);
        Assert.Contains("removed networks: not in the backup", line);
    }
}
