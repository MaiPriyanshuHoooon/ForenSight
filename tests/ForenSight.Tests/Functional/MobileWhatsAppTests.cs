using ForenSight.Core;
using ForenSight.Modules.Mobile;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #27 Phase 4: WhatsApp ChatStorage.sqlite, CallHistory.sqlite, ContactsV2.sqlite and LID.sqlite parsed from a synthetic encrypted backup (invented numbers and text).</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileWhatsAppTests
{
    private const string Password = "test-password-1";
    private const string Domain = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared";

    private static (List<Fact> Facts, string Line) Parse(params (string Path, byte[] Bytes)[] files)
    {
        var (facts, log) = ParseLog(files);
        return (facts, log.Single(l => l.StartsWith("iPhone backup contents parsed")));
    }

    private static (List<Fact> Facts, List<string> Log) ParseLog(params (string Path, byte[] Bytes)[] files)
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: files.Select(f => (Domain, f.Path, f.Bytes)).ToArray());
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = footprint,
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        var parsed = new IosPhoneModule().ParseBackup(context, backupDir, Password);
        return (parsed.Facts, footprint.Snapshot().Select(e => e.Detail).ToList());
    }

    private const string ChatTables = """
        CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZSESSIONTYPE INTEGER, ZHIDDEN INTEGER, ZARCHIVED INTEGER);
        CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT);
        CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZFILESIZE INTEGER, ZMOVIEDURATION REAL, ZLATITUDE REAL, ZLONGITUDE REAL, ZTITLE TEXT, ZVCARDNAME TEXT, ZVCARDSTRING TEXT);
        CREATE TABLE ZWAPROFILEPUSHNAME (Z_PK INTEGER PRIMARY KEY, ZJID TEXT, ZPUSHNAME TEXT);
        CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZMESSAGETYPE INTEGER, ZTEXT TEXT, ZMESSAGEDATE REAL, ZSENTDATE REAL, ZISFROMME INTEGER, ZSTARRED INTEGER, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER);
        """;

    private const string ChatRows = """
        INSERT INTO ZWACHATSESSION VALUES (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0);
        INSERT INTO ZWACHATSESSION VALUES (2, '20000000002-1700000000@g.us', 'Test Group', 1, 0, 0);
        INSERT INTO ZWACHATSESSION VALUES (3, '30000000003@lid', 'Lid Person', 0, 1, 1);
        INSERT INTO ZWACHATSESSION VALUES (4, '40000000004@newsletter', 'A Channel', 5, 0, 0);
        INSERT INTO ZWACHATSESSION VALUES (5, '50000000005@lid', '50000000005', 0, 0, 0);
        INSERT INTO ZWAGROUPMEMBER VALUES (1, '30000000003@lid', 'Lid Person');
        INSERT INTO ZWAMEDIAITEM VALUES (1, 'Message/Media/10000000001@s.whatsapp.net/a/b/abc123.jpg', 2048, NULL, 0, 0, 'a caption', NULL, 'image/jpeg');
        INSERT INTO ZWAMEDIAITEM VALUES (2, NULL, NULL, NULL, 28.5, 77.25, NULL, NULL, NULL);
        INSERT INTO ZWAMEDIAITEM VALUES (3, NULL, NULL, NULL, 0, 0, NULL, 'Bob Card', 'BEGIN:VCARD' || char(10) || 'FN:Bob Card' || char(10) || 'TEL;type=CELL:+10000000009' || char(10) || 'END:VCARD');
        INSERT INTO ZWAMEDIAITEM VALUES (4, 'Message/Media/x/voice.opus', 900, 12.4, 0, 0, NULL, NULL, 'audio/ogg');
        INSERT INTO ZWAMESSAGE VALUES (1, 0, 'hello there', 780000000, 779999990, 0, 0, 1, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (2, 0, 'hi back', 780000060, NULL, 1, 1, 1, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (3, 1, NULL, 780000120, 780000118, 0, 0, 1, NULL, 1);
        INSERT INTO ZWAMESSAGE VALUES (4, 14, NULL, 780000180, 780000178, 0, 0, 1, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (5, 6, NULL, 780000200, NULL, 0, 0, 2, 1, NULL);
        INSERT INTO ZWAMESSAGE VALUES (6, 0, 'group hello', 780000240, 780000239, 0, 0, 2, 1, NULL);
        INSERT INTO ZWAMESSAGE VALUES (7, 0, 'my group reply', 780000300, NULL, 1, 0, 2, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (8, 5, NULL, 780000360, NULL, 1, 0, 1, NULL, 2);
        INSERT INTO ZWAMESSAGE VALUES (9, 4, NULL, 780000420, NULL, 0, 0, 1, NULL, 3);
        INSERT INTO ZWAMESSAGE VALUES (10, 0, 'from the lid chat', 780000480, 780000479, 0, 0, 3, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (11, 0, 'channel post', 780000540, NULL, 0, 0, 4, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (12, 99, NULL, 780000600, NULL, 0, 0, 1, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (13, 98, 'some new kind', 780000660, NULL, 0, 0, 1, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (14, 3, NULL, 780000720, NULL, 1, 0, 1, NULL, 4);
        INSERT INTO ZWAMESSAGE VALUES (15, 0, 'who is this', 780000780, NULL, 0, 0, 5, NULL, NULL);
        """;

    private static byte[] Chat(string tables = ChatTables, string rows = ChatRows) => IosBackupFixture.SqliteBytes(tables + rows);

    private static readonly byte[] Lid = IosBackupFixture.SqliteBytes("""
        CREATE TABLE ZWAZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZPHONENUMBER TEXT, ZDISPLAYNAME TEXT);
        INSERT INTO ZWAZACCOUNT VALUES (1, '30000000003@lid', '10000000003', NULL);
        """);

    private static readonly byte[] Contacts = IosBackupFixture.SqliteBytes("""
        CREATE TABLE ZWAADDRESSBOOKCONTACT (Z_PK INTEGER PRIMARY KEY, ZLID TEXT, ZPHONENUMBER TEXT, ZWHATSAPPID TEXT, ZFULLNAME TEXT);
        INSERT INTO ZWAADDRESSBOOKCONTACT VALUES (1, '30000000003@lid', '555 0100', '10000000003@s.whatsapp.net', 'Saved Lid Person');
        """);

    private static List<Fact> Msgs(List<Fact> facts) => facts.Where(f => f.SubArtifact == "WhatsApp Messages" && f.Fields.GetValueOrDefault("app") == "WhatsApp").ToList();

    private static Fact Row(List<Fact> facts, string id) => Msgs(facts).Single(f => f.Fields.GetValueOrDefault("record_id") == id);

    [Fact]
    public void Messages_decode_type_direction_and_chat_kind_into_the_shared_vocabulary()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid), ("ContactsV2.sqlite", Contacts));
        var rows = Msgs(facts);
        Assert.Equal(12, rows.Count); // 15 less the group notice, the channel post and the empty protocol row
        var hello = Row(facts, "wa:1");
        Assert.Equal(("incoming", "+10000000001", "Asha Test", "hello there", "Text", "one-to-one"), (hello.Fields.GetValueOrDefault("direction"), hello.Fields.GetValueOrDefault("counterpart"), hello.Fields.GetValueOrDefault("counterpart_name"), hello.Fields.GetValueOrDefault("body"), hello.Fields.GetValueOrDefault("message_type"), hello.Fields.GetValueOrDefault("chat_type")));
        Assert.StartsWith("2025-", hello.Fields.GetValueOrDefault("timestamp_utc"));
        Assert.Equal("outgoing", Row(facts, "wa:2").Fields.GetValueOrDefault("direction"));
        Assert.Equal("true", Row(facts, "wa:2").Fields.GetValueOrDefault("starred"));
        Assert.Equal("Location", Row(facts, "wa:8").Fields.GetValueOrDefault("message_type"));
        Assert.Equal(("28.5", "77.25"), (Row(facts, "wa:8").Fields.GetValueOrDefault("gps_latitude"), Row(facts, "wa:8").Fields.GetValueOrDefault("gps_longitude")));
        Assert.Equal(("Voice or audio", "12"), (Row(facts, "wa:14").Fields.GetValueOrDefault("message_type"), Row(facts, "wa:14").Fields.GetValueOrDefault("duration_seconds")));
        Assert.Contains("WhatsApp Messages (ChatStorage.sqlite): 14", line); // 12 messages, the notice as an event row and its group's summary
        Assert.Contains("1 incoming channel post(s)", line);
    }

    [Fact]
    public void An_unverified_type_is_kept_with_its_code_and_an_empty_one_is_counted_not_emitted()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()));
        Assert.Equal("other (type 98)", Row(facts, "wa:13").Fields.GetValueOrDefault("message_type"));
        Assert.DoesNotContain(Msgs(facts), f => f.Fields.GetValueOrDefault("record_id") == "wa:12");
        Assert.Contains("1 protocol row(s) with no text or media (types 99)", line);
        Assert.Contains("1 group and chat notice(s) kept as individual event rows", line);
        Assert.Contains("1 incoming channel post(s)", line);
        var notice = Assert.Single(facts, f => f.SubArtifact == "WhatsApp Group Events");
        Assert.Equal("group event (type unknown)", notice.Fields.GetValueOrDefault("action")); // the fixture has no event-type column
    }

    [Fact]
    public void A_message_deleted_for_everyone_is_kept_and_flagged()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()));
        var gone = Row(facts, "wa:4");
        Assert.Equal(("true", "Deleted for everyone", "+10000000001"), (gone.Fields.GetValueOrDefault("deleted"), gone.Fields.GetValueOrDefault("message_type"), gone.Fields.GetValueOrDefault("counterpart")));
        Assert.Null(Row(facts, "wa:1").Fields.GetValueOrDefault("deleted"));
        Assert.Contains("1 deleted for everyone (kept, flagged)", line);
    }

    [Fact]
    public void Group_messages_name_the_sender_and_outgoing_ones_name_no_one()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid), ("ContactsV2.sqlite", Contacts));
        var incoming = Row(facts, "wa:6");
        Assert.Equal(("group", "Test Group", "+10000000003", "Saved Lid Person"), (incoming.Fields.GetValueOrDefault("chat_type"), incoming.Fields.GetValueOrDefault("chat_name"), incoming.Fields.GetValueOrDefault("counterpart"), incoming.Fields.GetValueOrDefault("counterpart_name")));
        var outgoing = Row(facts, "wa:7");
        Assert.Equal(("outgoing", "Test Group"), (outgoing.Fields.GetValueOrDefault("direction"), outgoing.Fields.GetValueOrDefault("chat_name")));
        Assert.Null(outgoing.Fields.GetValueOrDefault("counterpart"));
        Assert.Equal(incoming.Fields.GetValueOrDefault("thread_id"), outgoing.Fields.GetValueOrDefault("thread_id"));
    }

    [Fact]
    public void A_privacy_id_resolves_to_a_number_through_the_lid_map_and_stays_an_id_when_it_cannot()
    {
        var (resolved, _) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid));
        var viaMap = Row(resolved, "wa:10");
        Assert.Equal(("+10000000003", "Lid Person", "true"), (viaMap.Fields.GetValueOrDefault("counterpart"), viaMap.Fields.GetValueOrDefault("counterpart_name"), viaMap.Fields.GetValueOrDefault("chat_hidden")));
        Assert.Null(viaMap.Fields.GetValueOrDefault("whatsapp_id"));
        var (bare, _) = Parse(("ChatStorage.sqlite", Chat()));
        var unresolved = Row(bare, "wa:15");
        Assert.Null(unresolved.Fields.GetValueOrDefault("counterpart"));
        Assert.Null(unresolved.Fields.GetValueOrDefault("counterpart_name")); // a partner name that is just a number is not a name
        Assert.Equal("50000000005@lid", unresolved.Fields.GetValueOrDefault("whatsapp_id"));
    }

    [Fact]
    public void Media_is_referenced_from_the_message_row_and_never_opened()
    {
        // the media file the row names is deliberately absent from the backup
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()));
        var image = Row(facts, "wa:3");
        Assert.Equal(("Image", "1", "abc123.jpg", "2048", "image/jpeg", "a caption"), (image.Fields.GetValueOrDefault("message_type"), image.Fields.GetValueOrDefault("attachment_count"), image.Fields.GetValueOrDefault("attachment_names"), image.Fields.GetValueOrDefault("attachment_size_bytes"), image.Fields.GetValueOrDefault("attachment_type"), image.Fields.GetValueOrDefault("media_title")));
        Assert.EndsWith("a/b/abc123.jpg", image.Fields.GetValueOrDefault("attachment_path"));
        Assert.Null(Row(facts, "wa:1").Fields.GetValueOrDefault("attachment_count"));
    }

    [Fact]
    public void A_contact_card_lists_the_numbers_it_shares()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()));
        var card = Row(facts, "wa:9");
        Assert.Equal(("Contact card", "Bob Card", "+10000000009"), (card.Fields.GetValueOrDefault("message_type"), card.Fields.GetValueOrDefault("shared_contact"), card.Fields.GetValueOrDefault("shared_contact_numbers")));
    }

    [Fact]
    public void A_missing_optional_column_or_table_degrades_the_field_and_is_disclosed()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat(ChatTables, ChatRows + "ALTER TABLE ZWAMEDIAITEM DROP COLUMN ZMOVIEDURATION; DROP TABLE ZWAPROFILEPUSHNAME;")));
        Assert.True(line.Contains("column(s) missing: ZWAMEDIAITEM.ZMOVIEDURATION"), line);
        Assert.DoesNotContain("table(s) missing", line); // the optional push-name table may be absent without a gap
        Assert.Equal(12, Msgs(facts).Count);
        Assert.Null(Row(facts, "wa:14").Fields.GetValueOrDefault("duration_seconds"));
    }

    [Fact]
    public void A_missing_required_table_is_disclosed_and_parses_nothing()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes("CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY);")));
        Assert.Empty(Msgs(facts));
        Assert.Contains("WhatsApp Messages (ChatStorage.sqlite): SCHEMA NOT RECOGNISED", line);
        Assert.Contains("ZWACHATSESSION", line);
    }

    [Fact]
    public void Coverage_reports_the_database_read_and_ignores_the_one_that_is_absent()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[] { (Domain, "ChatStorage.sqlite", Chat()) });
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        var inv = new IosPhoneModule().ParseBackup(context, backupDir, Password).Inventory;
        Assert.Equal("parsed — WhatsApp Messages (ChatStorage.sqlite) (14 rows)", PhoneCoverage.Ios("net.whatsapp.WhatsApp", inv));
    }

    [Fact]
    public void Calls_carry_direction_video_duration_and_the_aggregate_s_person()
    {
        var calls = IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER, ZFIRSTDATE REAL);
            CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, Z_FOK_1CALLEVENTS INTEGER, ZDATE REAL, ZDURATION REAL, ZGROUPJIDSTRING TEXT, ZOUTCOME INTEGER);
            CREATE TABLE ZWACDCALLEVENTPARTICIPANT (Z_PK INTEGER PRIMARY KEY, Z1PARTICIPANTS INTEGER, Z_FOK_1PARTICIPANTS INTEGER, ZJIDSTRING TEXT);
            INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 1, 0, 0, 780000000), (2, 1, 1, 1, 780001000), (3, 0, 0, 1, 780002000), (4, 1, 0, 1, 780003000);
            INSERT INTO ZWACDCALLEVENT VALUES (1, 1, 0, 780000000, 61.4, NULL, 0), (2, 2, 0, 780001000, 0, NULL, 4), (3, 3, 0, 780002000, 5, NULL, 0), (4, 3, 1, 780002100, 0, NULL, 1), (5, 4, 0, 780003000, 30, '20000000002-1@g.us', 0);
            INSERT INTO ZWACDCALLEVENTPARTICIPANT VALUES (1, 1, 0, '10000000001@s.whatsapp.net'), (2, 2, 0, '10000000001@s.whatsapp.net'), (3, 3, 0, '30000000003@lid'), (4, 4, 0, '10000000001@s.whatsapp.net'), (5, 4, 1, '30000000003@lid');
            """);
        var (facts, line) = Parse(("CallHistory.sqlite", calls), ("LID.sqlite", Lid));
        var rows = facts.Where(f => f.SubArtifact == "WhatsApp Calls" && f.Fields.ContainsKey("call_type")).OrderBy(f => f.Fields.GetValueOrDefault("timestamp_utc")).ToList();
        Assert.Equal(5, rows.Count);
        Assert.Equal(("incoming", "+10000000001", "61", "true", "voice"), (rows[0].Fields.GetValueOrDefault("direction"), rows[0].Fields.GetValueOrDefault("counterpart"), rows[0].Fields.GetValueOrDefault("duration_seconds"), rows[0].Fields.GetValueOrDefault("answered"), rows[0].Fields.GetValueOrDefault("call_type")));
        Assert.Equal(("missed", "false", "video"), (rows[1].Fields.GetValueOrDefault("direction"), rows[1].Fields.GetValueOrDefault("answered"), rows[1].Fields.GetValueOrDefault("call_type")));
        Assert.Equal(("outgoing", "+10000000003"), (rows[2].Fields.GetValueOrDefault("direction"), rows[2].Fields.GetValueOrDefault("counterpart")));
        Assert.Equal("+10000000003", rows[3].Fields.GetValueOrDefault("counterpart")); // the second event of one aggregate shares its person
        Assert.Equal(("true", "+10000000001; +10000000003"), (rows[4].Fields.GetValueOrDefault("group_call"), rows[4].Fields.GetValueOrDefault("participants")));
        Assert.Null(rows[4].Fields.GetValueOrDefault("counterpart"));
        Assert.Contains("WhatsApp Calls (CallHistory.sqlite): 5", line);
    }

    private static string Db(TempDirectory dir, byte[] bytes)
    {
        var path = Path.Combine(dir.Path, Guid.NewGuid().ToString("N") + ".sqlite");
        File.WriteAllBytes(path, bytes);
        return path;
    }

    // Z_PK declared without PRIMARY KEY: the shape a hostile file would use to repeat or null a key.
    private const string LooseTables = """
        CREATE TABLE ZWACHATSESSION (Z_PK INTEGER, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZSESSIONTYPE INTEGER, ZHIDDEN INTEGER, ZARCHIVED INTEGER);
        CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER, ZMEMBERJID TEXT, ZCONTACTNAME TEXT);
        CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER, ZMEDIALOCALPATH TEXT, ZFILESIZE INTEGER, ZMOVIEDURATION REAL, ZLATITUDE REAL, ZLONGITUDE REAL, ZTITLE TEXT, ZVCARDNAME TEXT, ZVCARDSTRING TEXT);
        CREATE TABLE ZWAMESSAGE (Z_PK INTEGER, ZMESSAGETYPE INTEGER, ZTEXT TEXT, ZMESSAGEDATE REAL, ZSENTDATE REAL, ZISFROMME INTEGER, ZSTARRED INTEGER, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER, ZGROUPEVENTTYPE INTEGER);
        """;

    [Fact]
    public void A_repeated_key_in_a_side_table_or_the_message_table_never_multiplies_a_row()
    {
        using var dir = new TempDirectory();
        var db = Db(dir, IosBackupFixture.SqliteBytes(LooseTables + """
            INSERT INTO ZWACHATSESSION VALUES (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0), (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0), (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0);
            INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000002@s.whatsapp.net', 'A'), (1, '10000000002@s.whatsapp.net', 'A');
            INSERT INTO ZWAMEDIAITEM VALUES (1, 'Message/Media/a/abc.jpg', 10, NULL, 0, 0, NULL, NULL, 'image/jpeg'), (1, 'Message/Media/a/abc.jpg', 10, NULL, 0, 0, NULL, NULL, 'image/jpeg');
            INSERT INTO ZWAMESSAGE VALUES (1, 1, NULL, 780000000, NULL, 0, 0, 1, NULL, 1, NULL), (2, 0, 'twice', 780000010, NULL, 0, 0, 1, NULL, NULL, NULL), (2, 0, 'twice', 780000010, NULL, 0, 0, 1, NULL, NULL, NULL);
            """));
        var (rows, removed) = IosParsers.WhatsAppChats("mobile.ios", db);
        Assert.Equal(new[] { "wa:1", "wa:2" }, rows.Select(f => f.Fields.GetValueOrDefault("record_id")).OrderBy(x => x).ToArray());
        Assert.Equal("1", rows.Single(f => f.Fields.GetValueOrDefault("record_id") == "wa:1").Fields.GetValueOrDefault("attachment_count"));
        Assert.Contains("1 row(s) repeating an earlier message's key", removed);
        Assert.Contains("duplicate", removed);
    }

    [Fact]
    public void A_null_key_row_in_any_table_costs_only_that_row()
    {
        using var dir = new TempDirectory();
        var db = Db(dir, IosBackupFixture.SqliteBytes(LooseTables + """
            INSERT INTO ZWACHATSESSION VALUES (NULL, 'x', 'x', 0, 0, 0), (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0);
            INSERT INTO ZWAGROUPMEMBER VALUES (NULL, 'x', 'x');
            INSERT INTO ZWAMEDIAITEM VALUES (NULL, 'x', 1, NULL, 0, 0, NULL, NULL, NULL);
            INSERT INTO ZWAMESSAGE VALUES (NULL, 0, 'no key', 780000000, NULL, 0, 0, 1, NULL, NULL, NULL), (1, 0, 'kept', 780000010, NULL, 0, 0, 1, NULL, NULL, NULL), (2, 0, 'kept too', 780000020, NULL, 0, 0, 1, NULL, NULL, NULL);
            """));
        var (rows, removed) = IosParsers.WhatsAppChats("mobile.ios", db);
        Assert.Equal(new[] { "kept", "kept too" }, rows.Select(f => f.Fields.GetValueOrDefault("body")).OrderBy(x => x).ToArray());
        Assert.Contains("1 row(s) with no usable key", removed);
        Assert.Contains("unusable key(s) in the chat, member and media tables ignored", removed);
    }

    [Fact]
    public void Ids_that_repeat_sms_db_ids_stay_separate_conversations_and_records()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()));
        var messages = facts.Where(f => f.SubArtifact is "Messages" or "WhatsApp Messages").ToList();
        Assert.Contains(messages, f => f.Fields.GetValueOrDefault("app") != "WhatsApp"); // the iMessage rows are there, with ROWIDs 1 and 2 like the WhatsApp ones
        Assert.Empty(messages.GroupBy(f => f.Fields.GetValueOrDefault("record_id")).Where(g => g.Count() > 1));
        var wa = messages.Where(f => f.Fields.GetValueOrDefault("app") == "WhatsApp").Select(f => f.Fields.GetValueOrDefault("thread_id")).ToHashSet();
        var other = messages.Where(f => f.Fields.GetValueOrDefault("app") != "WhatsApp").Select(f => f.Fields.GetValueOrDefault("thread_id")).ToHashSet();
        Assert.Empty(wa.Intersect(other));
        Assert.All(wa, t => Assert.StartsWith("wa:", t));
    }

    private const string NoticeTables = """
        CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZSESSIONTYPE INTEGER, ZHIDDEN INTEGER, ZARCHIVED INTEGER);
        CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT);
        CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZMESSAGETYPE INTEGER, ZTEXT TEXT, ZMESSAGEDATE REAL, ZSENTDATE REAL, ZISFROMME INTEGER, ZSTARRED INTEGER, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER, ZGROUPEVENTTYPE INTEGER);
        INSERT INTO ZWACHATSESSION VALUES (1, '20000000002-1700000000@g.us', 'Test Group', 1, 0, 0), (2, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0), (3, '40000000004@newsletter', 'A Channel', 5, 0, 0);
        INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000002@s.whatsapp.net', NULL), (2, '30000000003@lid', 'Lid Person'), (3, '10000000005@s.whatsapp.net', NULL);
        INSERT INTO ZWAMESSAGE VALUES (1, 6, 'A New Subject', 780000100, NULL, 0, 0, 1, 2, NULL, 1);
        INSERT INTO ZWAMESSAGE VALUES (2, 6, '30000000003@lid', 780000200, NULL, 0, 0, 1, 1, NULL, 2);
        INSERT INTO ZWAMESSAGE VALUES (3, 6, NULL, 780000300, NULL, 0, 0, 1, 1, NULL, 3);
        INSERT INTO ZWAMESSAGE VALUES (4, 6, '30000000003@lid', 780000400, NULL, 0, 0, 1, 3, NULL, 7);
        INSERT INTO ZWAMESSAGE VALUES (5, 6, '{"k":true}', 780000500, NULL, 0, 0, 1, NULL, NULL, 99);
        INSERT INTO ZWAMESSAGE VALUES (6, 6, '30000000003@lid', 780000600, NULL, 1, 0, 1, 1, NULL, 2);
        INSERT INTO ZWAMESSAGE VALUES (7, 10, NULL, 780000700, NULL, 0, 0, 2, NULL, NULL, 5);
        INSERT INTO ZWAMESSAGE VALUES (8, 0, 'my own channel post', 780000800, NULL, 1, 0, 3, NULL, NULL, NULL);
        INSERT INTO ZWAMESSAGE VALUES (9, 0, 'someone else channel post', 780000900, NULL, 0, 0, 3, NULL, NULL, NULL);
        """;

    [Fact]
    public void Every_group_notice_is_its_own_event_row_and_each_group_gets_one_summary()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes(NoticeTables)), ("LID.sqlite", Lid));
        var events = facts.Where(f => f.SubArtifact == "WhatsApp Group Events").OrderBy(f => f.Fields.GetValueOrDefault("record_id"), StringComparer.Ordinal).ToList();
        Assert.Equal(7, events.Count);
        string V(string id, string key) => events.Single(f => f.Fields.GetValueOrDefault("record_id") == "wa:" + id).Fields.GetValueOrDefault(key)!;
        Assert.Equal(("group subject changed", "A New Subject", "Test Group", "+10000000003", "incoming"), (V("1", "action"), V("1", "new_subject"), V("1", "chat_name"), V("2", "counterpart"), V("1", "direction")));
        Assert.Equal(("member joined or was added", "+10000000002", "+10000000003"), (V("2", "action"), V("2", "affected_members"), V("2", "counterpart")));
        Assert.Equal(("member left", "+10000000002"), (V("3", "action"), V("3", "affected_members")));
        Assert.Equal(("member removed", "+10000000005"), (V("4", "action"), V("4", "affected_members")));
        Assert.Equal(("group event (type 99)", "99", "{\"k\":true}"), (V("5", "action"), V("5", "event_code"), V("5", "notice_text")));
        Assert.Equal(("true", "outgoing"), (V("6", "from_me"), V("6", "direction")));
        Assert.Null(events.Single(f => f.Fields.GetValueOrDefault("record_id") == "wa:6").Fields.GetValueOrDefault("counterpart")); // the owner's own act names no other person
        Assert.Equal("chat notice (type 5)", V("7", "action"));
        var summary = Assert.Single(facts, f => f.SubArtifact == "WhatsApp Group Summary"); // only the group is rolled up
        Assert.Equal(("6", "2", "1", "1", "1", "1", "1"), (summary.Fields.GetValueOrDefault("notice_count"), summary.Fields.GetValueOrDefault("members_joined_or_added_count"), summary.Fields.GetValueOrDefault("members_removed_count"),
            summary.Fields.GetValueOrDefault("members_left_count"), summary.Fields.GetValueOrDefault("subject_changes_count"), summary.Fields.GetValueOrDefault("other_notices_count"), summary.Fields.GetValueOrDefault("owner_caused_count")));
        Assert.Contains("+10000000005", summary.Fields.GetValueOrDefault("members_removed"));
        Assert.True(string.CompareOrdinal(summary.Fields.GetValueOrDefault("first_utc"), summary.Fields.GetValueOrDefault("last_utc")) < 0);
        Assert.Contains("7 group and chat notice(s) kept as individual event rows", line);
        // the owner's own channel post is kept; someone else's is removed and counted
        Assert.Contains(facts, f => f.SubArtifact == "WhatsApp Messages" && f.Fields.GetValueOrDefault("body") == "my own channel post");
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("body") == "someone else channel post");
        Assert.Contains("1 incoming channel post(s)", line);
    }

    [Fact]
    public void A_whatsapp_call_in_both_the_system_log_and_its_own_history_is_one_row()
    {
        var t = IosBackupFixture.T0.ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        var calls = IosBackupFixture.SqliteBytes($"""
            CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER);
            CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, Z_FOK_1CALLEVENTS INTEGER, ZDATE REAL, ZDURATION REAL, ZGROUPJIDSTRING TEXT, ZOUTCOME INTEGER);
            CREATE TABLE ZWACDCALLEVENTPARTICIPANT (Z_PK INTEGER PRIMARY KEY, Z1PARTICIPANTS INTEGER, Z_FOK_1PARTICIPANTS INTEGER, ZJIDSTRING TEXT);
            INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 1, 0, 0);
            INSERT INTO ZWACDCALLEVENT VALUES (1, 1, 0, {t} + 3601.5, 1023.2, NULL, 0), (2, 1, 0, {t} + 3600, 7, NULL, 0);
            INSERT INTO ZWACDCALLEVENTPARTICIPANT VALUES (1, 1, 0, '447700900123@s.whatsapp.net');
            """);
        var (facts, log) = ParseLog(("CallHistory.sqlite", calls));
        var wa = facts.Where(f => f.SubArtifact is "Call Log" or "WhatsApp Calls" && f.Fields.GetValueOrDefault("app") == "WhatsApp").ToList();
        Assert.Equal(2, wa.Count); // the fixture's system WhatsApp call and WhatsApp's two events are three records of two calls
        var merged = Assert.Single(wa, f => f.Fields.GetValueOrDefault("record_count") == "2");
        Assert.Equal(("wa:1", "1", "+447700900123"), (merged.Fields.GetValueOrDefault("record_id"), merged.Fields.GetValueOrDefault("system_call_record_id"), merged.Fields.GetValueOrDefault("counterpart")));
        Assert.Contains("system call log", merged.Fields.GetValueOrDefault("sources"));
        Assert.Contains(wa, f => f.Fields.GetValueOrDefault("record_id") == "wa:2" && !f.Fields.ContainsKey("record_count")); // a different duration is a different call
        Assert.Contains(facts, f => f.SubArtifact == "Call Log" && f.Fields.GetValueOrDefault("app") == "Phone");
        Assert.Contains(log, l => l.Contains("1 WhatsApp call(s) were in both"));
    }

    private const string RosterTables = """
        CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT, ZSESSIONTYPE INTEGER, ZHIDDEN INTEGER, ZARCHIVED INTEGER);
        CREATE TABLE ZWAMESSAGE (Z_PK INTEGER PRIMARY KEY, ZMESSAGETYPE INTEGER, ZTEXT TEXT, ZMESSAGEDATE REAL, ZSENTDATE REAL, ZISFROMME INTEGER, ZSTARRED INTEGER, ZCHATSESSION INTEGER, ZGROUPMEMBER INTEGER, ZMEDIAITEM INTEGER, ZGROUPEVENTTYPE INTEGER);
        INSERT INTO ZWACHATSESSION VALUES (1, '20000000002-1700000000@g.us', 'Roster Group', 1, 0, 0), (2, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0);
        """;

    private const string FullMemberTable = "CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT, ZCHATSESSION INTEGER, ZISACTIVE INTEGER, ZISADMIN INTEGER);";

    private static List<Fact> Summaries(string extraSql, out string line, string memberTable = FullMemberTable)
    {
        var (facts, l) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes(RosterTables + memberTable + extraSql)));
        line = l;
        return facts.Where(f => f.SubArtifact == "WhatsApp Group Summary").ToList();
    }

    [Fact]
    public void A_group_with_a_roster_and_no_notices_gets_a_summary_with_current_admin_and_former_members()
    {
        var s = Assert.Single(Summaries("""
            INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000011@s.whatsapp.net', 'Zed Test', 1, 1, 1), (2, '10000000012@s.whatsapp.net', 'Amy Test', 1, 1, 0), (3, '10000000013@s.whatsapp.net', NULL, 1, 0, 0),
                (4, '10000000011@s.whatsapp.net', 'Zed Test', 1, 1, 1), (5, '10000000099@s.whatsapp.net', 'Other Chat', 2, 1, 0);
            CREATE TABLE ZWAGROUPINFO (Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZCREATIONDATE REAL, ZCREATORJID TEXT);
            INSERT INTO ZWAGROUPINFO VALUES (1, 1, 780000000, '10000000012@s.whatsapp.net');
            """, out var line));
        Assert.Equal("Roster Group", s.Fields["chat_name"]);
        Assert.Equal("2", s.Fields["current_members_count"]);
        Assert.Equal("Amy Test (+10000000012); Zed Test (+10000000011) [admin]", s.Fields["current_members"]);
        Assert.Equal("1", s.Fields["admins_count"]);
        Assert.Equal(("1", "+10000000013"), (s.Fields["former_members_count"], s.Fields["former_members"]));
        Assert.Equal("Amy Test (+10000000012)", s.Fields["group_created_by"]);
        Assert.NotNull(s.Fields.GetValueOrDefault("group_created_utc"));
        Assert.Equal("0", s.Fields["notice_count"]);
        Assert.Contains("ZWAGROUPMEMBERSCHANGE is not read", line);
    }

    [Fact]
    public void A_roster_summary_degrades_when_group_info_or_the_admin_column_is_missing()
    {
        var s = Assert.Single(Summaries("INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000011@s.whatsapp.net', 'Zed Test', 1, 1);", out _, "CREATE TABLE ZWAGROUPMEMBER (Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT, ZCHATSESSION INTEGER, ZISACTIVE INTEGER);"));
        Assert.Equal("1", s.Fields["current_members_count"]);
        Assert.Equal("0", s.Fields["admins_count"]);
        Assert.DoesNotContain("group_created_utc", s.Fields.Keys);
        Assert.DoesNotContain("group_created_by", s.Fields.Keys);
    }

    [Fact]
    public void A_roster_list_is_capped_at_1100_people_and_the_cap_is_disclosed()
    {
        var s = Assert.Single(Summaries("""
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200)
            INSERT INTO ZWAGROUPMEMBER SELECT i, '2' || printf('%010d', i) || '@s.whatsapp.net', NULL, 1, 1, 0 FROM n;
            """, out var line));
        Assert.Equal("1200", s.Fields["current_members_count"]);
        Assert.EndsWith("(+100 more)", s.Fields["current_members"]);
        Assert.Contains("1 group(s) hit the 1,100-person list cap", line);
    }

    private static Fact Call(string sub, string id, string time, string direction, string? counterpart, string? dur = "30", bool group = false, string? participants = null) =>
        new("mobile.ios", sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["app"] = "WhatsApp", ["record_id"] = id, ["timestamp_utc"] = time, ["direction"] = direction, ["counterpart"] = counterpart, ["duration_seconds"] = dur,
            ["group_call"] = group ? "true" : null, ["participants"] = participants, ["answered"] = "true",
        }.Where(kv => kv.Value is not null).ToDictionary(kv => kv.Key, kv => kv.Value));

    [Fact]
    public void A_merged_call_keeps_the_system_rows_own_direction_counterpart_and_answered()
    {
        var facts = new List<Fact> { Call("WhatsApp Calls", "wa:1", "2026-01-01T10:00:00Z", "incoming", null), Call("Call Log", "7", "2026-01-01T10:00:01Z", "incoming", "+10000000001") };
        Assert.Equal(1, IosParsers.MergeWhatsAppCalls(facts, out var conflicts));
        Assert.Equal(0, conflicts);
        var m = Assert.Single(facts).Fields;
        Assert.Equal(("+10000000001", "+10000000001", "incoming", "true"), (m["counterpart"], m["system_counterpart"], m["system_direction"], m["system_answered"]));
    }

    [Fact]
    public void A_pair_that_disagrees_in_direction_or_counterpart_stays_two_rows_and_is_counted()
    {
        var facts = new List<Fact>
        {
            Call("WhatsApp Calls", "wa:1", "2026-01-01T10:00:00Z", "outgoing", "+10000000001"), Call("Call Log", "7", "2026-01-01T10:00:01Z", "incoming", "+10000000001"),
            Call("WhatsApp Calls", "wa:2", "2026-01-01T11:00:00Z", "incoming", "+10000000001"), Call("Call Log", "8", "2026-01-01T11:00:01Z", "incoming", "+10000000002"),
        };
        Assert.Equal(0, IosParsers.MergeWhatsAppCalls(facts, out var conflicts));
        Assert.Equal((4, 2), (facts.Count, conflicts));
    }

    [Fact]
    public void A_group_call_never_takes_the_system_counterpart_and_an_absent_one_cannot_block_a_merge()
    {
        var facts = new List<Fact>
        {
            Call("WhatsApp Calls", "wa:1", "2026-01-01T10:00:00Z", "incoming", null, group: true, participants: "+10000000001; +10000000002"), Call("Call Log", "7", "2026-01-01T10:00:01Z", "incoming", "+10000000001"),
            Call("WhatsApp Calls", "wa:2", "2026-01-01T12:00:00Z", "incoming", null, group: true, participants: "+10000000001"), Call("Call Log", "9", "2026-01-01T12:00:01Z", "incoming", "(withheld)"),
        };
        Assert.Equal(2, IosParsers.MergeWhatsAppCalls(facts, out _));
        Assert.All(facts, f => Assert.DoesNotContain("counterpart", f.Fields.Keys));
        Assert.All(facts, f => Assert.Contains("system_counterpart", f.Fields.Keys));
    }

    [Fact]
    public void A_notice_keeps_its_text_unless_it_was_read_as_the_actor_or_the_subject_and_warns_on_hidden_characters()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes(NoticeTables.Replace("INSERT INTO ZWAMESSAGE VALUES (3, 6, NULL,", "INSERT INTO ZWAMESSAGE VALUES (3, 6, 'left note \u202e text',").Replace("\u202e", "\u202e")
            .Replace("'left note \u202e text'", "'left note ' || char(8238) || ' text'"))));
        var ev = facts.Where(f => f.SubArtifact == "WhatsApp Group Events").ToDictionary(f => f.Fields["record_id"]!);
        Assert.Contains("left note", ev["wa:3"].Fields["notice_text"]);
        Assert.Contains("U+202E", ev["wa:3"].Fields["name_warning"]);
        Assert.DoesNotContain("notice_text", ev["wa:2"].Fields.Keys); // read as the acting admin's id
        Assert.DoesNotContain("notice_text", ev["wa:1"].Fields.Keys); // read as the subject
    }

    [Fact]
    public void A_broadcast_list_gets_its_own_summary_labelled_as_a_broadcast_list_with_its_recipients()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes(RosterTables + FullMemberTable + """
            INSERT INTO ZWACHATSESSION VALUES (3, '1700000000@broadcast', 'My List', 2, 0, 0);
            INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000021@s.whatsapp.net', 'Rec One', 3, 1, 0), (2, '10000000022@s.whatsapp.net', 'Rec Two', 3, 1, 0), (3, '10000000023@s.whatsapp.net', 'Stray', 2, 1, 0);
            """)));
        var b = Assert.Single(facts, f => f.SubArtifact == "WhatsApp Group Summary" && f.Fields.GetValueOrDefault("chat_type") == "broadcast list");
        Assert.Equal(("My List", "2"), (b.Fields["chat_name"], b.Fields["current_members_count"]));
        Assert.DoesNotContain("group_created_utc", b.Fields.Keys);
        Assert.Contains("1 member row(s) on one-to-one chats", line);
        Assert.Contains("broadcast list", line);
    }

    [Fact]
    public void A_protocol_row_with_no_text_is_removed_even_when_it_names_a_group_member()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat(rows: ChatRows + """
            INSERT INTO ZWAMESSAGE VALUES (16, 12, NULL, 780000900, NULL, 0, 0, 2, 1, NULL);
            INSERT INTO ZWAMESSAGE VALUES (17, 12, NULL, 780000960, NULL, 0, 0, 2, NULL, NULL);
            """)));
        Assert.DoesNotContain(Msgs(facts), f => f.Fields["record_id"] is "wa:16" or "wa:17");
    }

    [Fact]
    public void The_status_session_is_not_a_broadcast_list_and_spawns_no_summary()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat(rows: ChatRows + """
            INSERT INTO ZWACHATSESSION VALUES (6, 'status@broadcast', NULL, 3, 0, 0);
            INSERT INTO ZWAGROUPMEMBER VALUES (9, '10000000031@s.whatsapp.net', 'Viewer');
            INSERT INTO ZWAMESSAGE VALUES (16, 0, 'my status', 780000900, NULL, 1, 0, 6, NULL, NULL);
            """)));
        Assert.Equal("status", Msgs(facts).Single(f => f.Fields["record_id"] == "wa:16").Fields["chat_type"]);
        Assert.DoesNotContain(facts, f => f.SubArtifact == "WhatsApp Group Summary" && f.Fields.GetValueOrDefault("chat_type") == "broadcast list");
    }

    [Fact]
    public void A_merge_with_an_unknown_whatsapp_direction_takes_the_system_direction_and_equal_numbers_in_other_forms_agree()
    {
        var facts = new List<Fact>
        {
            Call("WhatsApp Calls", "wa:1", "2026-01-01T10:00:00Z", "unknown", "+447700900123"), Call("Call Log", "7", "2026-01-01T10:00:01Z", "outgoing", "07700900123"),
            Call("WhatsApp Calls", "wa:2", "2026-01-01T12:00:00Z", "incoming", null, group: true, participants: "+10000000001; +10000000002"), Call("Call Log", "9", "2026-01-01T12:00:01Z", "incoming", "+10000000003"),
        };
        Assert.Equal(1, IosParsers.MergeWhatsAppCalls(facts, out var conflicts));
        Assert.Equal(1, conflicts); // the group call's participants do not include the system number
        Assert.Equal("outgoing", facts.Single(f => f.Fields["record_id"] == "wa:1").Fields["direction"]);
    }

    [Fact]
    public void A_person_in_both_lists_counts_once_as_current_and_an_admin_past_the_cap_is_still_counted()
    {
        var s = Assert.Single(Summaries("""
            INSERT INTO ZWAGROUPMEMBER VALUES (1, '10000000011@s.whatsapp.net', 'Zed Test', 1, 0, 0), (2, '10000000011@s.whatsapp.net', 'Zed Test', 1, 1, 0);
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200)
            INSERT INTO ZWAGROUPMEMBER SELECT 100 + i, '2' || printf('%010d', i) || '@s.whatsapp.net', NULL, 1, 1, CASE WHEN i = 1200 THEN 1 ELSE 0 END FROM n;
            """, out _));
        Assert.Equal(("1201", "1", "0"), (s.Fields["current_members_count"], s.Fields["admins_count"], s.Fields.GetValueOrDefault("former_members_count", "0")));
    }

    [Fact]
    public void A_hidden_character_far_into_a_long_notice_text_is_still_warned_about()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", IosBackupFixture.SqliteBytes(NoticeTables.Replace("INSERT INTO ZWAMESSAGE VALUES (3, 6, NULL,", "INSERT INTO ZWAMESSAGE VALUES (3, 6, printf('%0400d', 7) || char(8238) || 'x',"))));
        var ev = facts.Single(f => f.SubArtifact == "WhatsApp Group Events" && f.Fields["record_id"] == "wa:3");
        Assert.Contains("U+202E", ev.Fields["name_warning"]);
    }

    [Fact]
    public void Ten_thousand_participants_by_ten_thousand_events_on_one_aggregate_stays_bounded()
    {
        using var dir = new TempDirectory();
        var db = Db(dir, IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER);
            CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, Z_FOK_1CALLEVENTS INTEGER, ZDATE REAL, ZDURATION REAL, ZGROUPJIDSTRING TEXT, ZOUTCOME INTEGER);
            CREATE TABLE ZWACDCALLEVENTPARTICIPANT (Z_PK INTEGER PRIMARY KEY, Z1PARTICIPANTS INTEGER, Z_FOK_1PARTICIPANTS INTEGER, ZJIDSTRING TEXT);
            INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 1, 0, 1);
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) INSERT INTO ZWACDCALLEVENT SELECT i, 1, 0, 780000000 + i, 5, '20000000002-1@g.us', 0 FROM n;
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) INSERT INTO ZWACDCALLEVENTPARTICIPANT SELECT i, 1, 0, (10000000000 + i) || '@s.whatsapp.net' FROM n;
            """));
        var before = GC.GetAllocatedBytesForCurrentThread();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var (rows, note) = IosParsers.WhatsAppCalls("mobile.ios", db);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 300_000_000);
        Assert.Equal(10_000, rows.Count);
        Assert.Equal(256, rows[0].Fields.GetValueOrDefault("participants")!.Split("; ").Length);
        Assert.StartsWith("first 256 of", rows[0].Fields.GetValueOrDefault("participants_capped"));
        Assert.Contains("beyond 256", note);
    }

    [Fact]
    public void Connected_comes_from_the_events_own_outcome_and_an_unknown_direction_keeps_its_raw_value()
    {
        using var dir = new TempDirectory();
        var db = Db(dir, IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER);
            CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, ZDATE REAL, ZDURATION REAL, ZGROUPJIDSTRING TEXT, ZOUTCOME INTEGER);
            INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 1, 1, 0);
            INSERT INTO ZWACDCALLEVENT VALUES (1, 1, 780000000, 30, NULL, 0), (2, 1, 780000100, 0, NULL, 4), (3, 9, 780000200, NULL, NULL, NULL);
            """));
        var (rows, _) = IosParsers.WhatsAppCalls("mobile.ios", db);
        string? F(int i, string k) => rows[i].Fields.GetValueOrDefault(k);
        Assert.Equal(("incoming", "true", "connected"), (F(0, "direction"), F(0, "answered"), F(0, "call_outcome"))); // the aggregate says missed, this event talked
        Assert.Equal(("missed", "false", "not connected (outcome 4)"), (F(1, "direction"), F(1, "answered"), F(1, "call_outcome")));
        Assert.Equal(("unknown", null, "aggregate 9 not found"), (F(2, "direction"), F(2, "answered"), F(2, "raw_type")));
    }

    [Fact]
    public void Hidden_direction_characters_in_attachment_and_call_names_are_shown_not_trusted()
    {
        using var dir = new TempDirectory();
        var chat = Db(dir, IosBackupFixture.SqliteBytes(LooseTables + "INSERT INTO ZWACHATSESSION VALUES (1, '10000000001@s.whatsapp.net', 'Asha Test', 0, 0, 0); INSERT INTO ZWAMEDIAITEM VALUES (1, 'Message/Media/a/invoice\u202Etxt.exe', 10, NULL, 0, 0, NULL, NULL, 'application/pdf'); INSERT INTO ZWAMESSAGE VALUES (1, 8, NULL, 780000000, NULL, 0, 0, 1, NULL, 1, NULL);".Replace("\u202E", "‮")));
        var message = Assert.Single(IosParsers.WhatsAppChats("mobile.ios", chat).Rows);
        Assert.Contains("U+202E", message.Fields.GetValueOrDefault("name_warning"));
        var (facts, _) = Parse(("CallHistory.sqlite", IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZWAAGGREGATECALLEVENT (Z_PK INTEGER PRIMARY KEY, ZINCOMING INTEGER, ZMISSED INTEGER, ZVIDEO INTEGER);
            CREATE TABLE ZWACDCALLEVENT (Z_PK INTEGER PRIMARY KEY, Z1CALLEVENTS INTEGER, ZDATE REAL, ZDURATION REAL, ZGROUPJIDSTRING TEXT, ZOUTCOME INTEGER);
            CREATE TABLE ZWACDCALLEVENTPARTICIPANT (Z_PK INTEGER PRIMARY KEY, Z1PARTICIPANTS INTEGER, ZJIDSTRING TEXT);
            INSERT INTO ZWAAGGREGATECALLEVENT VALUES (1, 1, 0, 0);
            INSERT INTO ZWACDCALLEVENT VALUES (1, 1, 780000000, 30, NULL, 0);
            INSERT INTO ZWACDCALLEVENTPARTICIPANT VALUES (1, 1, '10000000007@s.whatsapp.net');
            """)), ("ContactsV2.sqlite", IosBackupFixture.SqliteBytes("""
            CREATE TABLE ZWAADDRESSBOOKCONTACT (Z_PK INTEGER PRIMARY KEY, ZLID TEXT, ZPHONENUMBER TEXT, ZWHATSAPPID TEXT, ZFULLNAME TEXT);
            INSERT INTO ZWAADDRESSBOOKCONTACT VALUES (1, '70000000007@lid', NULL, '10000000007@s.whatsapp.net', 'Evil' || char(8238) || 'Name');
            """)));
        var call = Assert.Single(facts, f => f.SubArtifact == "WhatsApp Calls" && f.Fields.GetValueOrDefault("record_id") == "wa:1");
        Assert.Contains("U+202E", call.Fields.GetValueOrDefault("name_warning"));
    }

    [Fact]
    public void A_missing_identity_database_is_disclosed()
    {
        var (_, line) = Parse(("ChatStorage.sqlite", Chat()));
        Assert.Contains("LID.sqlite is not in the backup", line);
        Assert.Contains("ContactsV2.sqlite is not in the backup", line);
    }

    [Fact]
    public void An_app_whose_databases_are_both_absent_is_not_reported_as_unparsed()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[] { (Domain, "Media/other.bin", new byte[] { 1 }) });
        var context = new CollectionContext
        {
            TargetPath = "ios:x", OutputDirectory = Path.Combine(dir.Path, "out"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            Device = new DeviceTarget(TargetKind.IosDevice, MobileIosTests.Udid),
        };
        var inv = new IosPhoneModule().ParseBackup(context, backupDir, Password).Inventory;
        Assert.DoesNotContain("no parser yet", PhoneCoverage.Ios("net.whatsapp.WhatsApp", inv));
        Assert.Contains("parser ready", PhoneCoverage.Ios("net.whatsapp.WhatsApp", inv));
    }
}
