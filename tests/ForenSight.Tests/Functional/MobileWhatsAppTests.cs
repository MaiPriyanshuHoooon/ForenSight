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
        return (parsed.Facts, footprint.Snapshot().Single(e => e.Detail.StartsWith("iPhone backup contents parsed")).Detail);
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

    private static List<Fact> Msgs(List<Fact> facts) => facts.Where(f => f.SubArtifact == "Messages" && f.Fields["app"] == "WhatsApp").ToList();

    private static Fact Row(List<Fact> facts, string id) => Msgs(facts).Single(f => f.Fields["record_id"] == id);

    [Fact]
    public void Messages_decode_type_direction_and_chat_kind_into_the_shared_vocabulary()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid), ("ContactsV2.sqlite", Contacts));
        var rows = Msgs(facts);
        Assert.Equal(12, rows.Count); // 15 less the group notice, the channel post and the empty protocol row
        var hello = Row(facts, "1");
        Assert.Equal(("incoming", "+10000000001", "Asha Test", "hello there", "Text", "one-to-one"), (hello.Fields["direction"], hello.Fields["counterpart"], hello.Fields["counterpart_name"], hello.Fields["body"], hello.Fields["message_type"], hello.Fields["chat_type"]));
        Assert.StartsWith("2025-", hello.Fields["timestamp_utc"]);
        Assert.Equal("outgoing", Row(facts, "2").Fields["direction"]);
        Assert.Equal("true", Row(facts, "2").Fields["starred"]);
        Assert.Equal("Location", Row(facts, "8").Fields["message_type"]);
        Assert.Equal(("28.5", "77.25"), (Row(facts, "8").Fields["gps_latitude"], Row(facts, "8").Fields["gps_longitude"]));
        Assert.Equal(("Voice or audio", "12"), (Row(facts, "14").Fields["message_type"], Row(facts, "14").Fields["duration_seconds"]));
        Assert.Contains("WhatsApp Messages (ChatStorage.sqlite): 12", line);
        Assert.Contains("3 of 15 message row(s) removed", line);
    }

    [Fact]
    public void An_unverified_type_is_kept_with_its_code_and_an_empty_one_is_counted_not_emitted()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()));
        Assert.Equal("other (type 98)", Row(facts, "13").Fields["message_type"]);
        Assert.DoesNotContain(Msgs(facts), f => f.Fields["record_id"] == "12");
        Assert.Contains("1 protocol row(s) with no text or media (types 99)", line);
        Assert.Contains("1 group and system notice(s)", line);
        Assert.Contains("1 channel post(s)", line);
    }

    [Fact]
    public void A_message_deleted_for_everyone_is_kept_and_flagged()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat()));
        var gone = Row(facts, "4");
        Assert.Equal(("true", "Deleted for everyone", "+10000000001"), (gone.Fields["deleted"], gone.Fields["message_type"], gone.Fields["counterpart"]));
        Assert.Null(Row(facts, "1").Fields["deleted"]);
        Assert.Contains("1 deleted for everyone (kept, flagged)", line);
    }

    [Fact]
    public void Group_messages_name_the_sender_and_outgoing_ones_name_no_one()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid), ("ContactsV2.sqlite", Contacts));
        var incoming = Row(facts, "6");
        Assert.Equal(("group", "Test Group", "+10000000003", "Saved Lid Person"), (incoming.Fields["chat_type"], incoming.Fields["chat_name"], incoming.Fields["counterpart"], incoming.Fields["counterpart_name"]));
        var outgoing = Row(facts, "7");
        Assert.Equal(("outgoing", "Test Group"), (outgoing.Fields["direction"], outgoing.Fields["chat_name"]));
        Assert.Null(outgoing.Fields["counterpart"]);
        Assert.Equal(incoming.Fields["thread_id"], outgoing.Fields["thread_id"]);
    }

    [Fact]
    public void A_privacy_id_resolves_to_a_number_through_the_lid_map_and_stays_an_id_when_it_cannot()
    {
        var (resolved, _) = Parse(("ChatStorage.sqlite", Chat()), ("LID.sqlite", Lid));
        var viaMap = Row(resolved, "10");
        Assert.Equal(("+10000000003", "Lid Person", "true"), (viaMap.Fields["counterpart"], viaMap.Fields["counterpart_name"], viaMap.Fields["chat_hidden"]));
        Assert.Null(viaMap.Fields["whatsapp_id"]);
        var (bare, _) = Parse(("ChatStorage.sqlite", Chat()));
        var unresolved = Row(bare, "15");
        Assert.Null(unresolved.Fields["counterpart"]);
        Assert.Null(unresolved.Fields["counterpart_name"]); // a partner name that is just a number is not a name
        Assert.Equal("50000000005@lid", unresolved.Fields["whatsapp_id"]);
    }

    [Fact]
    public void Media_is_referenced_from_the_message_row_and_never_opened()
    {
        // the media file the row names is deliberately absent from the backup
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()));
        var image = Row(facts, "3");
        Assert.Equal(("Image", "1", "abc123.jpg", "2048", "image/jpeg", "a caption"), (image.Fields["message_type"], image.Fields["attachment_count"], image.Fields["attachment_names"], image.Fields["attachment_size_bytes"], image.Fields["attachment_type"], image.Fields["media_title"]));
        Assert.EndsWith("a/b/abc123.jpg", image.Fields["attachment_path"]);
        Assert.Null(Row(facts, "1").Fields["attachment_count"]);
    }

    [Fact]
    public void A_contact_card_lists_the_numbers_it_shares()
    {
        var (facts, _) = Parse(("ChatStorage.sqlite", Chat()));
        var card = Row(facts, "9");
        Assert.Equal(("Contact card", "Bob Card", "+10000000009"), (card.Fields["message_type"], card.Fields["shared_contact"], card.Fields["shared_contact_numbers"]));
    }

    [Fact]
    public void A_missing_optional_column_or_table_degrades_the_field_and_is_disclosed()
    {
        var (facts, line) = Parse(("ChatStorage.sqlite", Chat(ChatTables, ChatRows + "ALTER TABLE ZWAMEDIAITEM DROP COLUMN ZMOVIEDURATION; DROP TABLE ZWAPROFILEPUSHNAME;")));
        Assert.True(line.Contains("column(s) missing: ZWAMEDIAITEM.ZMOVIEDURATION"), line);
        Assert.DoesNotContain("table(s) missing", line); // the optional push-name table may be absent without a gap
        Assert.Equal(12, Msgs(facts).Count);
        Assert.Null(Row(facts, "14").Fields["duration_seconds"]);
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
        Assert.Equal("parsed — WhatsApp Messages (ChatStorage.sqlite) (12 rows)", PhoneCoverage.Ios("net.whatsapp.WhatsApp", inv));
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
        var rows = facts.Where(f => f.SubArtifact == "Call Log" && f.Fields.ContainsKey("call_type")).OrderBy(f => f.Fields["timestamp_utc"]).ToList();
        Assert.Equal(5, rows.Count);
        Assert.Equal(("incoming", "+10000000001", "61", "true", "voice"), (rows[0].Fields["direction"], rows[0].Fields["counterpart"], rows[0].Fields["duration_seconds"], rows[0].Fields["answered"], rows[0].Fields["call_type"]));
        Assert.Equal(("missed", "false", "video"), (rows[1].Fields["direction"], rows[1].Fields["answered"], rows[1].Fields["call_type"]));
        Assert.Equal(("outgoing", "+10000000003"), (rows[2].Fields["direction"], rows[2].Fields["counterpart"]));
        Assert.Equal("+10000000003", rows[3].Fields["counterpart"]); // the second event of one aggregate shares its person
        Assert.Equal(("true", "+10000000001; +10000000003"), (rows[4].Fields["group_call"], rows[4].Fields["participants"]));
        Assert.Null(rows[4].Fields["counterpart"]);
        Assert.Contains("WhatsApp Calls (CallHistory.sqlite): 5", line);
    }
}
