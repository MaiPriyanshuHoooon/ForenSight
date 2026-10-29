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
            INSERT INTO ZINTERACTIONS VALUES (4, 'com.toyopagroup.picaboo', 4, 0, 3, NULL, 778000300, 778000300, 'x');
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
        Assert.Equal(("incoming", "Snap Friend"), (snap.Fields["direction"], snap.Fields["counterpart_name"]));
        Assert.Contains("Contact Interactions (interactionC.db): 3 [1 of 5", line);
    }
}
