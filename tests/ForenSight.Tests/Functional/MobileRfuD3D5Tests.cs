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
}
