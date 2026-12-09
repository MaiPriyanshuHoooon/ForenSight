using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>iPhone App Permissions (TCC.db) and Calendar (Calendar.sqlitedb) parsers against synthetic databases.</summary>
public sealed class IosTccCalendarTests
{
    private const string Mod = "mobile.ios";

    private static (List<ForenSight.Core.Fact> Rows, string? Removed) Tcc(string sql)
    {
        using var t = new TempDirectory();
        var db = PlainIosBackup.SqliteFile(t.Path, "TCC.db", sql);
        var r = IosParsers.AppPermissions(Mod, db);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        return r;
    }

    private const string Schema = "CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, auth_reason INTEGER, last_modified INTEGER);";

    [Fact]
    public void Tcc_decodes_auth_value_and_reason_and_flags_a_broad_grant_as_a_fact_not_a_score()
    {
        var (rows, removed) = Tcc(Schema + """
            INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.spy', 0, 2, 2, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.example.spy', 0, 2, 3, 1700000100);
            INSERT INTO access VALUES ('kTCCServiceAddressBook', 'com.example.spy', 0, 3, 2, 1700000200);
            INSERT INTO access VALUES ('kTCCServicePhotos', 'com.example.spy', 0, 0, 2, 1700000300);
            INSERT INTO access VALUES ('kTCCServiceCalendar', 'com.example.spy', 0, 1, 6, 1700000400);
            INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.calm', 0, 2, 2, 1700000000);
            """);
        var spy = rows.Where(f => f.Fields["package"] == "com.example.spy").ToDictionary(f => f.Fields["permission"]!, f => f.Fields);
        Assert.Equal(("Allowed", "User answered the app's prompt"), (spy["Camera"]["current_setting"], spy["Camera"]["set_by"]));
        Assert.Equal(("Allowed", "User changed it in Settings"), (spy["Microphone"]["current_setting"], spy["Microphone"]["set_by"]));
        Assert.Equal("Limited", spy["Contacts"]["current_setting"]);
        Assert.Equal("Denied", spy["Photos"]["current_setting"]);
        Assert.Equal(("Not decided", "MDM policy"), (spy["Calendar"]["current_setting"], spy["Calendar"]["set_by"]));
        Assert.Equal("2023-11-14T22:13:20Z", spy["Camera"]["last_modified_utc"]);
        // Camera, Microphone and Contacts are allowed or limited; Photos is denied and so is not counted
        Assert.Equal("Camera, Microphone and Contacts all allowed to this app", spy["Camera"]["risk_indicator"]);
        Assert.Null(spy["Photos"]["risk_indicator"]);
        Assert.Null(rows.Single(f => f.Fields["package"] == "com.example.calm").Fields["risk_indicator"]);
        Assert.All(rows, f => Assert.Null(f.Severity));
        Assert.Contains("no rows removed", removed);
    }

    [Fact]
    public void Tcc_noise_rule_drops_only_default_allow_rows_of_the_three_system_services()
    {
        var (rows, removed) = Tcc(Schema + """
            INSERT INTO access VALUES ('kTCCServiceUbiquity', 'com.apple.sys1', 0, 2, 4, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceLiverpool', 'com.apple.sys2', 0, 2, 5, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceWebKitIntelligentTrackingPrevention', 'com.apple.sys3', 0, 2, 4, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceUbiquity', 'com.example.denied', 0, 0, 2, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceUbiquity', 'com.example.answered', 0, 2, 2, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceCamera', 'com.apple.camera', 0, 2, 4, 1700000000);
            INSERT INTO access VALUES ('kTCCServiceFaceID', 'com.apple.sys4', 0, 2, 4, 1700000000);
            """);
        var kept = rows.Select(f => f.Fields["package"]).ToHashSet();
        Assert.DoesNotContain("com.apple.sys1", kept);
        Assert.DoesNotContain("com.apple.sys2", kept);
        Assert.DoesNotContain("com.apple.sys3", kept);
        Assert.Contains("com.example.denied", kept);
        Assert.Contains("com.example.answered", kept);
        Assert.Contains("com.apple.camera", kept); // a default-allow row of a non-listed service stays
        Assert.Contains("com.apple.sys4", kept);
        Assert.Equal(4, rows.Count);
        Assert.StartsWith("3 of 7 access rows removed", removed);
    }

    [Fact]
    public void Tcc_old_allowed_schema_still_decodes()
    {
        var (rows, _) = Tcc("""
            CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER, prompt_count INTEGER, last_modified INTEGER);
            INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.old', 0, 1, 1, 1500000000);
            INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.example.old', 0, 0, 1, 1500000000);
            """);
        var f = rows.ToDictionary(r => r.Fields["permission"]!, r => r.Fields);
        Assert.Equal("Allowed", f["Camera"]["current_setting"]);
        Assert.Equal("Denied", f["Microphone"]["current_setting"]);
        Assert.Equal("Not recorded", f["Camera"]["set_by"]);
    }

    [Fact]
    public void Tcc_without_service_or_client_column_is_refused_not_guessed()
    {
        Assert.Throws<InvalidDataException>(() => Tcc("CREATE TABLE access (foo TEXT);"));
    }

    // ---- Calendar ----

    private static double Mac(DateTimeOffset t) => (t - new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalSeconds;

    [Fact]
    public void Calendar_drops_subscription_calendars_counts_them_and_reads_mac_absolute_time()
    {
        var start = Mac(new DateTimeOffset(2025, 10, 25, 21, 14, 0, TimeSpan.Zero));
        var (rows, removed) = Cal($"""
            CREATE TABLE Store (ROWID INTEGER PRIMARY KEY, name TEXT, type INTEGER);
            CREATE TABLE Calendar (ROWID INTEGER PRIMARY KEY, store_id INTEGER, title TEXT, external_id TEXT, owner_identity_email TEXT, self_identity_email TEXT);
            CREATE TABLE Location (ROWID INTEGER PRIMARY KEY, title TEXT, address TEXT);
            CREATE TABLE CalendarItem (ROWID INTEGER PRIMARY KEY, summary TEXT, start_date REAL, end_date REAL, all_day INTEGER, description TEXT, status INTEGER, start_tz TEXT, organizer_id INTEGER, calendar_id INTEGER, entity_type INTEGER, location_id INTEGER);
            INSERT INTO Store VALUES (1, 'On My iPhone', 0), (2, 'Subscribed', 1), (3, 'Contacts', 5);
            INSERT INTO Calendar VALUES (1, 1, 'Home', NULL, NULL, NULL), (2, 2, 'Holidays', '__HolidayCalendar__', NULL, NULL),
                (3, 2, 'India Holidays', 'en.indian%23holiday%40group.v.calendar.google.com%40virtual/events/', NULL, NULL), (4, 3, 'Birthdays', NULL, NULL, NULL);
            INSERT INTO Location VALUES (1, 'Office', '1 Test Road');
            INSERT INTO CalendarItem VALUES (1, 'Team sync', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, {(start + 3600).ToString(System.Globalization.CultureInfo.InvariantCulture)}, 0, 'agenda', 1, NULL, NULL, 1, 2, 1);
            INSERT INTO CalendarItem VALUES (2, 'Cancelled lunch', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, NULL, 1, NULL, 3, NULL, NULL, 1, 2, NULL);
            INSERT INTO CalendarItem VALUES (3, 'Diwali', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, NULL, 1, NULL, 0, NULL, NULL, 2, 2, NULL);
            INSERT INTO CalendarItem VALUES (4, 'Republic Day', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, NULL, 1, NULL, 0, NULL, NULL, 3, 2, NULL);
            INSERT INTO CalendarItem VALUES (5, 'Alex''s birthday', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, NULL, 1, NULL, 0, NULL, NULL, 4, 2, NULL);
            INSERT INTO CalendarItem VALUES (6, 'A reminder row', {start.ToString(System.Globalization.CultureInfo.InvariantCulture)}, NULL, 0, NULL, 0, NULL, NULL, 1, 3, NULL);
            """);
        var byTitle = rows.ToDictionary(f => f.Fields["title"]!, f => f.Fields);
        Assert.Equal(new[] { "Cancelled lunch", "Team sync" }, byTitle.Keys.OrderBy(x => x).ToArray());
        Assert.Equal("2025-10-25T21:14:00Z", byTitle["Team sync"]["start_utc"]);
        Assert.Equal("2025-10-25T22:14:00Z", byTitle["Team sync"]["end_utc"]);
        Assert.Equal("false", byTitle["Team sync"]["all_day"]);
        Assert.Equal("Office; 1 Test Road", byTitle["Team sync"]["location"]);
        Assert.Equal("Home", byTitle["Team sync"]["calendar_name"]);
        Assert.Equal("Cancelled", byTitle["Cancelled lunch"]["status"]); // iOS erases a deleted event, so only the status says cancelled
        Assert.False(byTitle["Cancelled lunch"].ContainsKey("deleted"));
        Assert.False(byTitle["Team sync"].ContainsKey("deleted"));
        Assert.Contains("no deleted flag is set", removed);
        Assert.StartsWith("3 of 5 events removed as non-user subscription noise", removed); // the entity_type 3 row is not an event
        Assert.Contains("1 from a built-in holiday calendar", removed);
        Assert.Contains("1 from a Google-generated holiday or birthday calendar", removed);
        Assert.Contains("1 from a birthday calendar built from Contacts or Facebook", removed);
        Assert.All(rows, f => Assert.Null(f.Severity));
    }

    private static (List<ForenSight.Core.Fact> Rows, string? Removed) Cal(string sql)
    {
        using var t = new TempDirectory();
        var db = PlainIosBackup.SqliteFile(t.Path, "Calendar.sqlitedb", sql);
        var r = IosParsers.CalendarDb(Mod, db);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        return r;
    }
}
