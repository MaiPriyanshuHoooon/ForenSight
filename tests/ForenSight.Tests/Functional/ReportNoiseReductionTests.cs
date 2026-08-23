using System.Reflection;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.MacOS;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The three report-clutter reductions, each asserted against the exact shape that produced the
/// clutter on a real host:
///
///  - <b>Installed Applications</b>: system_profiler SPApplicationsDataType returned 427 bundles on a
///    real Mac, 354 of them OS/vendor plumbing under /System, /Library, /usr and /private.
///  - <b>Search Terms</b>: Chrome writes one keyword_search_terms row per RESULT URL, so a term
///    searched three times produced three near-identical facts.
///  - <b>USB Device History</b>: SPUSBDataType is a live snapshot and reports zero on a laptop with
///    nothing plugged in; the volume paths that make the section non-empty live inside Apple bookmark
///    blobs, which a plain NSKeyedArchiver string walk does NOT reach.
///
/// All three collectors' helpers are private static — reached by reflection, the same seam
/// <see cref="BrowserMetadataOnlyTests"/> already uses, so no product code is loosened for tests.
/// </summary>
public sealed class ReportNoiseReductionTests
{
    [Theory]
    [InlineData("/Applications/Discord.app", true)]
    [InlineData("/Applications/Utilities/Terminal.app", true)]
    [InlineData("/Users/x/Applications/Chrome Apps.localized/Gmail.app", true)]
    [InlineData("/Users/x/Downloads/Visual Studio Code.app", true)]
    [InlineData("/Users/x/Dropbox/Mac/Downloads/AppCleaner.app", true)]
    [InlineData("/System/Library/CoreServices/Finder.app", false)]
    [InlineData("/System/Applications/Chess.app", false)]
    [InlineData("/Library/Application Support/Adobe/Adobe Desktop Common/HDBox/Setup.app", false)]
    [InlineData("/usr/local/Cellar/whatever/Helper.app", false)]
    [InlineData("/private/var/folders/xy/T/Installer.app", false)]
    [InlineData("", false)]
    public void Installed_apps_keeps_real_installs_and_drops_os_plumbing(string path, bool expected)
    {
        var method = typeof(MacOsMetricsCollector).GetMethod("IsUserInstalledApp", BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.Equal(expected, (bool)method.Invoke(null, new object?[] { path })!);
    }

    [Fact]
    public async Task Search_terms_collapse_to_one_fact_per_term_with_the_first_url_and_the_rest_carried()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");

        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn,
                """
                CREATE TABLE urls (id INTEGER PRIMARY KEY, url LONGVARCHAR);
                CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
                    term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
                INSERT INTO urls VALUES (10, 'https://g.example/?q=youtube&s=first');
                INSERT INTO urls VALUES (11, 'https://g.example/?q=youtube&s=second');
                INSERT INTO urls VALUES (12, 'https://g.example/?q=youtube&s=third');
                INSERT INTO urls VALUES (20, 'https://g.example/?q=sejda');
                INSERT INTO keyword_search_terms VALUES (2, 12, 'youtube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 10, 'YouTube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 11, 'youtube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 20, 'sejda', 'sejda');
                """);
        }

        await using var read = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await read.OpenAsync();
        var facts = InvokePrivateReader(typeof(ChromiumBrowserCollector), "ReadSearchTerms", read, "test.module", "Chrome", dir.Path);

        Assert.Equal(2, facts.Count); // three 'youtube' rows, one fact — not three
        var youtube = facts.Single(f => string.Equals(f.Fields["term"], "youtube", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("3", youtube.Fields["result_urls"]);
        Assert.Equal("https://g.example/?q=youtube&s=first", youtube.Fields["url"]); // lowest urls.id = first seen
        Assert.Equal(
            "https://g.example/?q=youtube&s=second\nhttps://g.example/?q=youtube&s=third",
            youtube.Fields["other_urls"]);

        var sejda = facts.Single(f => f.Fields["term"] == "sejda");
        Assert.Equal("1", sejda.Fields["result_urls"]);
        Assert.Null(sejda.Fields["other_urls"]); // a single-URL term gains no expand row
    }

    [Fact]
    public void Bookmark_volume_paths_are_read_from_the_length_prefixed_record_not_scanned_as_loose_text()
    {
        // One real FavoriteVolumes shape: a bookmark string record is a 4-byte LE length, the tag
        // 01 01 00 00, then the bytes — NOT NUL-terminated, so a loose text scan over-reads into the
        // next field. The decoy below is exactly that trap: '/Volumes/Real' immediately followed by
        // more printable bytes that are a different field.
        var blob = new List<byte>();
        blob.AddRange(new byte[] { 0x62, 0x6F, 0x6F, 0x6B }); // "book" magic, skipped by the i=4 start
        blob.AddRange(Record("/Volumes/T7"));
        blob.AddRange(Record("/Volumes/Real"));
        blob.AddRange(Record("NOTAVOLUME-adjacent-field"));
        blob.AddRange(Record("Volumes"));                       // bare path component, must not match
        blob.AddRange(new byte[] { 0x08, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFE, 0xFD, 0xFC, 0x00, 0x00, 0x00, 0x00 }); // invalid UTF-8 → skipped, not thrown

        var method = typeof(MacOsMetricsCollector).GetMethod("ExtractBookmarkVolumePaths", BindingFlags.NonPublic | BindingFlags.Static)!;
        var found = ((IEnumerable<string>)method.Invoke(null, new object?[] { blob.ToArray() })!).ToList();

        Assert.Equal(new[] { "/Volumes/T7", "/Volumes/Real" }, found);
    }

    /// <summary>Tripwire (CLAUDE.md real-host gate #3): on a real Mac the FavoriteVolumes list is
    /// always present for the logged-in user. If this directory stops resolving, the USB Device
    /// History section is silently empty again and no other test would notice.</summary>
    [Fact]
    public void RealHost_favorite_volumes_shared_file_list_resolves_on_macos()
    {
        if (!OperatingSystem.IsMacOS())
            return;
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Library", "Application Support", "com.apple.sharedfilelist");
        Assert.True(Directory.Exists(dir), $"'{dir}' does not resolve on this host.");
        Assert.NotEmpty(Directory.GetFiles(dir, "com.apple.LSSharedFileList.FavoriteVolumes.sfl*"));
    }

    private static byte[] Record(string value)
    {
        var body = Encoding.UTF8.GetBytes(value);
        var record = new List<byte>();
        record.AddRange(BitConverter.GetBytes((uint)body.Length));
        record.AddRange(new byte[] { 0x01, 0x01, 0x00, 0x00 });
        record.AddRange(body);
        while (record.Count % 4 != 0) record.Add(0x00); // bookmark records are 4-byte aligned
        return record.ToArray();
    }

    private static IReadOnlyList<Fact> InvokePrivateReader(Type type, string methodName, params object?[] args)
    {
        var method = type.GetMethod(methodName, BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(type.FullName, methodName);
        return (IReadOnlyList<Fact>)method.Invoke(null, args)!;
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }
}
