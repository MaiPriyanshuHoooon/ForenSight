using System.Reflection;
using System.Runtime.InteropServices;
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
                CREATE TABLE urls (id INTEGER PRIMARY KEY, url LONGVARCHAR, last_visit_time INTEGER);
                CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
                    term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
                INSERT INTO urls VALUES (10, 'https://g.example/?q=youtube&s=first', 13350000000000000);
                INSERT INTO urls VALUES (11, 'https://g.example/?q=youtube&s=second', 13350000000000001);
                INSERT INTO urls VALUES (12, 'https://g.example/?q=youtube&s=third', 13350000000000002);
                INSERT INTO urls VALUES (20, 'https://g.example/?q=sejda', 13350000000000003);
                INSERT INTO keyword_search_terms VALUES (2, 12, 'youtube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 10, 'YouTube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 11, 'youtube', 'youtube');
                INSERT INTO keyword_search_terms VALUES (2, 20, 'sejda', 'sejda');
                """);
        }

        await using var read = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await read.OpenAsync();
        var facts = InvokePrivateReader(typeof(ChromiumBrowserCollector), "ReadSearchTerms", read, "test.module", "Chrome", dir.Path, CancellationToken.None);

        Assert.Equal(2, facts.Count); // three 'youtube' rows, one fact — not three
        var youtube = facts.Single(f => string.Equals(f.Fields["term"], "youtube", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("3", youtube.Fields["url_count"]);
        Assert.Equal("https://g.example/?q=youtube&s=first", youtube.Fields["url"]); // lowest urls.id = first seen
        Assert.Equal(
            "https://g.example/?q=youtube&s=second\nhttps://g.example/?q=youtube&s=third",
            youtube.Fields["other_urls"]);

        var sejda = facts.Single(f => f.Fields["term"] == "sejda");
        Assert.Equal("1", sejda.Fields["url_count"]);
        Assert.Null(sejda.Fields["other_urls"]); // a single-URL term gains no expand row
    }

    /// <summary>A schema variant missing urls.last_visit_time must cost the timestamp only. Losing
    /// every search term over one absent column looks exactly like a user who never searched.</summary>
    [Fact]
    public async Task Search_terms_survive_a_schema_with_no_last_visit_time_column()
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
                INSERT INTO urls VALUES (10, 'https://g.example/?q=vpn');
                INSERT INTO keyword_search_terms VALUES (2, 10, 'vpn', 'vpn');
                """);
        }

        await using var read = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await read.OpenAsync();
        var facts = InvokePrivateReader(typeof(ChromiumBrowserCollector), "ReadSearchTerms", read, "test.module", "Chrome", dir.Path, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("vpn", fact.Fields["term"]);
        Assert.Null(fact.Fields["searched_at_utc"]);
    }

    [Fact]
    public void A_bookmark_on_physical_media_carries_no_nested_resource_level()
    {
        var blob = Bookmark(new (uint Id, string? Target)[] { (1, "/Volumes/T7"), (0xF000, null) });
        var target = AppleBookmark.TryReadTarget(blob);

        Assert.NotNull(target);
        Assert.Equal("/Volumes/T7", target!.Path);
        Assert.False(target.ImageBacked);
        Assert.Null(target.BackingFile);
    }

    [Fact]
    public void A_volume_mounted_from_a_disk_image_is_flagged_by_its_nested_resource_toc()
    {
        // 0xFA0 is the level naming the image file. Note 0xF000 > 0xFA0 numerically — a threshold
        // test here would flag every bookmark, including physical media, and empty the section.
        var blob = Bookmark(new (uint Id, string? Target)[] { (1, "/Volumes/Discord"), (0xF000, null), (0xFA0, null) });
        var target = AppleBookmark.TryReadTarget(blob);

        Assert.True(target!.ImageBacked);
    }

    [Fact]
    public void A_second_target_outside_Volumes_flags_the_image_and_is_reported_as_the_backing_file()
    {
        var blob = Bookmark(new (uint Id, string? Target)[]
        {
            (1, "/Volumes/Claude"),
            (2, "/Users/x/Downloads/Claude.dmg"),
        });
        var target = AppleBookmark.TryReadTarget(blob);

        Assert.Equal("/Volumes/Claude", target!.Path);
        Assert.True(target.ImageBacked);
        Assert.Equal("/Users/x/Downloads/Claude.dmg", target.BackingFile);
    }

    [Theory]
    [InlineData(new byte[] { 1, 2, 3 })]                                  // too short
    [InlineData(new byte[] { (byte)'n', (byte)'o', (byte)'p', (byte)'e', 0, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0 })]
    public void A_malformed_blob_returns_null_rather_than_reading_out_of_bounds(byte[] blob) =>
        Assert.Null(AppleBookmark.TryReadTarget(blob));

    [Fact]
    public void A_truncated_bookmark_returns_null_rather_than_throwing()
    {
        var blob = Bookmark(new (uint Id, string? Target)[] { (1, "/Volumes/T7"), (0xF000, null) });
        for (var cut = 16; cut < blob.Length; cut += 7)
            Assert.Null(Record.Exception(() => AppleBookmark.TryReadTarget(blob.AsSpan(0, cut).ToArray())));
    }

    /// <summary>Tripwire (CLAUDE.md real-host gate #2): a parser that silently returns null for every
    /// blob looks exactly like a Mac with no mount history. This asserts the parser actually reaches
    /// real data on this host — the synthetic tests above cannot tell the difference.</summary>
    [Fact]
    [Trait("RequiresRealHost", "true")]
    public void RealHost_favorite_volumes_parse_yields_real_targets_on_macos()
    {
        if (!OperatingSystem.IsMacOS())
            return;
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Library", "Application Support", "com.apple.sharedfilelist");
        var files = Directory.Exists(dir)
            ? Directory.GetFiles(dir, "com.apple.LSSharedFileList.FavoriteVolumes.sfl*")
            : Array.Empty<string>();
        Assert.True(files.Length > 0, $"No FavoriteVolumes list under '{dir}' on this host.");

        var targets = files
            .SelectMany(f => AppleBookmark.EnumerateBlobs(File.ReadAllBytes(f)))
            .Select(b => AppleBookmark.TryReadTarget(b))
            .OfType<AppleBookmark.Target>()
            .ToList();

        Assert.NotEmpty(targets);
        Assert.Contains(targets, t => t.Path.StartsWith("/", StringComparison.Ordinal) && t.Path.Length > 1);
    }

    /// <summary>Builds a bookmark blob: 48-byte header, then a TOC chain. Each TOC optionally carries
    /// key 0x1004 (target path components) pointing at an array-of-strings record.</summary>
    private static byte[] Bookmark((uint Id, string? Target)[] tocs)
    {
        const int headerSize = 48;
        var body = new List<byte>();
        void U32(uint v) => body.AddRange(BitConverter.GetBytes(v));
        void U32At(int at, uint v) => BitConverter.GetBytes(v).CopyTo(CollectionsMarshal.AsSpan(body)[at..]);

        U32(0); // rel 0: offset of the first TOC, patched below

        // One array-of-strings record per TOC that has a target.
        var targetRecords = new uint[tocs.Length];
        for (var i = 0; i < tocs.Length; i++)
        {
            if (tocs[i].Target is not { } path)
                continue;
            var parts = path.TrimStart('/').Split('/');
            var partOffsets = new uint[parts.Length];
            for (var n = 0; n < parts.Length; n++)
            {
                var utf8 = Encoding.UTF8.GetBytes(parts[n]);
                partOffsets[n] = (uint)body.Count;
                U32((uint)utf8.Length);
                U32(0x0101);
                body.AddRange(utf8);
                while (body.Count % 4 != 0) body.Add(0);
            }
            targetRecords[i] = (uint)body.Count;
            U32((uint)(partOffsets.Length * 4));
            U32(0x0601);
            foreach (var o in partOffsets) U32(o);
        }

        var tocStarts = new int[tocs.Length];
        for (var i = 0; i < tocs.Length; i++)
        {
            tocStarts[i] = body.Count;
            var hasTarget = tocs[i].Target is not null;
            U32(20 + (hasTarget ? 12u : 0u)); // tocsize
            U32(0xFFFFFFFE);                  // magic
            U32(tocs[i].Id);
            U32(0);                           // next-TOC offset, patched below
            U32(hasTarget ? 1u : 0u);         // entry count
            if (hasTarget)
            {
                U32(0x1004);
                U32(targetRecords[i]);
                U32(0);
            }
        }

        U32At(0, (uint)tocStarts[0]);
        for (var i = 0; i + 1 < tocs.Length; i++)
            U32At(tocStarts[i] + 12, (uint)tocStarts[i + 1]);

        var blob = new byte[headerSize + body.Count];
        Encoding.ASCII.GetBytes("book").CopyTo(blob, 0);
        BitConverter.GetBytes((uint)blob.Length).CopyTo(blob, 4);
        BitConverter.GetBytes((uint)headerSize).CopyTo(blob, 12);
        body.CopyTo(blob, headerSize);
        return blob;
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
