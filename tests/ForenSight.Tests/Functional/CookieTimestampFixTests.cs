using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D3 regression: a real Ubuntu sweep hit ONE Firefox cookie with an out-of-range expiry and
/// SubArtifactRunner caught the resulting ArgumentOutOfRangeException at the SUB-ARTIFACT level,
/// discarding EVERY cookie in the profile. Asserted at the enforcement site — FirefoxBrowserCollector
/// .ReadCookies itself, not the shared conversion helper alone — because the bug was a row loop that
/// threw, not a wrong conversion value.
/// </summary>
public sealed class CookieTimestampFixTests
{
    [Fact]
    public async Task A_batch_with_one_unconvertible_expiry_still_yields_every_other_cookie()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "cookies.sqlite");

        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = """
                    CREATE TABLE moz_cookies (
                        host TEXT, name TEXT, path TEXT,
                        creationTime INTEGER, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER);
                    """;
                await cmd.ExecuteNonQueryAsync();
            }

            // Three good rows and one whose expiry is WAY outside DateTimeOffset's representable
            // range (long.MaxValue seconds since 1970) — the exact shape that threw before the fix.
            foreach (var (host, expiry) in new[]
            {
                (".good1.example.com", 1900000000L),
                (".bad.example.com", long.MaxValue),
                (".good2.example.com", 1950000000L),
                (".good3.example.com", 2000000000L),
            })
            {
                await using var cmd = conn.CreateCommand();
                cmd.CommandText =
                    "INSERT INTO moz_cookies (host, name, path, creationTime, expiry, isSecure, isHttpOnly) " +
                    "VALUES ($h,'sid','/',1700000000000000,$e,1,0);";
                cmd.Parameters.AddWithValue("$h", host);
                cmd.Parameters.AddWithValue("$e", expiry);
                await cmd.ExecuteNonQueryAsync();
            }
        }

        await using var conn2 = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await conn2.OpenAsync();

        var footprint = new FootprintLog();
        var facts = FirefoxBrowserCollector.ReadCookies(conn2, "test.module", dir.Path, footprint);

        // All four rows survive — the bad one degrades only its own expires_utc field to null.
        Assert.Equal(4, facts.Count);
        var bad = Assert.Single(facts, f => f.Fields["host"] == ".bad.example.com");
        Assert.Null(bad.Fields["expires_utc"]);

        foreach (var host in new[] { ".good1.example.com", ".good2.example.com", ".good3.example.com" })
        {
            var good = Assert.Single(facts, f => f.Fields["host"] == host);
            Assert.NotNull(good.Fields["expires_utc"]);
        }

        // The count of unconvertible timestamps is disclosed.
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("1 cookie(s)", StringComparison.Ordinal) &&
            e.Detail.Contains("outside the representable date range", StringComparison.Ordinal));
    }
}
