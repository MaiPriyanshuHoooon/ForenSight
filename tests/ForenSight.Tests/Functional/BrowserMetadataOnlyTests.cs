using System.Reflection;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Metadata-only guarantee (docs/decisions/browser-artifacts.md §5 #4): cookie values and
/// saved-login passwords are collected as presence/host/name/timestamp metadata only, NEVER
/// the encrypted value/password bytes themselves. Builds a synthetic Cookies/Login Data DB
/// with the value/password columns actually populated (mirroring the real Chrome/Firefox
/// schema, which is what the production SELECT statements run against) and asserts the
/// resulting fact fields never contain that content, byte-for-byte.
///
/// ReadCookies/ReadLogins are private static on <see cref="ChromiumBrowserCollector"/> /
/// <see cref="FirefoxBrowserCollector"/> — invoked here via reflection (BindingFlags bypass,
/// no InternalsVisibleTo needed, no product code touched), same pattern as
/// ProcessRunnerArgvTests/ModuleRegistryTests already use for this codebase's internal seams.
/// </summary>
public sealed class BrowserMetadataOnlyTests
{
    private const string Secret = "SUPER-SECRET-COOKIE-OR-PASSWORD-VALUE-0xdeadbeef";

    [Fact]
    public async Task Chromium_cookies_never_include_the_encrypted_value_bytes()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "Cookies");

        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn,
                """
                CREATE TABLE cookies (
                    host_key TEXT, name TEXT, path TEXT, creation_utc INTEGER,
                    expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER,
                    encrypted_value BLOB);
                """);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText =
                "INSERT INTO cookies (host_key, name, path, creation_utc, expires_utc, is_secure, is_httponly, encrypted_value)" +
                " VALUES ($h,$n,$p,$c,$e,1,0,$v);";
            cmd.Parameters.AddWithValue("$h", "example.com");
            cmd.Parameters.AddWithValue("$n", "session_id");
            cmd.Parameters.AddWithValue("$p", "/");
            cmd.Parameters.AddWithValue("$c", 13350000000000000L);
            cmd.Parameters.AddWithValue("$e", 13360000000000000L);
            cmd.Parameters.AddWithValue("$v", Encoding.UTF8.GetBytes(Secret));
            await cmd.ExecuteNonQueryAsync();
        }

        await using var conn2 = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await conn2.OpenAsync();

        var facts = InvokePrivateReader(typeof(ChromiumBrowserCollector), "ReadCookies", conn2, "test.module", "Chrome", dir.Path);

        var fact = Assert.Single(facts);
        AssertNoFieldContains(fact, Secret);
        Assert.Equal("example.com", fact.Fields["host"]);
        // The sub-artifact name already says "(Metadata)", so the placeholder column was dropped;
        // the guarantee under test is that no value column exists to leak into at all.
        Assert.False(fact.Fields.ContainsKey("value"));
    }

    [Fact]
    public async Task Chromium_logins_never_include_password_bytes_only_a_presence_flag()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "Login Data");
        var secretPassword = Encoding.UTF8.GetBytes(Secret);

        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE logins (origin_url TEXT, username_value TEXT, date_created INTEGER, password_value BLOB);");
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO logins (origin_url, username_value, date_created, password_value) VALUES ($o,$u,$d,$p);";
            cmd.Parameters.AddWithValue("$o", "https://example.com/login");
            cmd.Parameters.AddWithValue("$u", "alice");
            cmd.Parameters.AddWithValue("$d", 13350000000000000L);
            cmd.Parameters.AddWithValue("$p", secretPassword);
            await cmd.ExecuteNonQueryAsync();
        }

        await using var conn2 = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await conn2.OpenAsync();

        var facts = InvokePrivateReader(typeof(ChromiumBrowserCollector), "ReadLogins", conn2, "test.module", "Chrome", dir.Path, CancellationToken.None);

        var fact = Assert.Single(facts);
        AssertNoFieldContains(fact, Secret);
        Assert.DoesNotContain("password_value", fact.Fields.Keys);
        // The username is plaintext in the table and is now emitted in full; the PASSWORD is
        // still never read beyond its length. That split is the whole point of this test.
        Assert.Equal("alice", fact.Fields["username_value"]);
        Assert.Equal("True", fact.Fields["password_blob_present"]);
    }

    [Fact]
    public async Task Firefox_cookies_never_include_the_value_column()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "cookies.sqlite");

        await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn,
                """
                CREATE TABLE moz_cookies (
                    host TEXT, name TEXT, value TEXT, path TEXT,
                    creationTime INTEGER, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER);
                """);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText =
                "INSERT INTO moz_cookies (host, name, value, path, creationTime, expiry, isSecure, isHttpOnly)" +
                " VALUES ($h,$n,$v,$p,$c,$e,1,0);";
            cmd.Parameters.AddWithValue("$h", ".example.com");
            cmd.Parameters.AddWithValue("$n", "sid");
            cmd.Parameters.AddWithValue("$v", Secret);
            cmd.Parameters.AddWithValue("$p", "/");
            cmd.Parameters.AddWithValue("$c", 1700000000000000L);
            cmd.Parameters.AddWithValue("$e", 1900000000L);
            await cmd.ExecuteNonQueryAsync();
        }

        await using var conn2 = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        await conn2.OpenAsync();

        var facts = InvokePrivateReader(typeof(FirefoxBrowserCollector), "ReadCookies", conn2, "test.module", dir.Path, null);

        var fact = Assert.Single(facts);
        AssertNoFieldContains(fact, Secret);
        Assert.Equal(".example.com", fact.Fields["host"]);
        // The sub-artifact name already says "(Metadata)", so the placeholder column was dropped;
        // the guarantee under test is that no value column exists to leak into at all.
        Assert.False(fact.Fields.ContainsKey("value"));
    }

    private static void AssertNoFieldContains(Fact fact, string secret)
    {
        foreach (var (key, value) in fact.Fields)
            Assert.False(value is not null && value.Contains(secret, StringComparison.Ordinal),
                $"Field '{key}' leaked the secret value: {value}");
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
