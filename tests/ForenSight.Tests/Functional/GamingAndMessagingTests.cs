using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gaming account identity and messaging store inventory. Fixtures are synthetic — never real case
/// data. The messaging tests exist mostly to prove what is NOT collected.
/// </summary>
public sealed class GamingAndMessagingTests
{
    private static (IReadOnlyList<Fact> Facts, FootprintLog Footprint) Run(
        Func<string, CollectionContext, IReadOnlyList<Fact>> collect, Action<string> seed)
    {
        using var home = new TempDirectory();
        seed(home.Path);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
        };

        var previous = Environment.GetEnvironmentVariable("HOME");
        try
        {
            Environment.SetEnvironmentVariable("HOME", home.Path);
            return (collect("test.module", context), footprint);
        }
        finally { Environment.SetEnvironmentVariable("HOME", previous); }
    }

    // ---- VDF parser: suspect-controlled input ----

    [Fact]
    public void Vdf_parses_nested_sections_and_quoted_values()
    {
        var root = Vdf.Parse("\"users\"\n{\n\t\"7656119\"\n\t{\n\t\t\"AccountName\"\t\"x\"\n\t}\n}\n");
        Assert.Equal("x", root.Children["users"].Children["7656119"]["AccountName"]);
    }

    [Fact]
    public void Vdf_rejects_an_unterminated_string_rather_than_looping()
    {
        Assert.Throws<InvalidDataException>(() => Vdf.Parse("\"users\"\n{\n\t\"unterminated"));
    }

    [Fact]
    public void Vdf_caps_runaway_nesting()
    {
        var bomb = "\"a\"{" + string.Concat(Enumerable.Repeat("\"b\"{", 200));
        Assert.Throws<InvalidDataException>(() => Vdf.Parse(bomb));
    }

    // ---- Steam ----

    [Fact]
    public void Steam_login_config_yields_the_steamid64_handle_and_last_login()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var (facts, _) = Run(GamingAccountCollector.Collect, home =>
        {
            var directory = Path.Combine(home, "Library", "Application Support", "Steam", "config");
            Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, "loginusers.vdf"),
                "\"users\"\n{\n\t\"76561198012345678\"\n\t{\n" +
                "\t\t\"AccountName\"\t\"suspect_handle\"\n\t\t\"PersonaName\"\t\"XxShadowxX\"\n" +
                "\t\t\"RememberPassword\"\t\"1\"\n\t\t\"MostRecent\"\t\"1\"\n\t\t\"Timestamp\"\t\"1786500000\"\n\t}\n}\n");
        });

        var fact = Assert.Single(facts);
        // The identifier that links a victim-supplied handle to this machine, and to Valve.
        Assert.Equal("76561198012345678", fact.Fields["steam_id64"]);
        Assert.Equal("XxShadowxX", fact.Fields["persona_name"]);
        Assert.Equal("suspect_handle", fact.Fields["account_name"]);
        Assert.Equal("True", fact.Fields["password_remembered"]);
        Assert.NotNull(fact.Fields["last_login_utc"]);
    }

    [Fact]
    public void No_steam_config_discloses_that_other_sign_in_routes_leave_nothing_here()
    {
        var (facts, footprint) = Run(GamingAccountCollector.Collect, _ => { });
        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("NOT 'no gaming account was used'", StringComparison.Ordinal));
    }

    // ---- messaging: the value is in what is NOT read ----

    [Fact]
    public void Messaging_inventory_never_emits_the_sqlcipher_key_but_counts_it_as_skipped()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        const string sentinel = "SENTINEL-SQLCIPHER-KEY-MUST-NOT-LEAK";
        var (facts, footprint) = Run(MessagingStoreCollector.Collect, home =>
        {
            var signal = Path.Combine(home, "Library", "Application Support", "Signal");
            Directory.CreateDirectory(Path.Combine(signal, "sql"));
            File.WriteAllBytes(Path.Combine(signal, "sql", "db.sqlite"), new byte[4096]);
            File.WriteAllText(Path.Combine(signal, "config.json"), $$"""{"key":"{{sentinel}}"}""");
        });

        var fact = Assert.Single(facts);
        Assert.Equal("Signal", fact.Fields["app"]);
        Assert.Equal("True", fact.Fields["store_present"]);
        Assert.Equal("True", fact.Fields["encrypted_at_rest"]);
        Assert.Equal("False", fact.Fields["content_read"]);

        Assert.DoesNotContain(fact.Fields.Values, v => v is not null && v.Contains(sentinel, StringComparison.Ordinal));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains(sentinel, StringComparison.Ordinal));
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("RECOGNISED AND DELIBERATELY NOT READ", StringComparison.Ordinal));
    }

    [Fact]
    public void A_key_file_inside_the_store_directory_is_counted_not_just_one_at_the_app_root()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        // Telegram keeps key_datas under tdata/, so an app-root-only search under-reports against
        // a disclosure that names that file explicitly.
        var (_, footprint) = Run(MessagingStoreCollector.Collect, home =>
        {
            var tdata = Path.Combine(home, "Library", "Application Support", "Telegram Desktop", "tdata");
            Directory.CreateDirectory(tdata);
            File.WriteAllBytes(Path.Combine(tdata, "key_datas"), new byte[64]);
        });

        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("key/token-bearing", StringComparison.Ordinal));
        Assert.Contains("1 key/token-bearing", entry.Detail);
    }

    [Fact]
    public void An_installed_client_with_no_store_is_reported_as_present_but_unused()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        // Distinct from "not installed", and the distinction matters to the case.
        var (facts, _) = Run(MessagingStoreCollector.Collect, home =>
            Directory.CreateDirectory(Path.Combine(home, "Library", "Application Support", "Signal")));

        Assert.Equal("False", Assert.Single(facts).Fields["store_present"]);
    }
}
