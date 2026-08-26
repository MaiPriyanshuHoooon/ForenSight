using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Sanctioned / known-bad crypto address watchlist. Detection and checksum validation already
/// live in PiiEngine and are not retested here — these cover the watchlist layer and the chain
/// labelling built on top of it. Addresses below are public well-known test vectors.
/// </summary>
public sealed class CryptoWatchlistTests
{
    private const string GenesisBtc = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    private const string SampleEth = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e";

    private static CryptoWatchlist Load(TempDirectory sidecar, string fileName, string content)
    {
        var directory = Path.Combine(sidecar.Path, "crypto-addresses");
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, fileName), content);
        return CryptoWatchlist.Load(new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Footprint = new FootprintLog(),
            Progress = new ProgressBroadcaster(),
            SidecarBaseDirectory = sidecar.Path,
        }, "test.module");
    }

    [Fact]
    public void An_address_on_the_list_matches_and_carries_the_lists_severity()
    {
        using var sidecar = new TempDirectory();
        var watchlist = Load(sidecar, "ofac-sdn.medium.txt", $"# comment\n{GenesisBtc}\n");

        var match = watchlist.Match(GenesisBtc);
        Assert.NotNull(match);
        Assert.Equal("ofac-sdn", match!.Value.ListName);
        Assert.Equal(Severity.Medium, match.Value.Severity);
    }

    [Fact]
    public void A_trailing_label_after_a_comma_does_not_break_the_entry()
    {
        // An operator annotating an entry must not silently disable it.
        using var sidecar = new TempDirectory();
        var watchlist = Load(sidecar, "list.txt", $"{GenesisBtc},Genesis block address\n");
        Assert.NotNull(watchlist.Match(GenesisBtc));
    }

    [Fact]
    public void Ethereum_matching_is_case_insensitive()
    {
        // The same address is routinely written all-lowercase and in EIP-55 mixed case.
        using var sidecar = new TempDirectory();
        var watchlist = Load(sidecar, "list.txt", SampleEth + "\n");
        Assert.NotNull(watchlist.Match(SampleEth.ToLowerInvariant()));
    }

    [Fact]
    public void An_address_not_on_the_list_does_not_match()
    {
        using var sidecar = new TempDirectory();
        var watchlist = Load(sidecar, "list.txt", GenesisBtc + "\n");
        Assert.Null(watchlist.Match("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
    }

    [Fact]
    public void A_missing_watchlist_folder_loads_empty_rather_than_throwing()
    {
        using var sidecar = new TempDirectory();
        var watchlist = CryptoWatchlist.Load(new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Footprint = new FootprintLog(),
            Progress = new ProgressBroadcaster(),
            SidecarBaseDirectory = sidecar.Path,
        }, "test.module");

        Assert.False(watchlist.HasAnyList);
        Assert.Null(watchlist.Match(GenesisBtc));
    }

    [Fact]
    public void Severity_never_reaches_a_reserved_critical_tier()
    {
        // The Critical severities mean CSAM / FDE / live-IoC specifically and drive report and
        // licence behaviour. A watchlist file must not be able to borrow one.
        using var sidecar = new TempDirectory();
        var watchlist = Load(sidecar, "aggressive.critical.txt", GenesisBtc + "\n");
        Assert.Equal(Severity.High, watchlist.Match(GenesisBtc)!.Value.Severity);
    }

    [Theory]
    [InlineData("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", false, "Bitcoin (legacy P2PKH)")]
    [InlineData("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", false, "Bitcoin (P2SH)")]
    [InlineData("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", false, "Bitcoin (SegWit, P2WPKH/P2WSH)")]
    [InlineData("bc1p5cyxnuxmeuwuvkwfem96l0bqmsjkte8", false, "Bitcoin (Taproot, P2TR)")]
    [InlineData("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", true, "Ethereum / EVM-compatible")]
    public void Chain_is_labelled_from_the_address_form(string address, bool ethereum, string expected) =>
        Assert.Equal(expected, CryptoWatchlist.ChainOf(
            ethereum ? PiiKind.EthereumAddress : PiiKind.BitcoinAddress, address));
}
