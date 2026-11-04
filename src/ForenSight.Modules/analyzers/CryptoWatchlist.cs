using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Sanctioned / known-bad cryptocurrency ADDRESS watchlist, loaded from the sidecar exactly like
/// keyword lists and hashsets — <c>&lt;sidecar&gt;/crypto-addresses/</c>, one address per line,
/// '#' comments, optional severity suffix in the filename ("ofac-sdn.critical.txt").
///
/// The detection half already exists and is not reimplemented here: <see cref="PiiEngine"/>
/// already finds Bitcoin (Base58Check and bech32) and Ethereum (EIP-55) addresses in every fact
/// field, each with a real checksum. This adds only the question that detection cannot answer —
/// is this particular address one we are looking for — which is what turns "a wallet exists" into
/// "this wallet transacted with a sanctioned entity".
///
/// Offline-first: OFAC publishes its SDN crypto address list as a plain file, so a watchlist hit
/// needs no network at any point.
/// </summary>
internal sealed class CryptoWatchlist
{
    private readonly Dictionary<string, (string ListName, Severity Severity)> _addresses;

    private CryptoWatchlist(Dictionary<string, (string, Severity)> addresses) => _addresses = addresses;

    public static readonly CryptoWatchlist None = new(new Dictionary<string, (string, Severity)>());

    public bool HasAnyList => _addresses.Count > 0;
    public int Count => _addresses.Count;

    public static CryptoWatchlist Load(AnalysisContext context, string moduleId) =>
        Load(context.SidecarBaseDirectory, context.Footprint, context.SidecarDigests, moduleId);

    public static CryptoWatchlist Load(string sidecarBaseDirectory, FootprintLog footprint, SidecarDigests? digests, string moduleId)
    {
        // Case-insensitive because Ethereum addresses are routinely written in all-lowercase as
        // well as EIP-55 mixed case, and the same address in either form is the same address.
        var addresses = new Dictionary<string, (string, Severity)>(StringComparer.OrdinalIgnoreCase);
        var directory = Path.Combine(sidecarBaseDirectory, "crypto-addresses");

        foreach (var path in SidecarPaths.ListFiles(directory))
        {
            var stem = SidecarPaths.StripSeize(Path.GetFileNameWithoutExtension(path), out _);
            var (name, severity) = ParseSeveritySuffix(stem);

            int loaded = 0;
            try
            {
                foreach (var raw in File.ReadLines(path))
                {
                    var line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith('#'))
                        continue;
                    // Tolerate "<address>,<label>" so an operator can annotate an entry without
                    // the loader silently treating the whole line as an address that never matches.
                    var address = line.Split(',', 2)[0].Trim();
                    if (address.Length == 0)
                        continue;
                    addresses[address] = (name, severity);
                    loaded++;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"Crypto watchlist: '{path}' could not be read — {ex.GetType().Name}: {ex.Message}. " +
                    "NO address from this list was matched in this run.");
                continue;
            }

            SidecarPaths.DisclosureLoad(footprint, digests, moduleId, "crypto address watchlist", path, loaded);
        }

        return new CryptoWatchlist(addresses);
    }

    /// <summary>Adds wallets from the phone watchlist file (typed lines), as a High list named after that file.</summary>
    public void AddWallets(IEnumerable<(string Address, string Label)> wallets)
    {
        foreach (var (address, label) in wallets)
            _addresses.TryAdd(address, (label.Length > 0 ? label : PhoneWatchlist.FileName, Severity.High)); // never downgrade an existing (e.g. OFAC) entry
    }

    /// <summary>The list and severity an address is on, or null when it is not on any.</summary>
    public (string ListName, Severity Severity)? Match(string address) =>
        _addresses.TryGetValue(address.Trim(), out var entry) ? entry : null;

    internal static (string Name, Severity Severity) ParseSeveritySuffix(string stem)
    {
        var lastDot = stem.LastIndexOf('.');
        if (lastDot <= 0)
            return (stem, Severity.High);
        return stem[(lastDot + 1)..].ToLowerInvariant() switch
        {
            "low" => (stem[..lastDot], Severity.Low),
            "medium" => (stem[..lastDot], Severity.Medium),
            "high" => (stem[..lastDot], Severity.High),
            // No "critical" tier here on purpose. The Critical severities are reserved for
            // full-disk-encryption and live-IoC findings, each of which drives specific report and
            // licence behaviour; a sanctioned-address hit is serious but is not one of those, and
            // quietly borrowing one of their tiers would misrepresent it. High is the ceiling.
            // An unrecognised suffix is part of the name, not a severity — but "aggressive.critical"
            // should not display its rejected suffix either.
            "critical" => (stem[..lastDot], Severity.High),
            _ => (stem, Severity.High),
        };
    }

    /// <summary>The chain an address belongs to, from its own form. Reported alongside a hit so an
    /// analyst gets a per-chain list rather than an undifferentiated pile of strings.</summary>
    public static string ChainOf(PiiKind kind, string address) => kind switch
    {
        PiiKind.EthereumAddress => "Ethereum / EVM-compatible",
        PiiKind.BitcoinAddress when address.StartsWith("bc1p", StringComparison.OrdinalIgnoreCase) => "Bitcoin (Taproot, P2TR)",
        PiiKind.BitcoinAddress when address.StartsWith("bc1", StringComparison.OrdinalIgnoreCase) => "Bitcoin (SegWit, P2WPKH/P2WSH)",
        PiiKind.BitcoinAddress when address.StartsWith('3') => "Bitcoin (P2SH)",
        PiiKind.BitcoinAddress when address.StartsWith('1') => "Bitcoin (legacy P2PKH)",
        PiiKind.BitcoinAddress => "Bitcoin",
        _ => "unknown",
    };
}
