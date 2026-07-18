using System.Text.RegularExpressions;

namespace ForenSight.Modules.Analyzers;

internal enum PiiKind { Email, Phone, UpiId, CreditCard, BitcoinAddress, EthereumAddress }

/// <summary>One PII hit. <see cref="ChecksumValid"/> drives the Step-2 Medium->High promotion
/// (Planning.md §10.1, docs/gateways/keyword-hash.md §4) — emails/phones have no checksum step
/// and always report false (stay Medium).</summary>
internal readonly record struct PiiHit(PiiKind Kind, string MatchedValue, int Offset, bool ChecksumValid);

/// <summary>
/// Built-in regex/PII engine (Planning.md §10.1, docs/gateways/keyword-hash.md §4 "PII engine").
/// Every pattern is <see cref="RegexOptions.Compiled"/>, anchored with strict `\b` boundaries,
/// and carries a hard <see cref="Regex.MatchTimeout"/> — a timeout is treated as "no match", the
/// same ReDoS containment already established for File Category's <c>CompilePattern</c> (M2).
/// Two-step validation: Stage 1 (this class) is a fast shape match; Stage 2
/// (<see cref="Checksums"/>) confirms with a real checksum before the caller promotes severity.
/// </summary>
internal static class PiiEngine
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);
    private const int MaxHitsPerKindPerText = 50;

    // Every pattern below is a single bounded pass with no nested/ambiguous quantifiers — the
    // MatchTimeout is defense in depth, not a crutch for a known-bad shape.
    private static readonly Regex EmailPattern = new(
        @"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    // UPI VPA shape: "handle@bank-suffix" with a single-word (no dot) domain part — the trait
    // that structurally distinguishes it from an email address (§ "UpiId vs Email" dedup below).
    private static readonly Regex UpiPattern = new(
        @"\b[A-Za-z0-9.\-_]{2,49}@[A-Za-z]{3,20}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    private static readonly Regex PhonePattern = new(
        @"\b(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)[-.\s]?)?\d{3,4}[-.\s]?\d{3,4}[-.\s]?\d{0,4}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    // 13-19 total digits across up to 4 grouped runs — the shape of every major card network.
    // Luhn (Checksums.Luhn) is the real Step-2 confirmation; this is Stage-1 shape only.
    private static readonly Regex CardPattern = new(
        @"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    private static readonly Regex BtcLegacyPattern = new(
        @"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    private static readonly Regex BtcBech32Pattern = new(
        @"\bbc1[a-zA-HJ-NP-Z0-9]{11,71}\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    private static readonly Regex EthPattern = new(
        @"\b0x[a-fA-F0-9]{40}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, MatchTimeout);

    public static IReadOnlyList<PiiHit> FindMatches(string text)
    {
        if (string.IsNullOrEmpty(text))
            return Array.Empty<PiiHit>();

        var hits = new List<PiiHit>();

        var emailMatches = SafeMatches(EmailPattern, text);
        foreach (var m in emailMatches)
            hits.Add(new PiiHit(PiiKind.Email, m.Value, m.Index, ChecksumValid: false));

        // A UPI-shaped candidate whose start coincides with an already-counted email (the same
        // "handle@domain" prefix, just without consuming the email's ".tld" suffix) is the same
        // real-world string — don't double-report it under both kinds.
        foreach (var m in SafeMatches(UpiPattern, text))
        {
            if (emailMatches.Any(e => m.Index >= e.Index && m.Index < e.Index + e.Length))
                continue;
            hits.Add(new PiiHit(PiiKind.UpiId, m.Value, m.Index, ChecksumValid: false));
        }

        foreach (var m in SafeMatches(PhonePattern, text))
        {
            var digitCount = m.Value.Count(char.IsAsciiDigit);
            if (digitCount is < 7 or > 15) // ITU E.164 bound — rejects stray short/long digit runs
                continue;
            hits.Add(new PiiHit(PiiKind.Phone, m.Value, m.Index, ChecksumValid: false));
        }

        foreach (var m in SafeMatches(CardPattern, text))
            hits.Add(new PiiHit(PiiKind.CreditCard, m.Value, m.Index, Checksums.Luhn(m.Value)));

        foreach (var m in SafeMatches(BtcLegacyPattern, text))
            hits.Add(new PiiHit(PiiKind.BitcoinAddress, m.Value, m.Index, Checksums.Base58CheckBitcoin(m.Value)));

        foreach (var m in SafeMatches(BtcBech32Pattern, text))
            hits.Add(new PiiHit(PiiKind.BitcoinAddress, m.Value, m.Index, Checksums.Bech32Checksum(m.Value)));

        foreach (var m in SafeMatches(EthPattern, text))
            hits.Add(new PiiHit(PiiKind.EthereumAddress, m.Value, m.Index, Checksums.Eip55(m.Value)));

        return hits;
    }

    // Not an iterator (C# disallows `yield return` inside a try/catch) — a plain bounded list
    // build so a RegexMatchTimeoutException on hostile target-derived text degrades to "no
    // matches from this pattern" rather than propagating out of the engine.
    private static List<Match> SafeMatches(Regex pattern, string text)
    {
        var result = new List<Match>();
        try
        {
            foreach (Match m in pattern.Matches(text))
            {
                if (result.Count >= MaxHitsPerKindPerText)
                    break;
                result.Add(m);
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // ReDoS containment (§0.2) — treat as zero matches, never throw out of the engine.
        }
        return result;
    }
}
