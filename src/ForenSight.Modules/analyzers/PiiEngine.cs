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

    // FIX ROUND (real -m all scan evidence, docs/RESUME-HERE.md): ~23.2k of ~24k PII Hits were
    // pii:Phone with checksumValid=False — bare IP octets from network-connection facts
    // (foreign_address/local_address, e.g. "150.223.108") and digit runs inside browser-history
    // URLs. These field names never carry a phone number or card — gate Phone/Card matching out
    // of them entirely as a second, independent layer on top of the value-shape checks below
    // (IsDottedIpShaped / IsPlausibleCard), since a field-name check catches cases (e.g. a 4th IP
    // octet trimmed by the regex's own group cap) the shape check alone might miss.
    // Verification pass over a real -m all scan (this fix round) surfaced the same disease in a
    // few more structural/technical fields once the network+URL flood was gone: process
    // command-line arguments and filesystem paths carry incidental dashed numeric IDs, and a
    // dotted software version string ("9221.427") isn't IP-shaped (a segment >255 fails
    // IsDottedIpShaped) but obviously isn't a phone either. Same reasoning as the network/URL
    // fields above — these never carry human-entered phone/card text, only added on direct
    // evidence.
    private static readonly HashSet<string> NonPhoneCardFieldNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "foreign_address", "local_address", "remote_address", "ip", "external_ip", "host",
        "interface", "proto", "socket_inode",
        "url", "uri", "origin_url", "source_url", "source_uri",
        "cmdline", "target_path", "version",
    };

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

    // FIX ROUND REDESIGN of the phone pattern (was: every digit group optional, `\b` anchors).
    // Two bugs in the old shape caused the flood in the evidence above:
    //  1. Every group was independently optional, so a single unseparated digit run (a URL id, a
    //     timestamp) matched just as readily as a real phone number — there was no way to tell
    //     "0173" apart from a genuine "(212) 555-0173". Fixed by making the repeat group
    //     `(?:[-.\s]\d{3,5}){1,3}` MANDATORY (min 1): a real separator between at least two digit
    //     groups is now structurally required to match at all.
    //  2. `\b` right before a leading '+' or '(' never actually fires — start-of-string and
    //     '+'/'(' are both non-word characters, so there is no word/non-word transition for `\b`
    //     to anchor on. The old "(?:\+\d{1,3}...)?" / "(?:\(\d{2,4}\)...)?" prefix groups were
    //     dead code in practice (verified empirically). `(?<!\d)` / `(?!\d)` fix this: they only
    //     require "not immediately adjacent to another digit", which a leading '+'/'(' trivially
    //     satisfies, while still refusing to start/end mid-way through a longer digit run (the
    //     same protection `\b` gave us against e.g. a digit run embedded in an alphanumeric token
    //     — that case has no separator character at all, so the mandatory-repeat-group above
    //     already rejects it independently of the anchor choice).
    // Groups widened to 3-5 digits (was 3-4) to admit common non-NANP groupings (e.g. Indian
    // mobile "98765 43210", a 5+5 split) without dropping to a 2-digit minimum, which would start
    // matching 2-digit date components ("2024-01-15") — a deliberate, bounded tradeoff, not
    // exhaustive international coverage.
    private static readonly Regex PhonePattern = new(
        @"(?<!\d)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)[-.\s]?)?\d{3,5}(?:[-.\s]\d{3,5}){1,3}(?!\d)",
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

    public static IReadOnlyList<PiiHit> FindMatches(string fieldName, string text)
    {
        if (string.IsNullOrEmpty(text))
            return Array.Empty<PiiHit>();

        var hits = new List<PiiHit>();
        var phoneCardEligible = !NonPhoneCardFieldNames.Contains(fieldName);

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

        if (phoneCardEligible)
        {
            foreach (var m in SafeMatches(PhonePattern, text))
            {
                var digitCount = m.Value.Count(char.IsAsciiDigit);
                if (digitCount is < 7 or > 15) // ITU E.164 bound — rejects stray short/long digit runs
                    continue;
                if (IsDottedIpShaped(m.Value)) // "150.223.108"-style IP octet run, not a phone
                    continue;
                if (IsVersionShaped(m.Value)) // "26100.8972"-style build number, not a phone
                    continue;
                hits.Add(new PiiHit(PiiKind.Phone, m.Value, m.Index, ChecksumValid: false));
            }

            foreach (var m in SafeMatches(CardPattern, text))
            {
                // Stage-1 shape (13-19 digits across up to 4 grouped runs) plus Luhn alone let a
                // random Luhn-passing digit run from a URL/token become a "card" ~10% of the time
                // (fix-round evidence: ~895 such hits). Require the value to either be
                // human-grouped (space/dash separators — the universal "write a card number"
                // convention) or match a real network's IIN prefix + exact length.
                if (!IsPlausibleCard(m.Value))
                    continue;
                hits.Add(new PiiHit(PiiKind.CreditCard, m.Value, m.Index, Checksums.Luhn(m.Value)));
            }
        }

        foreach (var m in SafeMatches(BtcLegacyPattern, text))
            hits.Add(new PiiHit(PiiKind.BitcoinAddress, m.Value, m.Index, Checksums.Base58CheckBitcoin(m.Value)));

        foreach (var m in SafeMatches(BtcBech32Pattern, text))
            hits.Add(new PiiHit(PiiKind.BitcoinAddress, m.Value, m.Index, Checksums.Bech32Checksum(m.Value)));

        foreach (var m in SafeMatches(EthPattern, text))
            hits.Add(new PiiHit(PiiKind.EthereumAddress, m.Value, m.Index, Checksums.Eip55(m.Value)));

        return hits;
    }

    // "150.223.108" / "150.223.108.45" — every separator the phone regex accepted in the match is
    // a '.' and every dot-delimited part is a plausible IPv4 octet (0-255). A real phone number
    // occasionally uses dots as a separator too, but only survives this check when at least one
    // group is >255 (any NANP area code, e.g. "718", already clears that) — an accepted, narrow
    // tradeoff rather than a full IPv4/IPv6 parse (the phone regex's separator class never emits
    // ':' in a match, so a colon-bearing IPv6 literal can't reach here in the first place).
    private static bool IsDottedIpShaped(string value)
    {
        var parts = value.Split('.');
        if (parts.Length < 2)
            return false;
        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length > 3 || !int.TryParse(part, out var n) || n is < 0 or > 255)
                return false;
        }
        return true;
    }

    /// <summary>
    /// A DOT-ONLY separated digit run that does not look like a dotted phone number — i.e. a software
    /// version or build number ("26100.8972", "1000.26100.8972"). <see cref="IsDottedIpShaped"/> only
    /// catches runs whose every segment is a 1-3 digit value ≤255, so a build number sails past it.
    ///
    /// Measured, not guessed: a Lab-Mode $MFT timeline of a real Windows 11 volume produced 54,587
    /// PII "hits", 54,457 of them phone matches, and every one came from a WinSxS component filename
    /// carrying the build number 26100.xxxx. That is 54,587 findings an investigator has to wade
    /// through before reaching a real one. This rule removes 99.6% of them.
    ///
    /// The exception carved out is the genuine dotted phone format ("555.123.4567", "+1.555.123.4567"):
    /// 3-4 digit groups totalling 10-11 digits. A build number does not fit that shape, and a phone
    /// number written with dots does not use 5-digit groups.
    /// </summary>
    private static bool IsVersionShaped(string value)
    {
        var parts = value.Split('.');
        if (parts.Length < 2)
            return false;
        var digits = 0;
        var everyGroupPhoneSized = true;
        foreach (var part in parts)
        {
            if (part.Length == 0 || !part.All(char.IsAsciiDigit))
                return false; // contains a non-dot separator (e.g. "212-555.0173") — not a version string
            digits += part.Length;
            everyGroupPhoneSized &= part.Length is 3 or 4;
        }
        return !(everyGroupPhoneSized && digits is >= 10 and <= 11);
    }

    private static readonly char[] CardSeparatorChars = { ' ', '-' };

    private static bool IsPlausibleCard(string value)
    {
        if (value.IndexOfAny(CardSeparatorChars) >= 0)
            return true; // human-grouped — the standard way anyone actually writes a card number

        Span<char> digits = stackalloc char[19]; // CardPattern's own upper bound
        var n = 0;
        foreach (var c in value)
        {
            if (!char.IsAsciiDigit(c))
                continue;
            if (n >= digits.Length)
                return false;
            digits[n++] = c;
        }
        return HasKnownCardIinPrefix(digits[..n]);
    }

    // A bounded, non-exhaustive IIN (Issuer Identification Number) prefix + exact-length check
    // for the networks a two-step PII engine is realistically asked to catch. Not a full ISO/IEC
    // 7812 table — Diners Club/JCB/etc. are out of scope for this fix round (YAGNI); add ranges
    // here if a future real-scan run shows a genuine miss.
    private static bool HasKnownCardIinPrefix(ReadOnlySpan<char> digits)
    {
        var n = digits.Length;
        if (n == 0)
            return false;
        if (digits[0] == '4')
            return n is 13 or 16 or 19; // Visa
        if (n == 15 && (digits.StartsWith("34") || digits.StartsWith("37")))
            return true; // American Express
        if (n == 16 && (digits.StartsWith("6011") || digits.StartsWith("65")))
            return true; // Discover
        if (n == 16 && int.TryParse(digits[..2], out var p2) && p2 is >= 51 and <= 55)
            return true; // Mastercard (legacy 51-55 range)
        if (n == 16 && int.TryParse(digits[..4], out var p4) && p4 is >= 2221 and <= 2720)
            return true; // Mastercard (2017+ 2221-2720 range)
        return false;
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
