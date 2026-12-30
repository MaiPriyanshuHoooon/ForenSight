using System.Text.RegularExpressions;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// The table-driven half of the PII engine: every identifier type whose detection is
/// "one regex, optionally one deterministic validator". <see cref="PiiEngine"/> keeps the five
/// detectors that need bespoke cross-pattern logic (email/UPI dedup, the three-pattern phone
/// claim race, card IIN plausibility, Aadhaar overlap suppression); everything else lives here as
/// data, because thirty hand-written copies of the same match/validate/emit block is thirty places
/// for the FP guards to drift apart.
///
/// Two rules carry almost all of the precision in this file:
///
///  * <see cref="PiiPattern.HumanTextOnly"/> — a shape made only of digits and separators (IMEI,
///    ICCID, IP, MAC, GPS, PAN, GSTIN) cannot be told apart from a machine identifier by looking at
///    it, so those patterns are refused on the machine-metadata fields <see cref="PiiEngine"/>
///    already enumerates for phone/card. URL- and prefix-anchored shapes (.onion, t.me, JWT, PEM,
///    AKIA…) are NOT gated: they are specific on their own, and half of them legitimately live in a
///    <c>url</c> field that the gate list excludes.
///  * <see cref="PiiPattern.Prefilter"/> — an ordinal substring test run before the regex. This
///    engine visits every string field of every fact (200,000+ on a full-system scan), so a pattern
///    that can only match text containing "-----BEGIN" or "rzp_" or ".onion" says so and is skipped
///    with one IndexOf instead of a full scan.
///
/// A pattern with no <see cref="PiiPattern.Checksum"/> reports <c>ChecksumValid=false</c> and stays
/// Medium — same two-step rule the rest of the engine follows (Planning.md §10.1). A failing
/// checksum is still REPORTED, never dropped: OCR misreads digits often enough that discarding
/// them would lose real evidence.
/// </summary>
internal sealed record PiiPattern(
    PiiKind Kind,
    Regex Rx,
    string? Prefilter = null,
    Func<string, bool>? Checksum = null,
    Func<string, bool>? Accept = null,
    bool HumanTextOnly = false,
    Func<string, string, string, bool>? AcceptInContext = null,
    int MinLength = 0,
    int MinDigits = 0,
    string? RequiresAny = null,
    int MinDigitRun = 0);

internal static class PiiPatterns
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);
    private const RegexOptions Opts = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private const RegexOptions IOpts = Opts | RegexOptions.IgnoreCase;

    private static Regex Rx(string pattern, bool ignoreCase = false) =>
        new(pattern, ignoreCase ? IOpts : Opts, MatchTimeout);

    // ---- shared reject helpers -----------------------------------------------------------------

    private static readonly AsyncLocal<ShapeRun?> currentRun = new();

    /// <summary>Per-run count of values the shape rules refused; flows to the run's parallel workers.</summary>
    internal sealed class ShapeRun : IDisposable
    {
        private long count;
        internal long Count => Interlocked.Read(ref count);
        internal void Add() => Interlocked.Increment(ref count);
        public void Dispose() => currentRun.Value = null;
    }

    internal static ShapeRun BeginRun() => currentRun.Value = new ShapeRun();
    internal static void CountShapeRejected() => currentRun.Value?.Add();

    /// <summary>True when a word from <paramref name="words"/> sits within 40 characters of the match.</summary>
    internal static bool HasNearby(string text, int index, int length, Regex words)
    {
        var s = Math.Max(0, index - 40);
        var e = Math.Min(text.Length, index + length + 40);
        try { return words.IsMatch(text.AsSpan(s, e - s)); }
        catch (RegexMatchTimeoutException) { return true; } // a timeout keeps the hit
    }

    /// <summary>True when the match sits inside a 64+ character run of base64 characters that also holds '+' or '='.</summary>
    internal static bool InBase64Blob(string text, int index, int length)
    {
        static bool B64(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=';
        var l = index; var r = index + length;
        while (l > 0 && index - l < 200 && B64(text[l - 1])) l--;
        while (r < text.Length && r - index - length < 200 && B64(text[r])) r++;
        return r - l >= 64 && text.AsSpan(l, r - l).IndexOfAny('+', '=') >= 0;
    }

    /// <summary>True when the value holds a run of at least <paramref name="n"/> lowercase ASCII letters.</summary>
    internal static bool HasLowerRun(string value, int n)
    {
        var run = 0;
        foreach (var c in value)
        {
            run = char.IsAsciiLetterLower(c) ? run + 1 : 0;
            if (run >= n) return true;
        }
        return false;
    }

    private static readonly Regex PassportWords =
        Rx(@"passport|travel\s+doc|nationality|immigration|<<", ignoreCase: true);

    /// <summary>All-one-digit filler ("000000000000000", "11:11:11:11:11:11"). Correctly shaped and
    /// correctly lengthed, never issued to anybody — the same class <see cref="PiiEngine"/> already
    /// rejects for phones and cards, applied to the numeric shapes added here.</summary>
    private static bool NotRepeatedDigits(string value)
    {
        char? first = null;
        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c))
                continue;
            first ??= c;
            if (c != first)
                return true;
        }
        return false;
    }

    /// <summary>Counts a shape-rule refusal and returns false, so a rule can end with "|| Rejected()".</summary>
    private static bool Rejected() { CountShapeRejected(); return false; }

    /// <summary>A real 32-byte base58 key carries both upper and lower case; an all-lowercase run is a base36 token.</summary>
    private static bool HasBothCases(string v) => v.Any(char.IsAsciiLetterUpper) && v.Any(char.IsAsciiLetterLower);

    /// <summary>Broadcast/unset MAC values: all-zero and all-FF are placeholders every OS writes for
    /// "no address", not a device that was ever on a network.</summary>
    private static bool IsRealMac(string value)
    {
        var hex = new string(value.Where(char.IsAsciiLetterOrDigit).ToArray());
        return NotRepeatedDigits(value) && !hex.Equals("000000000000", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// An IPv4 literal that could be a HOST — something a machine actually talked to.
    ///
    /// Three exclusions, each a fact about IPv4 rather than a heuristic:
    ///   * the unspecified/loopback/broadcast placeholders, which sit in every configuration file on
    ///     every machine and identify nobody;
    ///   * a first octet of 0 — 0.0.0.0/8 is "this network", never a destination;
    ///   * a last octet of 0 — that is the network address of the subnet, not an endpoint.
    /// The last two are also the shape of a software version's trailing components ("0.7.0.0",
    /// "11.3.18.0"), which is what put them on this list.
    /// </summary>
    private static bool IsRoutableLookingIpv4(string value)
    {
        if (value is "0.0.0.0" or "127.0.0.1" or "255.255.255.255")
            return false;
        var parts = value.Split('.');
        return parts[0] != "0" && parts[3] != "0";
    }

    // Words that appear beside a real address and never beside a version number. Used only to
    // corroborate a small-octet dotted quad — see IsCredibleIpv4.
    private static readonly string[] NetworkContextWords =
    {
        "ip", "addr", "host", "server", "gateway", "dns", "subnet", "netmask", "router", "proxy",
        "connect", "ssh", "ping", "http", "port", "lan", "vpn", "peer", "endpoint", "socket",
    };

    /// <summary>
    /// A dotted quad is reported as an IP address only when something distinguishes it from a
    /// SOFTWARE VERSION, which has exactly the same shape.
    ///
    /// Measured, not guessed: a Lab-Mode content sweep of this repository's own source tree produced
    /// 443 "IP_ADDRESS" findings and every single one was a version quad out of a dependency
    /// manifest — "2.0.0.0", "4.0.1.0", "1.4.2.13", "8.3.1.1". A shape-only IPv4 matcher reports
    /// every assembly version and every npm version range on the disk, which is a flood that buries
    /// the one address that mattered.
    ///
    /// Two ways to clear it, either sufficient:
    ///   * an octet of 100 or more — version components are conventionally small, and a component
    ///     large enough to be a build number (26100) is over 255 and never matched the regex at all;
    ///   * a network word inside the ±80 character window — which is how a small private address
    ///     ("connect to 10.0.0.5", "dns 8.8.8.8") appears in real document text.
    /// </summary>
    private static bool IsCredibleIpv4(string value, string context)
    {
        if (!IsRoutableLookingIpv4(value))
            return false;

        // P4-3b: a quad that is a PATH COMPONENT is a version directory, not an address. Measured on
        // the elevated M6C macOS sweep: 202 of 808 IpAddress findings, e.g.
        // "Brave Browser Framework.framework/Versions/151.1.93.136/Helpers" and
        // "(AkamaiGHost/11.7.2.1-9611f29bef8". Both defeat the two tests below — 151.1.93.136 has an
        // octet >= 100, and "AkamaiGHost" contains the network word "host" — so this has to be
        // checked FIRST and independently, not added as a third way to clear.
        //
        // A single '/' only. A URL host is preceded by '//' and stays reported: measured, 6 findings
        // including "http://13.233.140.32/" and a known-bad "http://45.93.20.61:5466/api/h".
        // Same verdict as testing the version-path signal first, but the cheap clearing tests run before the (regex) path test.
        var cleared = false;
        foreach (var part in value.Split('.'))
        {
            if (part.Length == 3)
            {
                cleared = true; // an octet >= 100
                break;
            }
        }

        if (!cleared)
        {
            foreach (var word in NetworkContextWords)
            {
                if (context.Contains(word, StringComparison.OrdinalIgnoreCase))
                {
                    cleared = true;
                    break;
                }
            }
        }

        return cleared && !IsVersionPathComponent(value, context);
    }

    /// <summary>
    /// P4-3b: true when a dotted quad is announced as a SOFTWARE VERSION rather than an address, by
    /// either of two signals that both sit IMMEDIATELY BEFORE the match.
    ///
    /// <b>Adjacency beats proximity, and that is the whole principle here.</b> The two pre-existing
    /// tests in <see cref="IsCredibleIpv4"/> ask whether an octet is >= 100 or whether a network word
    /// appears anywhere in the +/-80 window — both are satisfied by accident constantly.
    /// "Brave Browser Framework.framework/Versions/151.1.93.136/Helpers" has an octet of 151, and
    /// "(AkamaiGHost/11.7.2.1" contains the network word "host" inside a PRODUCT NAME. A word touching
    /// the match describes it; a word sixty characters away merely co-occurs with it.
    ///
    /// Measured across the elevated M6C sweep and a ~/Library/Logs content sweep: 228 of 825 findings
    /// (27.6%), split 202 path-component and 26 version-labelled.
    ///
    /// A single '/' only: a URL host is preceded by '//' and stays reported. Measured survivors
    /// include "http://13.233.140.32/" and the known-bad "http://45.93.20.61:5466/api/h".
    ///
    /// The version-word form deliberately omits a leading \b so that a compound label is caught too —
    /// "NGLLibVersion=1.18.0.39", "AppVer: 5.6.1.17", "JVM: 11.0.14.1+1-b2043" were all still being
    /// reported with the boundary in place.
    ///
    /// SURVIVAL, verified value by value on both sweeps: every RFC1918 and routable address survives —
    /// 172.16.10.3 and its gateway 172.16.10.1 out of a VM's static assignment, 192.168.1.37 and .41
    /// out of telemetry, 10.0.0.2-4 out of a web server log, the UNC host 10.255.255.1, and both Tor
    /// bridge lines (obfs4 192.0.2.44:9001, snowflake 192.0.2.99:443).
    ///
    /// DISCLOSED CEILING, measured and left alone: a dot-separated TIMESTAMP still reads as a quad
    /// ("2025-09-17 19.24.33.112"), and a quad inside a longer opaque token ("-1.0.1.1-fXqMEQ") does
    /// too. Both are rare and neither is a version label; ruling on them needs its own evidence.
    /// </summary>
    internal static bool IsVersionPathComponent(string value, string context)
    {
        try
        {
            return
        Regex.IsMatch(context, @"(?<![/\\])[/\\]" + Regex.Escape(value), RegexOptions.CultureInvariant, MatchTimeout)
        || Regex.IsMatch(context,
            @"(?:version|(?<![a-z])ver|(?-i:Ver)|build|(?<![a-z])rev|jvm|(?<![A-Za-z0-9])v)[\s:=\-]*v?" + Regex.Escape(value), RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout);
        }
        catch (RegexMatchTimeoutException)
        {
            return false; // a timeout is "not a version path", never an analyzer abort
        }
    }

    /// <summary>
    /// P4-3a: true when a NETWORK INTERFACE NAME introduces the MAC — "en1: 36-56-47-df-ce-80",
    /// "bridge0=...". That is a program enumerating THE MACHINE'S OWN hardware addresses, not a
    /// person recording somebody's.
    ///
    /// Measured on the elevated M6C macOS sweep: 1,334 of 1,388 MacAddress findings (96.1%), 151
    /// distinct values, the top five each appearing 147 times across 147 DISTINCT files — all of them
    /// vendor logs (a Spitfire Audio licence manager's lm.log, Native Access, Ableton) writing the
    /// local interface list at every launch. CLAUDE.md §1a decides it: had the person been asleep,
    /// every one of those rows would still exist.
    ///
    /// §1b holds too — the signal names the OBJECT (the interface whose address this is), not the
    /// program that wrote the line. A path rule would have named the writer.
    ///
    /// SURVIVAL, measured: the 54 that remain include every colon-separated value
    /// ("00:1A:2B:3C:4D:5E", "16:89:d8:5a:c2:39") — among them the real MAC a previous round found in
    /// a shell transcript the user had typed, which is a person's act and stays reported.
    ///
    /// Interface names cover Linux and Windows conventions as well as macOS's, because this analyzer
    /// is OS-agnostic and a journald or syslog line does exactly the same thing.
    ///
    /// DISCLOSED CEILING: a MAC written in a document that imitates this log format ("en0: aa:bb:...")
    /// is suppressed with the rest. The format is the only signal available at this layer.
    /// </summary>
    private static bool IsOwnInterfaceEnumeration(string value, string context)
    {
        try
        {
            return
        Regex.IsMatch(
            context,
            @"\b(?:en|eth|enp|ens|wlan|wlp|bridge|br|docker|veth|awdl|llw|utun|anpi|p2p|ap|lo)\d+[a-z0-9]*\s*[:=]\s*"
                + Regex.Escape(value),
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout); // per-value pattern: never Compiled (emit costs ~400us a call)
        }
        catch (RegexMatchTimeoutException)
        {
            return false; // a timeout keeps the MAC reported, never aborts the analyzer
        }
    }

    /// <summary>Characters of surrounding text a context-aware accept sees on each side. Matches the
    /// ±80 window the analyzer already publishes with every finding, so what a rule judged on is
    /// exactly what the report shows.</summary>
    private const int ContextRadius = 80;

    /// <summary>D-IPV6: the compressed-IPv6 pattern's own boundary lets it match the tail of a
    /// namespace/scope token ("Service::", "Lib::Class"), because the name is not a hex digit. A
    /// real compressed address still carries at least 3 non-empty colon-separated groups
    /// ("2001:db8::1" = 3, "fe80::1ff:fe23:4567:890a" = 5); every measured false positive had 1-2
    /// ("ce::", "A::", "b::C"). The two genuine 2-group literals ("::1", "::") are named explicitly
    /// rather than counted.</summary>
    private static bool IsCredibleCompressedIpv6(string value) =>
        value is "::1" or "::" || value.Split(':').Count(g => g.Length > 0) >= 3;

    // ---- the table -----------------------------------------------------------------------------

    public static readonly IReadOnlyList<PiiPattern> All = new PiiPattern[]
    {
        // ===== Financial & payment identity ====================================================

        // PAN (India). The 4th character is the holder-type code and the 5th the surname initial —
        // pinning the type code to the letters the Income Tax Department actually issues is what
        // stops this from matching every 10-character uppercase token in a document.
        new(PiiKind.IndianPan, Rx(@"\b[A-Z]{3}[ABCFGHLJPTKE][A-Z][0-9]{4}[A-Z]\b"),
            Accept: NotRepeatedDigits, HumanTextOnly: true, MinLength: 10, MinDigits: 4),

        // IFSC (RBI): 4 bank letters, a reserved literal '0', 6 branch alphanumerics.
        new(PiiKind.Ifsc, Rx(@"\b[A-Z]{4}0[A-Z0-9]{6}\b"), HumanTextOnly: true, MinLength: 11),

        // A bare 9-18 digit run is an invoice number, an order id or a serial as often as it is a
        // bank account, and nothing about the digits themselves separates the two. The label is the
        // evidence, so the label is required.
        new(PiiKind.BankAccount, Rx(@"\b(?:a/c|acc(?:t|ount)?)\s*(?:no\.?|number|#)?\s*[:=]?\s*[0-9]{9,18}\b", ignoreCase: true),
            Accept: NotRepeatedDigits, MinLength: 12, MinDigits: 9),

        // IBAN — mod-97 is a genuine 1-in-97 filter, so the shape can afford to be broad.
        new(PiiKind.Iban, Rx(@"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b"),
            Checksum: Checksums.IbanMod97, Accept: Checksums.IbanMod97, MinLength: 10, MinDigits: 2),

        // SWIFT/BIC is eight or eleven uppercase characters — a shape that ordinary uppercase prose
        // satisfies constantly, so like the bank account it is only reported when labelled.
        new(PiiKind.SwiftBic, Rx(@"\b(?:BIC|SWIFT)(?:\s*code)?\s*[:=]?\s*(?-i:[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b", ignoreCase: true),
            Prefilter: "swift"),
        new(PiiKind.SwiftBic, Rx(@"\bBIC(?:\s*code)?\s*[:=]?\s*(?-i:[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b", ignoreCase: true),
            Prefilter: "bic"),

        // A CVV is three digits. It is only ever findable next to its own label.
        new(PiiKind.Cvv, Rx(@"\bcvv2?\s*(?:code)?\s*[:=]?\s*[0-9]{3,4}\b", ignoreCase: true), Prefilter: "cvv"),

        // Indian passport: a letter (I/O/Q/X/Z are not issued), then 7 digits with a non-zero last.
        // Unlabelled shape: not part of a hyphenated GUID, a prefetch hash suffix or a path segment, and a passport word must sit beside it.
        new(PiiKind.Passport, Rx(@"(?<![\w\-./\\{])[A-PR-WY][1-9][0-9]\s?[0-9]{4}[1-9](?![\w\-]|\.\w)"), HumanTextOnly: true, MinLength: 8, MinDigits: 7,
            AcceptInContext: (_, c, _) => PassportWords.IsMatch(c) || Rejected()),
        new(PiiKind.Passport, Rx(@"\bpassport\s*(?:no\.?|number|#)?\s*[:=]?\s*(?-i:[A-Z0-9]{6,9})\b", ignoreCase: true),
            Prefilter: "passport"),

        // ===== Payment gateways =================================================================

        // Payment links are self-identifying: the host IS the finding. Deliberately host-anchored
        // rather than "any URL containing 'pay'", which matches half the web.
        new(PiiKind.PaymentGatewayLink,
            Rx(@"\b(?:https?://)?(?:www\.)?(?:paypal\.me|paypal\.com/paypalme|rzp\.io|pages\.razorpay\.com|checkout\.stripe\.com|buy\.stripe\.com|donate\.stripe\.com|p\.paytm\.me|paytm\.me|phon\.pe|pay\.google\.com|gpay\.app\.goo\.gl|cash\.app)/[^\s""'<>]{1,120}", ignoreCase: true), RequiresAny: "/"),

        // The UPI deep link a QR code encodes — carries the payee VPA and often the amount.
        new(PiiKind.PaymentGatewayLink, Rx(@"\bupi://pay\?[^\s""'<>]{1,200}", ignoreCase: true), Prefilter: "upi://"),

        // Live/test API key ids for the gateways above. 'rk_' is Stripe's restricted key.
        new(PiiKind.PaymentGatewayKey, Rx(@"\brzp_(?:live|test)_[A-Za-z0-9]{10,40}\b"), Prefilter: "rzp_"),
        new(PiiKind.PaymentGatewayKey, Rx(@"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b"), Prefilter: "_live_"),
        new(PiiKind.PaymentGatewayKey, Rx(@"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,120}\b"), Prefilter: "_test_"),

        // ===== Crypto & web3 ====================================================================

        // Solana: a raw ed25519 public key in base58, no version byte and no checksum.
        //
        // The two slots answer DIFFERENT questions, and conflating them was the original defect:
        //   Accept/AcceptInContext -> "is this reported at all?"  = length + NOT inside URL text.
        //   Checksum               -> "can it be promoted to High?" = it is a real ed25519 curve point.
        //
        // WHY THE CURVE TEST IS NOT THE ADMISSION TEST, measured on the real host and it cost a
        // round to learn: a Program Derived Address is OFF-curve BY CONSTRUCTION, and every
        // Wormhole-wrapped token mint is a PDA. Using the curve test to admit would have deleted 76
        // REAL Solana mints (31 distinct: Wormhole USDC A9mUU4qv..., Wormhole WBTC 7vfCXTUX...,
        // EPeUFDgH...) to catch 5 extra junk rows. Measured 2x2 over the 314 hits on the real sweep:
        //
        //                     on-curve   off-curve
        //   in URL context           5           9     <- all 14 are junk
        //   not in URL             224          76     <- all 300 are real Solana addresses
        //
        // The URL-context guard alone separates junk from real perfectly here; the curve test does
        // not, and is actively harmful as an admission gate. It earns its place as the PROMOTION
        // gate, which is the question it can actually answer (UI.md: Medium->High is always a
        // deterministic property, never a heuristic).
        //
        // M-FINDING-4: the previous entry used the decode-to-32-BYTES length test in BOTH slots, so
        // every Solana-shaped match was promoted to High. Measured on the real macOS sweep: 314
        // Solana-kind hits, all 314 High, most of them Google 'ved=' and OAuth URL fragments out of
        // document text. Curve test 314 -> 229; the URL guard below takes the last 5. 224 survive
        // and are real (55 distinct: USDC, USDT, Wrapped SOL, Jupiter, Jito). Net 90 removed.
        // Bitcoin/Ethereum/Tron are untouched — real checksums, and their detectors claim the span
        // first; they only LOOK affected because the report labels all four chains 'CRYPTO'.
        new(PiiKind.SolanaAddress, Rx(@"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b"),
            Checksum: Checksums.Ed25519IsOnCurve, Accept: v => Checksums.Base58Is32Bytes(v) && HasBothCases(v),
            AcceptInContext: (v, c, f) => NotEmbeddedInUrl(v, c, f) && (c.IndexOf(v, StringComparison.Ordinal) is var i && (i < 0 || !InBase64Blob(c, i, v.Length)) || Rejected()), MinLength: 32),

        // Tron uses Bitcoin's base58check with a 0x41 version byte, so the existing validator
        // applies unchanged; the leading 'T' is that version byte's base58 rendering.
        new(PiiKind.TronAddress, Rx(@"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
            Checksum: Checksums.Base58CheckBitcoin, Accept: Checksums.Base58CheckBitcoin, MinLength: 34),

        // Monero standard (95 chars, '4' prefix), subaddress ('8') and integrated (106). The prefix
        // plus the exact length is specific enough on its own that no checksum step is needed to
        // keep the false-positive rate at zero in practice.
        new(PiiKind.MoneroAddress, Rx(@"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b"), MinLength: 95),

        // ===== Identity & credentials ===========================================================

        new(PiiKind.PrivateKeyBlock,
            Rx(@"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
            Prefilter: "-----BEGIN"),

        // Cloud/service access keys, each anchored on its issuer's published prefix.
        new(PiiKind.CloudAccessKey, Rx(@"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), Prefilter: "A"),
        new(PiiKind.ApiKeySecret, Rx(@"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), Prefilter: "gh"),
        new(PiiKind.ApiKeySecret, Rx(@"\bxox[baprse]-[0-9A-Za-z-]{10,255}\b"), Prefilter: "xox"),
        new(PiiKind.ApiKeySecret, Rx(@"\bAIza[0-9A-Za-z_\-]{35}\b"), Prefilter: "AIza"),
        new(PiiKind.ApiKeySecret, Rx(@"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,255}\b"), Prefilter: "sk-"),

        // The generic labelled form, for every issuer not enumerated above. The assignment operator
        // is mandatory: "api_key" in prose is documentation, "api_key = <32 chars>" is a credential.
        // Not \b: '_' is a word character, so \b misses OPENAI_API_KEY=... in a .env file.
        new(PiiKind.ApiKeySecret,
            Rx(@"(?<![A-Za-z0-9])(?:api[_-]?key|api[_-]?secret|secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token)\s*[:=]\s*[""']?[A-Za-z0-9/+_\-\.]{16,255}", ignoreCase: true), MinLength: 23, RequiresAny: ":="),

        // A connection string with an inline password — user:pass@host over a database scheme.
        new(PiiKind.DatabaseCredential,
            Rx(@"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|clickhouse|jdbc:[a-z0-9]{2,16})://[^\s:@/""']{1,64}:[^\s@/""']{1,128}@[^\s/""'<>]{1,255}", ignoreCase: true),
            Prefilter: "://"),

        // JWT — "eyJ" is base64 for '{"', so a three-segment token starting that way is a JSON
        // header by construction, not a coincidence.
        new(PiiKind.Jwt, Rx(@"\beyJ[A-Za-z0-9_\-]{8,4000}\.[A-Za-z0-9_\-]{8,4000}\.[A-Za-z0-9_\-]{10,4000}\b"),
            Prefilter: "eyJ"),

        // US SSN, with the invalid area/group/serial blocks the SSA never issues excluded.
        new(PiiKind.UsSsn, Rx(@"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"), HumanTextOnly: true, MinLength: 11, MinDigits: 9, RequiresAny: "-"),

        // UK National Insurance number.
        new(PiiKind.UkNino, Rx(@"\b[A-CEGHJ-PR-TW-Z]{2}\s?[0-9]{2}\s?[0-9]{2}\s?[0-9]{2}\s?[A-D]\b"), HumanTextOnly: true, MinLength: 9, MinDigits: 6),

        // ===== Communication networks ===========================================================

        new(PiiKind.IpAddress,
            Rx(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"),
            HumanTextOnly: true, AcceptInContext: AcceptIpv4, MinLength: 7, MinDigits: 4, RequiresAny: "."),

        // IPv6 in full form, and the '::'-compressed forms. Restricted to human-text fields for the
        // same reason as IPv4 — a network collector's own address fields are the machine's data,
        // not the suspect's, and flooding the PII tab with them is the exact harm the gate exists for.
        new(PiiKind.IpAddress,
            Rx(@"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:.])"),
            Prefilter: ":", HumanTextOnly: true),
        new(PiiKind.IpAddress,
            Rx(@"(?<![0-9A-Za-z_:.])(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?(?![0-9A-Za-z_:.])"),
            Prefilter: "::", HumanTextOnly: true, Accept: IsCredibleCompressedIpv6),

        new(PiiKind.MacAddress, Rx(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
            Accept: IsRealMac, HumanTextOnly: true,
            AcceptInContext: (v, c, _) => !IsOwnInterfaceEnumeration(v, c), MinLength: 17, RequiresAny: ":-"),

        // ===== Digital identity & mobile ecosystem ==============================================

        // Social handles are only reported in their platform-URL form. A bare "@name" is
        // indistinguishable from an email fragment, a mention in prose, or a shell variable.
        new(PiiKind.SocialHandle,
            Rx(@"\b(?:https?://)?(?:www\.)?(?:instagram\.com|facebook\.com|fb\.com|twitter\.com|x\.com|linkedin\.com/in|tiktok\.com/@|snapchat\.com/add|reddit\.com/u(?:ser)?|youtube\.com/@|discord\.gg|threads\.net/@)/[A-Za-z0-9._\-]{2,64}\b", ignoreCase: true), RequiresAny: "/"),

        // IMEI: 15 digits, Luhn-checked. The bare form is admitted (that is how it appears in a
        // device dump) but gated to human-text fields, since 15 digits is also the shape of a
        // counter; the labelled form is admitted anywhere.
        //
        // P4-3c — THE LOOKBEHIND USED TO BE (?<!\d), AND A DECIMAL POINT SATISFIES IT. Measured on
        // the elevated M6C macOS sweep: 126 findings, ALL 126 SHIPPED AT HIGH because Luhn passed,
        // and 122 of them were the FRACTIONAL DIGITS OF A DECIMAL NUMBER — "0.172956129664913f" in a
        // synth's coefficient table, "23.025850930040455" in CPython's own math test data,
        // "6.989833416666666" in a cache-purge log, "5.058878715555991%" in a download progress line.
        // A 15-digit fraction passes Luhn one time in ten, and every one of those was promoted to
        // High. Same severity-integrity class as M-FINDING-4's Solana length test.
        //
        // ⚠ THE FIRST FIX WAS RIGHT BY ACCIDENT AND WRONG IN REASONING, caught by reading the KEEP
        // side. It rejected a run adjacent to a hex letter, aimed at RTF colour-table hex — and it
        // did remove 103 of the 126, but only because C's float suffix 'f' in "0.181359312696375f"
        // happens to be a hex character. The population was never hex; it was decimals. Filtering on
        // the coincidence would have left every fraction that lacked an 'f' next to it.
        //
        // So both boundaries are stated explicitly, and both halves earn their place:
        //   (?<!\d\.)          not the fraction of a decimal — the 122
        //   (?<![0-9A-Fa-f])   and not inside a hex run — the RTF colour tables
        //   (?!\.\d)           nor the head of a longer decimal
        // (?!\.\d) rather than (?!\.): a real IMEI at the end of a sentence is followed by a full
        // stop, and rejecting that would lose it. MEASURED RESULT: 126 -> 4, and the 4 that remain are
        // exactly the ones with "IMEI" written beside them. "IMEI: 355123456789012",
        // "imei 355123456789012." and "device 355123456789012 seized" all still match.
        new(PiiKind.Imei, Rx(@"(?<!\d\.)(?<![0-9A-Fa-f])\d{15}(?![0-9A-Fa-f])(?!\.\d)"),
            Checksum: Checksums.Luhn, Accept: v => NotRepeatedDigits(v) && Checksums.Luhn(v), HumanTextOnly: true, MinLength: 15, MinDigits: 15, MinDigitRun: 15),
        new(PiiKind.Imei, Rx(@"\bimei\s*(?:no\.?|number)?\s*[:=]?\s*\d{15}\b", ignoreCase: true),
            Prefilter: "imei", Checksum: Checksums.Luhn),

        // SIM ICCID: ITU-T E.118 assigns '89' to telecoms, then 17-18 more digits, Luhn-checked.
        new(PiiKind.SimIccid, Rx(@"(?<!\d)89\d{17,18}(?!\d)"),
            Checksum: Checksums.Luhn, Accept: v => NotRepeatedDigits(v) && Checksums.Luhn(v), HumanTextOnly: true, MinLength: 19, MinDigits: 19),

        // Telegram: invite links, channel links and the deep-link form.
        new(PiiKind.TelegramHandle,
            Rx(@"\b(?:https?://)?(?:t\.me|telegram\.me|telegram\.dog)/(?:joinchat/|\+)?[A-Za-z0-9_\-]{4,64}\b", ignoreCase: true),
            Prefilter: ".me/"),
        new(PiiKind.TelegramHandle, Rx(@"\btg://(?:resolve|join)\?[^\s""'<>]{1,200}", ignoreCase: true), Prefilter: "tg://"),

        // Tor v3 (56 base32 characters) and the legacy v2 (16).
        new(PiiKind.OnionAddress, Rx(@"\b[a-z2-7]{56}\.onion\b", ignoreCase: true), Prefilter: ".onion"),
        new(PiiKind.OnionAddress, Rx(@"\b[a-z2-7]{16}\.onion\b", ignoreCase: true), Prefilter: ".onion"),

        // A decimal lat/long pair. Four decimal places on BOTH halves is the rule that separates a
        // coordinate (~11 m precision, what a device actually records) from a version string, a
        // comma-separated number list or a spreadsheet cell pair.
        new(PiiKind.GpsCoordinates,
            Rx(@"(?<![\d.\-])[-+]?(?:[0-8]?\d|90)\.\d{4,10}\s*[,;]\s*[-+]?(?:1[0-7]\d|[0-9]?\d)\.\d{4,10}(?![\d.])"),
            HumanTextOnly: true, MinLength: 11, MinDigits: 10, RequiresAny: ",;"),

        // ===== Government documents, KYC & tax ==================================================

        // GSTIN: 2-digit state code, the holder's PAN, entity number, a literal 'Z', check char.
        new(PiiKind.Gstin, Rx(@"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
            Checksum: Checksums.Gstin, HumanTextOnly: true, MinLength: 15, MinDigits: 6),

        // "NN-NNNNNNN" is also a phone fragment, a part number and a date range, so the EIN label is
        // required — the IRS format carries no checksum to lean on instead.
        new(PiiKind.Ein, Rx(@"\b(?:ein|fein|employer\s+identification\s+(?:no\.?|number))\s*[:=]?\s*\d{2}-?\d{7}\b", ignoreCase: true),
            Prefilter: "ein"),

        // EU VAT identification number. Labelled for the same reason: "DE123456789" unlabelled is
        // any two-letter prefix followed by a serial.
        new(PiiKind.VatId,
            Rx(@"\bvat\s*(?:reg(?:istration)?)?\s*(?:no\.?|number|id)?\s*[:=]?\s*(?-i:(?:AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|GB|HR|HU|IE|IT|LT|LU|LV|MT|NL|PL|PT|RO|SE|SI|SK)\s?[A-Z0-9]{8,12})\b", ignoreCase: true),
            Prefilter: "vat"),

        // Indian TIN (11 digits, state VAT era) — label-anchored, no checksum defined.
        new(PiiKind.Tin, Rx(@"\btin\s*(?:no\.?|number)?\s*[:=]?\s*\d{11}\b", ignoreCase: true), Prefilter: "tin"),
    };

    /// <summary>
    /// Runs the table over one field's text. <paramref name="humanTextField"/> is
    /// <see cref="PiiEngine"/>'s own machine-metadata gate, threaded in rather than recomputed so
    /// there is exactly one field-eligibility rule in the engine.
    ///
    /// Overlaps are claimed per KIND, not globally: a JWT legitimately sits inside a
    /// <c>Authorization: Bearer …</c> span an api-key pattern also matches, and reporting both is
    /// correct — but the same JWT must not be reported twice because two patterns of the same kind
    /// found it. Cross-kind overlap with the bespoke detectors is handled by the caller.
    /// </summary>
    /// <summary>
    /// False when the match sits inside URL text — a Google <c>ved=</c> or OAuth <c>as=</c>
    /// parameter, which is the residue the ed25519 curve test cannot reach (5 of the 229
    /// curve-survivors on the real host land on the curve by chance).
    ///
    /// TWO TESTS, AND THE FIRST IS THE ONE THAT MATTERS. The FIELD NAME is a deterministic statement
    /// that the whole value is a URL — a browser history row's <c>url</c> holds nothing else — so it
    /// is checked first and needs no window at all. The context regex is the fallback for a URL
    /// sitting inline in free text, where no field name can say so.
    ///
    /// WHY THE FIELD CHECK HAD TO BE ADDED (M6, 2026-09-22). The context test alone was measured on
    /// the M0-R exhibit, where it looked perfect, and then MISSED on the verification sweep: with
    /// <see cref="ContextRadius"/> at 80 the window is ~203 characters, and a Google search URL's
    /// query is far longer, so a match deep inside it sees no <c>https://</c> and no <c>?key=</c>.
    /// The value that escaped — <c>ARY3Bdw…</c> in a <c>url</c> field — is on-curve, so it shipped at
    /// High. A sliding window is a guess about where the object begins; the field name is a fact
    /// about what the object IS (CLAUDE.md §1b).
    ///
    /// Deliberately NOT a blanket "no URLs" rule: an address in a block-explorer path
    /// (<c>solscan.io/account/&lt;addr&gt;</c>) sits in no URL-typed field and carries no query
    /// string or percent-encoding around the match, so it is still reported.
    /// </summary>
    private static bool NotEmbeddedInUrl(string value, string context, string fieldName) =>
        !UrlBearingField.IsMatch(fieldName) && !UrlContext.IsMatch(context);

    /// <summary>Field names whose value IS a URL, so any match inside one is inside a URL by
    /// definition. Taken from the fields that actually carried the escapes on the real sweep —
    /// browser history's <c>url</c> and <c>other_urls</c>, a download's <c>source_url</c>.</summary>
    private static readonly Regex UrlBearingField =
        Rx(@"^(?:.*_)?(?:url|urls|uri|href|link|referrer)$", ignoreCase: true);

    private static readonly Regex UrlContext =
        Rx(@"https?://|%2[46F]|%3[ADF]|[?&][A-Za-z_][A-Za-z0-9_]{0,11}=");

    /// <summary>Per-thread count of credible IPv4 values a *version* field rejected, read by PiiEngine.FindMatches right after Append.</summary>
    [ThreadStatic] internal static int VersionIpv4Rejected;

    private static bool AcceptIpv4(string v, string c, string field)
    {
        // A name field holding only a dotted quad is a version-numbered folder or file, not an address.
        if (c == v && field.EndsWith("name", StringComparison.OrdinalIgnoreCase)) return Rejected();
        if (!field.Contains("version", StringComparison.OrdinalIgnoreCase)) return IsCredibleIpv4(v, c);
        if (IsCredibleIpv4(v, c)) VersionIpv4Rejected++;
        return false;
    }

    public static void Append(string fieldName, string text, bool humanTextField, List<PiiHit> hits, int digitCount = -1, int longestDigitRun = -1)
    {
        var claimed = new Dictionary<PiiKind, List<(int Start, int End)>>();
        var digits = digitCount; // -1 = not supplied, counted on first need

        foreach (var pattern in All)
        {
            if (pattern.HumanTextOnly && !humanTextField)
                continue;
            if (pattern.Prefilter is not null && text.IndexOf(pattern.Prefilter, StringComparison.OrdinalIgnoreCase) < 0)
                continue;
            // Necessary conditions read off each regex (never heuristics): too short, too few digits, or a mandatory char absent.
            if (text.Length < pattern.MinLength)
                continue;
            if (pattern.MinDigits > 0 && (digits >= 0 ? digits : digits = PiiEngine.CountDigits(text)) < pattern.MinDigits)
                continue;
            if (pattern.RequiresAny is not null && text.AsSpan().IndexOfAny(pattern.RequiresAny) < 0)
                continue;
            if (pattern.MinDigitRun > 0 && (longestDigitRun >= 0 ? longestDigitRun : longestDigitRun = PiiEngine.LongestDigitRun(text)) < pattern.MinDigitRun)
                continue;

            foreach (var m in PiiEngine.SafeMatches(pattern.Rx, text))
            {
                var spans = claimed.TryGetValue(pattern.Kind, out var existing) ? existing : claimed[pattern.Kind] = new List<(int, int)>();
                if (spans.Any(c => m.Index < c.End && m.Index + m.Length > c.Start))
                    continue;
                if (pattern.Accept is not null && !pattern.Accept(m.Value))
                    continue;
                if (pattern.AcceptInContext is not null
                    && !pattern.AcceptInContext(m.Value, text[Math.Max(0, m.Index - ContextRadius)..Math.Min(text.Length, m.Index + m.Length + ContextRadius)], fieldName))
                    continue;
                spans.Add((m.Index, m.Index + m.Length));
                hits.Add(new PiiHit(pattern.Kind, m.Value, m.Index, pattern.Checksum?.Invoke(m.Value) ?? false));
            }
        }

        AppendSeedPhrases(text, hits);
    }

    // A BIP-39 mnemonic is a run of words, not a token, so no regex expresses it. The wordlist walk
    // lives in JsonHelpers already (it is what redacts a seed out of a wallet file); this reuses the
    // same embedded wordlist rather than shipping a second copy, and adds the two things a detector
    // needs that a redactor does not — the offset and extent of the run, and BIP-39's own checksum.
    private static readonly char[] MnemonicSeparators = { ' ', '\t', '\r', '\n' };

    /// <summary>The five mnemonic lengths BIP-39 defines, longest first so the longest valid reading
    /// of a run wins.</summary>
    private static readonly int[] MnemonicWordCounts = { 24, 21, 18, 15, 12 };

    /// <summary>
    /// Longest run of consecutive wordlist words that can still BE a mnemonic with prose either
    /// side of it. A run longer than this is a word LIST, not a phrase, and is rejected outright.
    ///
    /// Measured, not guessed: without this ceiling a sweep of this repository reported 21 seed
    /// phrases, every one of them a slice of the embedded BIP-39 wordlist file itself (2,048 words,
    /// one per line). The checksum cannot save you there — over hundreds of candidate windows a
    /// 4-bit check passes by chance roughly one window in sixteen. Length is what separates the two:
    /// the longest legal mnemonic is 24 words, and 32 leaves room for a few wordlist words of
    /// ordinary prose butting up against it on either side.
    /// </summary>
    private const int MaxMnemonicRunWords = 32;

    private static void AppendSeedPhrases(string text, List<PiiHit> hits)
    {
        if (text.Length < 40)
            return;
        if (TryNumberedPhrase(text, hits, out var blanked))
        {
            text = blanked!; // keep scanning: a second, unnumbered phrase may sit in the same text
            if (text.Length < 40)
                return;
        }

        // Collect maximal runs of consecutive wordlist words first, then search inside each one.
        // The naive "the whole run must be exactly 12/15/18/21/24 words" rule looked right and was
        // wrong on real evidence: BIP-39 words are ordinary English nouns, so a document that writes
        // "…thank yellow\n\nMirror at …" makes the run 13 words long and the mnemonic disappears.
        // ("mirror" is word 1124 of the list.) The window search below is what makes the detector
        // survive a mnemonic that has prose either side of it — which is every real document.
        var run = new List<(int Start, int End, int Index)>();
        var overflowed = false;
        var i = 0;
        while (i <= text.Length)
        {
            while (i < text.Length && MnemonicSeparators.Contains(text[i]))
                i++;
            var start = i;
            while (i < text.Length && !MnemonicSeparators.Contains(text[i]))
                i++;

            var index = start == i ? -1 : Common.JsonHelpers.Bip39Index(text[start..i].Trim(',', ';', '.', '"', '\''));
            // A wallet's numbered backup screen ("1. abandon 2. ability", as OCR reads it) keeps the run going; the counters are not words.
            if (index < 0 && run.Count > 0 && start < i && IsListNumber(text.AsSpan(start, i - start)))
            {
                if (i < text.Length)
                    continue;
            }
            else if (index >= 0)
            {
                // Past the ceiling this is a word LIST, not a phrase. The run is poisoned for its
                // whole remaining length — searching windows inside a dictionary finds a
                // checksum-valid one by chance — but it still has to be consumed to the end so the
                // next run starts where the dictionary really stops.
                if (run.Count >= MaxMnemonicRunWords)
                    overflowed = true;
                else
                    run.Add((start, i, index));
                if (i < text.Length)
                    continue;
            }

            if (!overflowed)
                EmitFromRun(text, run, hits);
            run.Clear();
            overflowed = false;
            if (start == i)
                break;
        }
    }

    /// <summary>The words as written; when list counters sit between them ("1. legal 2. winner") only the words, one space apart, so the word count and the shown value are the phrase.</summary>
    private static string MnemonicText(string text, List<(int Start, int End, int Index)> words)
    {
        var slice = text[words[0].Start..words[^1].End];
        return slice.Any(char.IsAsciiDigit) ? string.Join(' ', words.Select(w => text[w.Start..w.End].Trim(',', ';', '.', '"', '\''))) : slice;
    }

    /// <summary>One or two digits with at most one trailing '.', ')' or ':' — the counter beside a numbered word.</summary>
    private static bool IsListNumber(ReadOnlySpan<char> token)
    {
        if (token.Length > 1 && token[^1] is '.' or ')' or ':')
            token = token[..^1];
        return token.Length is 1 or 2 && char.IsAsciiDigit(token[0]) && (token.Length == 1 || char.IsAsciiDigit(token[1]));
    }

    // [0-9], not \d: \d also matches Hindi and other digits, which int.Parse rejects.
    private static readonly System.Text.RegularExpressions.Regex NumberedWord = new(@"(?<![\w.])([0-9]{1,2})\s?[.)]\s*([a-z]{3,8})\b", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    // A wallet backup screen in two columns OCRs column by column (1,3,5… then 2,4,6…); the numbers give the true order.
    private static bool TryNumberedPhrase(string text, List<PiiHit> hits, out string? blanked)
    {
        blanked = null;
        var byNumber = new Dictionary<int, (int Start, int End, int Index)>();
        foreach (System.Text.RegularExpressions.Match m in NumberedWord.Matches(text))
        {
            var n = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
            var idx = Common.JsonHelpers.Bip39Index(m.Groups[2].Value);
            if (idx < 0 || n < 1 || n > MnemonicWordCounts[0] || !byNumber.TryAdd(n, (m.Groups[2].Index, m.Groups[2].Index + m.Groups[2].Length, idx)))
                return false;   // a non-wordlist word or a repeated number: not one numbered phrase
        }
        if (Array.IndexOf(MnemonicWordCounts, byNumber.Count) < 0 || Enumerable.Range(1, byNumber.Count).Any(k => !byNumber.ContainsKey(k)))
            return false;
        var ordered = Enumerable.Range(1, byNumber.Count).Select(k => byNumber[k]).ToList();
        if (!Varied(ordered) || !MnemonicChecksumValid(ordered))
            return false;
        hits.Add(new PiiHit(PiiKind.SeedPhrase, string.Join(' ', ordered.Select(w => text[w.Start..w.End])), ordered.Min(w => w.Start), ChecksumValid: true));
        var chars = text.ToCharArray();
        foreach (var w in ordered) Array.Fill(chars, ' ', w.Start, w.End - w.Start);
        blanked = new string(chars);
        return true;
    }

    private static bool Varied(List<(int Start, int End, int Index)> words) => Common.JsonHelpers.Bip39WordsVaried(words.Select(w => w.Index).ToList());

    private static void EmitFromRun(string text, List<(int Start, int End, int Index)> run, List<PiiHit> hits)
    {
        if (run.Count < MnemonicWordCounts[^1])
            return;

        foreach (var length in MnemonicWordCounts)
        {
            if (length > run.Count)
                continue;
            for (var offset = 0; offset + length <= run.Count; offset++)
            {
                var window = run.GetRange(offset, length);
                if (!Varied(window) || !MnemonicChecksumValid(window))
                    continue;
                hits.Add(new PiiHit(PiiKind.SeedPhrase, MnemonicText(text, window), window[0].Start, ChecksumValid: true, PartialRun: window.Count < run.Count)); // 4-bit check passes by chance 1 in 16 per window
                return; // one mnemonic per run — a valid window is the reading, not one of several
            }
        }

        // Nothing checksummed. A mnemonic with one word misread (OCR of a handwritten backup card is
        // the common case) fails the checksum but is still exactly what an investigator is hunting,
        // so it is reported UNVALIDATED rather than dropped — the same posture the card and Aadhaar
        // detectors take with a failing Luhn/Verhoeff.
        //
        // But ONLY when the run is EXACTLY a legal mnemonic length. Without the checksum there is
        // nothing else separating a mnemonic from a stretch of prose that happens to use common
        // nouns, and the sliding window would then fire on any twelve consecutive wordlist words
        // anywhere in a document. A run that is exactly 12/15/18/21/24 words long, with non-wordlist
        // text on both sides, is somebody having written a phrase down; a 40-word run is prose.
        if (Array.IndexOf(MnemonicWordCounts, run.Count) >= 0 && Varied(run))
            hits.Add(new PiiHit(PiiKind.SeedPhrase, MnemonicText(text, run), run[0].Start, ChecksumValid: false));
    }

    /// <summary>
    /// BIP-39 §"Generating the mnemonic", run backwards. The words are 11 bits each; the last
    /// ENT/32 bits are a checksum over the entropy that precedes them, taken from its SHA-256. For a
    /// 12-word mnemonic that is 128 bits of entropy and a 4-bit check — a 1-in-16 filter, which is
    /// what lets the detector report a window out of a longer run of wordlist words with confidence
    /// rather than guessing where the phrase started.
    /// </summary>
    private static bool MnemonicChecksumValid(List<(int Start, int End, int Index)> words)
    {
        var totalBits = words.Count * 11;
        var checksumBits = totalBits / 33;
        var entropyBits = totalBits - checksumBits;

        var entropy = new byte[entropyBits / 8];
        var bit = 0;
        foreach (var (_, _, index) in words)
        {
            for (var b = 10; b >= 0; b--, bit++)
            {
                if (bit >= entropyBits)
                    break;
                if ((index & (1 << b)) != 0)
                    entropy[bit / 8] |= (byte)(0x80 >> (bit % 8));
            }
        }

        // The trailing checksumBits of the mnemonic, read out of the same word indices.
        var actual = 0;
        for (var k = entropyBits; k < totalBits; k++)
        {
            var index = words[k / 11].Index;
            var value = (index >> (10 - (k % 11))) & 1;
            actual = (actual << 1) | value;
        }

        var expected = System.Security.Cryptography.SHA256.HashData(entropy)[0] >> (8 - checksumBits);
        return actual == expected;
    }
}
