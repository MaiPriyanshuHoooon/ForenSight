using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Every pre-regex gate (MinLength / MinDigits / RequiresAny, and the engine's own floors) is a NECESSARY
/// condition of its pattern. A match that violates its own gate proves the gate would have skipped a real hit.
/// </summary>
public sealed class PiiGateInvariantTests
{
    private static readonly string[] Seeds =
    {
        "4111111111111111", "4111 1111 1111 1111", "3782 822463 10005", "+91 98765 43210", "+1 (415) 555-0142", "415-555-0142", "9876543210",
        "２３４５ ６７８９ ０１２３", "٢٣٤٥٦٧٨٩٠١٢٣", "+９１ ９８７６５ ４３２１０", "2345 6789 0123", "alice@example.com", "bob [at] example [dot] com", "a(at)b.co",
        "ramesh@oksbi", "x@y", "@@@", "user+tag@sub.example.co.uk", "ＡＢＣ@example.com", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "123e4567-e89b-12d3-a456-426614174000",
        "ABCDE1234F", "SBIN0001234", "GB82 WEST 1234 5698 7654 32", "DE89370400440532013000", "account no: 123456789012", "A1234567", "S1234563",
        "AKIAIOSFODNN7EXAMPLE", "ghp_" + new string('a', 36), "xoxb-1234567890-abcdef", "AIza" + new string('a', 35), "sk-" + new string('b', 30),
        "api_key = abcdefghijklmnop1234", "postgres://user:pass@host/db", "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0NTY3.SflKxwRJSMeKKF2QT4fw", "-----BEGIN RSA PRIVATE KEY-----",
        "123-45-6789", "AB 12 34 56 C", "192.168.1.37", "10.0.0.5", "2001:0db8:85a3:0000:0000:8a2e:0370:7334", "fe80::1", "aa:bb:cc:dd:ee:ff", "00-1A-2B-3C-4D-5E",
        "https://instagram.com/some_user", "https://t.me/joinchat/abcdef", "tg://resolve?domain=x", "http://paypal.me/someone", "upi://pay?pa=a@ybl",
        "355123456789012", "imei: 355123456789012", "8991101200003204510", "37.7749, -122.4194", "27AAPFU0939F1ZV", "ein: 12-3456789", "vat DE123456789", "tin 12345678901",
        "cvv 123", "swift: DEUTDEFF", "bic DEUTDEFF500", "passport no: A1234567", "rzp_live_abcdefghij12", "sk_live_" + new string('a', 20),
        "4" + new string('1', 94), "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE", "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
        "abcdefghij1.onion", new string('a', 56) + ".onion", "9" + new string('0', 14),
    };
    private static readonly string[] Glue = { " ", "-", ".", ",", ";", ":", "/", "\n", "=", "\t", " · ", "_", "+" };

    private static IEnumerable<string> Corpus()
    {
        var rnd = new Random(7);
        foreach (var s in Seeds) yield return s;
        for (var i = 0; i < 6000; i++)
        {
            var sb = new StringBuilder();
            for (var k = rnd.Next(1, 6); k > 0; k--)
            {
                sb.Append(Seeds[rnd.Next(Seeds.Length)]);
                sb.Append(Glue[rnd.Next(Glue.Length)]);
                if (rnd.Next(4) == 0) sb.Append(rnd.Next(1_000_000_000).ToString());
            }
            yield return sb.ToString();
        }
    }

    private static void Check(string name, Regex rx, int minLength, int minDigits, string? requiresAny, string? prefilter, bool prefilterIgnoreCase, IEnumerable<string> corpus, ref int matches, int minDigitRun = 0)
    {
        foreach (var text in corpus)
        {
            foreach (Match m in rx.Matches(text))
            {
                matches++;
                var v = m.Value;
                Assert.True(v.Length >= minLength, $"{name}: '{v}' shorter than MinLength {minLength}");
                Assert.True(PiiEngine.CountDigits(v) >= minDigits, $"{name}: '{v}' has fewer than MinDigits {minDigits}");
                Assert.True(PiiEngine.LongestDigitRun(v) >= minDigitRun, $"{name}: '{v}' has no run of {minDigitRun} consecutive digits");
                if (requiresAny is not null)
                    Assert.True(v.Any(c => requiresAny.Any(r => char.ToUpperInvariant(c) == char.ToUpperInvariant(r))), $"{name}: '{v}' lacks any of '{requiresAny}'");
                if (prefilter is not null)
                    Assert.True(v.Contains(prefilter, prefilterIgnoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal), $"{name}: '{v}' lacks '{prefilter}'");
            }
        }
    }

    [Fact]
    public void Every_gate_on_every_pattern_is_a_necessary_condition_of_that_pattern()
    {
        var corpus = Corpus().ToList();
        var perPattern = new Dictionary<string, int>();
        foreach (var g in PiiEngine.BespokeGates)
        {
            var n = 0;
            Check(g.Name, g.Rx, g.MinLength, g.MinDigits, g.RequiresAny, g.RequiresSubstring, g.SubstringIgnoreCase, corpus, ref n, g.MinDigitRun);
            perPattern[g.Name] = n;
        }
        var i = 0;
        foreach (var p in PiiPatterns.All)
        {
            var n = 0;
            Check($"{p.Kind}#{i++}", p.Rx, p.MinLength, p.MinDigits, p.RequiresAny, null, true, corpus, ref n, p.MinDigitRun);
            perPattern[$"{p.Kind}#{i - 1}"] = n;
        }
        // The corpus must actually reach the gated families, or a pass proves nothing.
        foreach (var name in new[] { "Email", "Upi", "InternationalPhone", "Phone", "BareTenDigitPhone", "Card", "AmexCard", "Aadhaar", "BtcLegacy", "Guid", "BtcBech32", "Eth" })
            Assert.True(perPattern[name] > 0, $"corpus never matched {name}");
        Assert.Contains(perPattern, kv => kv.Key.StartsWith("Imei") && kv.Value > 0);
        Assert.Contains(PiiEngine.BespokeGates, g => g.Name == "BareTenDigitPhone" && g.MinDigitRun == 10);
        Assert.Contains(PiiPatterns.All, p => p.Kind == PiiKind.Imei && p.MinDigitRun == 15);
        Assert.Contains(perPattern, kv => kv.Key.StartsWith("IpAddress") && kv.Value > 0);
        Assert.Contains(perPattern, kv => kv.Key.StartsWith("SolanaAddress") && kv.Value > 0);
        Assert.Contains(perPattern, kv => kv.Key.StartsWith("UsSsn") && kv.Value > 0);
    }
}
