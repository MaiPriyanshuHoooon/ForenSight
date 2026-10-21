using System.Text;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// KeywordHashAnalyzerModule skips the PII engine for a bare ISO-8601 round-trip timestamp. This pins that skip as a no-op:
/// for timestamps carrying every digit 0-9 in every position, every fraction length 0-7 and every ending, PiiEngine reports nothing
/// (and no skip counters) AND every bespoke and table regex, run directly, finds no match.
/// </summary>
public sealed class PiiTimestampFastPathTests
{
    private static IEnumerable<string> Timestamps()
    {
        // 14 date/time digit slots; every digit in every slot over every uniform background digit.
        const string template = "2026-09-11T20:57:53";
        var slots = Enumerable.Range(0, template.Length).Where(i => char.IsDigit(template[i])).ToArray();
        var rnd = new Random(11);
        var bases = new List<string>();
        foreach (var slot in slots)
            for (var d = 0; d < 10; d++)
                for (var bg = 0; bg < 10; bg++)
                {
                    var c = template.Select(ch => char.IsDigit(ch) ? (char)('0' + bg) : ch).ToArray();
                    c[slot] = (char)('0' + d);
                    bases.Add(new string(c));
                }
        for (var i = 0; i < 500; i++)
            bases.Add(new string(template.Select(ch => char.IsDigit(ch) ? (char)('0' + rnd.Next(10)) : ch).ToArray()));

        string Digits(int n) { var sb = new StringBuilder(); for (var i = 0; i < n; i++) sb.Append((char)('0' + rnd.Next(10))); return sb.ToString(); }
        foreach (var b in bases)
            for (var frac = 0; frac <= 7; frac++)
            {
                var f = frac == 0 ? "" : "." + Digits(frac);
                yield return b + f;
                yield return b + f + "Z";
                yield return b + f + "+" + Digits(2) + ":" + Digits(2);
                yield return b + f + "-" + Digits(2) + ":" + Digits(2);
            }
        // every digit in every timezone slot and in every fraction slot
        for (var d = 0; d < 10; d++)
            for (var pos = 0; pos < 4; pos++)
                foreach (var sign in new[] { "+", "-" })
                {
                    var tz = new[] { '0', '0', '0', '0' };
                    tz[pos] = (char)('0' + d);
                    yield return $"2026-09-11T20:57:53.{new string((char)('0' + d), 7)}{sign}{tz[0]}{tz[1]}:{tz[2]}{tz[3]}";
                }
    }

    [Fact]
    public void An_ISO_timestamp_has_no_PII_hit_no_skip_counter_and_no_pattern_match()
    {
        var checkedCount = 0;
        foreach (var ts in Timestamps())
        {
            Assert.True(KeywordHashAnalyzerModule.IsIsoTimestamp(ts), ts);
            foreach (var field in new[] { "note", "first_seen_utc", "message" })
            {
                var hits = PiiEngine.FindMatches(field, ts, "Some Artifact", out var guid, out var vendor, out var versionIp);
                Assert.True(hits.Count == 0 && guid == 0 && vendor == 0 && versionIp == 0, $"{field}: {ts}");
            }
            foreach (var g in PiiEngine.BespokeGates)
                Assert.False(g.Rx.IsMatch(ts), $"{g.Name} matched {ts}");
            foreach (var p in PiiPatterns.All)
                Assert.False(p.Rx.IsMatch(ts), $"{p.Kind} matched {ts}");
            checkedCount++;
        }
        Assert.True(checkedCount > 50_000);
    }

    [Theory]
    [InlineData("2026-09-11T20:57:53.12345678Z")]   // 8 fraction digits
    [InlineData("2026-09-11T20:57:53.Z")]
    [InlineData("2026-09-11T20:57:53z")]
    [InlineData("2026-09-11 20:57:53")]
    [InlineData("2026-09-11T20:57:53+0530")]
    [InlineData("2026-09-11T20:57:53Z ")]
    [InlineData("x2026-09-11T20:57:53Z")]
    [InlineData("2026-09-11T20:57:53Z;2026-09-11T20:57:54Z")]
    [InlineData("２０２６-09-11T20:57:53Z")]          // non-ASCII digits are not fast-pathed
    [InlineData("")]
    public void Anything_that_is_not_exactly_a_timestamp_still_goes_to_the_engine(string s) =>
        Assert.False(KeywordHashAnalyzerModule.IsIsoTimestamp(s));
}
