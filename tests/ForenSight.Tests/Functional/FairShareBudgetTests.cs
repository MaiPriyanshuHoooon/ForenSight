using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The report volume budget's proportional cap redistribution. Regression origin: a real macOS scan
/// put Chrome (50), Brave (6,306) and Safari (10,000) into ONE Browsing History table in that
/// emission order, and the old first-N-by-index fill spent all 5,000 slots on Chrome + Brave —
/// every Safari row was dropped from report.html while the banner only said "5,000 of 16,356".
/// </summary>
public class FairShareBudgetTests
{
    private static Fact History(string browser, DateTimeOffset visited) =>
        new("crossplatform.browser", "Browsing History", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser"] = browser,
                ["url"] = $"https://example.test/{browser}/{visited.Ticks}",
                ["visit_time_utc"] = visited.ToString("o"),
            });

    private static List<Fact> Corpus()
    {
        var basis = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var facts = new List<Fact>();
        // Emission order is the point of the test: the smallest browser first, the largest last.
        for (var i = 0; i < 50; i++) facts.Add(History("Chrome", basis.AddMinutes(i)));
        for (var i = 0; i < 6306; i++) facts.Add(History("Brave", basis.AddMinutes(i)));
        for (var i = 0; i < 10000; i++) facts.Add(History("Safari", basis.AddMinutes(i)));
        return facts;
    }

    [Fact]
    public void Surplus_from_a_small_source_is_redistributed_to_the_ones_that_want_more()
    {
        var allocation = ReportBudget.AllocateFairShare(
            new[] { ("Chrome", 50), ("Brave", 6306), ("Safari", 10000) }, 5000);

        // Base share is 5000/3 = 1,666; Chrome needs only 50, so its 1,616 unused slots go back into
        // the pool and the remaining 4,950 splits evenly between the two that are still asking.
        Assert.Equal(50, allocation["Chrome"]);
        Assert.Equal(2475, allocation["Brave"]);
        Assert.Equal(2475, allocation["Safari"]);
        Assert.Equal(5000, allocation.Values.Sum());
    }

    [Fact]
    public void Every_browser_survives_the_budget_and_the_total_is_exact()
    {
        var (carried, truncations) = ReportBudget.Apply(Corpus());

        var perBrowser = carried.GroupBy(f => f.Fields["browser"]).ToDictionary(g => g.Key!, g => g.Count());
        Assert.Equal(5000, carried.Count);
        Assert.Equal(50, perBrowser["Chrome"]);
        Assert.Equal(2475, perBrowser["Brave"]);
        Assert.Equal(2475, perBrowser["Safari"]); // Was 0 before the fair share.

        var truncation = Assert.Single(truncations);
        Assert.Equal(16356, truncation.Total);
        Assert.Contains("Safari 2,475 of 10,000", truncation.PerSource);
    }

    [Fact]
    public void Each_source_keeps_its_newest_rows()
    {
        var (carried, _) = ReportBudget.Apply(Corpus());
        var basis = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        foreach (var browser in new[] { "Brave", "Safari" })
        {
            var kept = carried.Where(f => f.Fields["browser"] == browser)
                .Select(f => DateTimeOffset.Parse(f.Fields["visit_time_utc"]!)).ToList();
            var total = browser == "Brave" ? 6306 : 10000;
            // The newest 2,475 of that browser's own rows, and nothing older.
            Assert.Equal(basis.AddMinutes(total - 1), kept.Max());
            Assert.Equal(basis.AddMinutes(total - 2475), kept.Min());
        }
    }

    [Fact]
    public void Carried_facts_still_read_in_collection_order()
    {
        var (carried, _) = ReportBudget.Apply(Corpus());
        var source = Corpus();
        var positions = carried.Select(f => source.FindIndex(x => x.Fields["url"] == f.Fields["url"])).ToList();
        // Selection, never a sort — the exhibit must not silently reorder the record.
        Assert.Equal(positions.OrderBy(p => p).ToList(), positions);
    }

    [Fact]
    public void A_single_source_table_is_unaffected_and_reports_no_split()
    {
        var basis = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var only = Enumerable.Range(0, 6000).Select(i => History("Safari", basis.AddMinutes(i))).ToList();
        var (carried, truncations) = ReportBudget.Apply(only);
        Assert.Equal(5000, carried.Count);
        Assert.Null(Assert.Single(truncations).PerSource);
    }

    [Fact]
    public void Findings_are_still_exempt_from_the_cap_the_fair_share_divides()
    {
        var facts = Corpus();
        facts.Add(new Fact("crossplatform.browser", "Browsing History", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["browser"] = "Safari", ["url"] = "https://known-bad.test" },
            Severity.High));

        var (carried, _) = ReportBudget.Apply(facts);
        Assert.Contains(carried, f => f.Fields["url"] == "https://known-bad.test");
    }

    [Fact]
    public void Fewer_slots_than_sources_still_lands_exactly_on_the_budget()
    {
        var allocation = ReportBudget.AllocateFairShare(
            new[] { ("a", 10), ("b", 10), ("c", 10), ("d", 10) }, 2);
        Assert.Equal(2, allocation.Values.Sum());
    }
}

/// <summary>
/// The default-browser stamp has to survive Linux packaging suffixes: the collector labels a snap
/// install "Chromium (snap)" but the XDG registration only names "Chromium", so a plain string
/// compare marked every snap/flatpak browser as not-default — on Ubuntu, that is all of them.
/// </summary>
public class DefaultBrowserMatchTests
{
    [Theory]
    [InlineData("com.brave.browser", "Brave")]
    [InlineData("com.apple.Safari", "Safari")]
    [InlineData("com.google.Chrome", "Chrome")]
    [InlineData("com.microsoft.edgemac", "Edge")]
    [InlineData("ChromeHTML", "Chrome")]
    [InlineData("MSEdgeHTM", "Edge")]
    [InlineData("FirefoxURL-308046B0AF4A39CB", "Firefox")]
    [InlineData("BraveHTML", "Brave")]
    [InlineData("OperaGXStable", "Opera GX")]
    [InlineData("OperaStable", "Opera")]
    [InlineData("VivaldiHTM", "Vivaldi")]
    [InlineData("brave-browser.desktop", "Brave")]
    [InlineData("firefox_firefox.desktop", "Firefox")]
    [InlineData("chromium_chromium.desktop", "Chromium")]
    [InlineData("google-chrome.desktop", "Chrome")]
    public void Handler_ids_map_to_the_labels_the_collectors_stamp(string handler, string expected) =>
        Assert.Equal(expected, ForenSight.Modules.Common.DefaultBrowserDetector.MapHandler(handler));

    [Theory]
    [InlineData("not-a-browser.desktop")]
    [InlineData("")]
    [InlineData(null)]
    public void An_unrecognised_handler_is_null_rather_than_a_guess(string? handler) =>
        Assert.Null(ForenSight.Modules.Common.DefaultBrowserDetector.MapHandler(handler));

    [Theory]
    [InlineData("Chromium (snap)", "Chromium", true)]
    [InlineData("Chrome (flatpak)", "Chrome", true)]
    [InlineData("Brave (snap)", "Brave", true)]
    [InlineData("Brave", "Brave", true)]
    [InlineData("Chromium (snap)", "Chrome", false)]
    [InlineData("Safari", "Brave", false)]
    public void A_packaging_suffix_does_not_hide_the_default_browser(string label, string detected, bool expected) =>
        Assert.Equal(expected, ForenSight.Modules.Crossplatform.BrowserArtifactsModule.IsSameBrowser(label, detected));

    // "Opera GX" must not be swallowed by the shorter "Opera" needle sitting later in the map.
    [Fact]
    public void Opera_gx_is_not_matched_as_plain_opera() =>
        Assert.Equal("Opera GX", ForenSight.Modules.Common.DefaultBrowserDetector.MapHandler("com.operasoftware.OperaGX"));
}
