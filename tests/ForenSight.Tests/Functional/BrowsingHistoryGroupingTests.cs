using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// One page title is one row. Every case here is a shape that actually occurred in the 16,394-row
/// history of the dev host — including the two that make the naive "group by title" version wrong.
/// </summary>
public sealed class BrowsingHistoryGroupingTests
{
    private const string Module = "crossplatform.browser";
    private const string Sub = "Browsing History";

    [Fact]
    public void Rows_sharing_a_title_and_host_collapse_to_one_row_carrying_the_rest()
    {
        var rows = new[]
        {
            Row("Brave", "Default", "Google Gemini", "https://gemini.google.com/app/c", "2026-08-24T10:00:00Z", "5"),
            Row("Brave", "Default", "Google Gemini", "https://gemini.google.com/app/b", "2026-08-23T10:00:00Z", "3"),
            Row("Brave", "Default", "Google Gemini", "https://gemini.google.com/app/a", "2026-08-22T10:00:00Z", "1"),
        };

        var fact = Assert.Single(BrowsingHistoryGrouping.Collapse(rows, Module, Sub));

        // url and visit_time_utc must come from the SAME (newest) record — pairing one row's time
        // with another row's link would misdate the evidence.
        Assert.Equal("https://gemini.google.com/app/c", fact.Fields["url"]);
        Assert.Equal("2026-08-24T10:00:00Z", fact.Fields["visit_time_utc"]);
        Assert.Equal("3", fact.Fields["url_count"]);
        Assert.Equal("9", fact.Fields["visit_count"]); // summed, not the newest row's own count
        Assert.Equal(
            "https://gemini.google.com/app/b\nhttps://gemini.google.com/app/a",
            fact.Fields["other_urls"]);
        Assert.Equal("2026-08-23T10:00:00Z\n2026-08-22T10:00:00Z", fact.Fields["other_visits_utc"]);
        Assert.Contains("nothing was dropped", fact.Fields["grouped"]);
    }

    [Fact]
    public void Untitled_rows_are_never_grouped_with_each_other()
    {
        // 1,481 Safari rows on the dev host carry no title. Keying on the empty string fuses them all
        // into one row that claims to be a page — the single worst outcome this collapse could have.
        var rows = new[]
        {
            Row("Safari", null, null, "https://example.com/one", "2026-08-24T10:00:00Z", "1"),
            Row("Safari", null, null, "https://example.com/two", "2026-08-23T10:00:00Z", "1"),
            Row("Safari", null, "", "https://example.com/three", "2026-08-22T10:00:00Z", "1"),
        };

        var result = BrowsingHistoryGrouping.Collapse(rows, Module, Sub);

        Assert.Equal(3, result.Count);
        Assert.All(result, f => Assert.False(f.Fields.ContainsKey("other_urls")));
    }

    [Fact]
    public void The_same_title_on_a_different_host_stays_a_separate_row()
    {
        // "Google" spanned accounts.google.co.in, accounts.youtube.com and www.google.com on the dev
        // host. Merging them would hide that a distinct host was visited.
        var rows = new[]
        {
            Row("Chrome", "Default", "Google", "https://www.google.com/", "2026-08-24T10:00:00Z", "2"),
            Row("Chrome", "Default", "Google", "https://accounts.youtube.com/", "2026-08-23T10:00:00Z", "2"),
        };

        var result = BrowsingHistoryGrouping.Collapse(rows, Module, Sub);

        Assert.Equal(2, result.Count);
    }

    [Fact]
    public void The_same_title_in_a_different_browser_or_profile_stays_separate()
    {
        var rows = new[]
        {
            Row("Chrome", "Default", "Inbox", "https://mail.google.com/", "2026-08-24T10:00:00Z", "1"),
            Row("Chrome", "Profile 1", "Inbox", "https://mail.google.com/", "2026-08-23T10:00:00Z", "1"),
            Row("Brave", "Default", "Inbox", "https://mail.google.com/", "2026-08-22T10:00:00Z", "1"),
        };

        Assert.Equal(3, BrowsingHistoryGrouping.Collapse(rows, Module, Sub).Count);
    }

    [Fact]
    public void Newest_first_input_order_survives_the_collapse()
    {
        var rows = new[]
        {
            Row("Chrome", "Default", "Newest", "https://a.example/1", "2026-08-24T10:00:00Z", "1"),
            Row("Chrome", "Default", "Middle", "https://b.example/1", "2026-08-23T10:00:00Z", "1"),
            Row("Chrome", "Default", "Middle", "https://b.example/2", "2026-08-22T10:00:00Z", "1"),
            Row("Chrome", "Default", "Oldest", "https://c.example/1", "2026-08-21T10:00:00Z", "1"),
        };

        var result = BrowsingHistoryGrouping.Collapse(rows, Module, Sub);

        Assert.Equal(new[] { "Newest", "Middle", "Oldest" }, result.Select(f => f.Fields["title"]));
    }

    [Fact]
    public void A_single_row_is_returned_untouched_with_no_grouping_columns()
    {
        var rows = new[] { Row("Chrome", "Default", "Alone", "https://a.example/1", "2026-08-24T10:00:00Z", "7") };

        var fact = Assert.Single(BrowsingHistoryGrouping.Collapse(rows, Module, Sub));

        Assert.Equal("7", fact.Fields["visit_count"]);
        Assert.False(fact.Fields.ContainsKey("other_urls"));
        Assert.False(fact.Fields.ContainsKey("grouped"));
    }

    [Fact]
    public void Repeat_visits_to_one_url_sum_their_counts_without_inventing_extra_urls()
    {
        // Safari's history is one row PER VISIT, so the same URL legitimately repeats.
        var rows = new[]
        {
            Row("Safari", null, "Chess Analysis", "https://chess.com/a", "2026-08-24T10:00:00Z", "3"),
            Row("Safari", null, "Chess Analysis", "https://chess.com/a", "2026-08-23T10:00:00Z", "3"),
        };

        var fact = Assert.Single(BrowsingHistoryGrouping.Collapse(rows, Module, Sub));

        Assert.Equal("1", fact.Fields["url_count"]); // one distinct URL, two visits
        Assert.False(fact.Fields.ContainsKey("other_urls"));
        Assert.Equal("2026-08-23T10:00:00Z", fact.Fields["other_visits_utc"]);
    }

    [Fact]
    public void A_missing_visit_count_leaves_the_column_null_rather_than_reporting_zero()
    {
        var rows = new[]
        {
            Row("Chrome", "Default", "No counts", "https://a.example/1", "2026-08-24T10:00:00Z", null),
            Row("Chrome", "Default", "No counts", "https://a.example/2", "2026-08-23T10:00:00Z", null),
        };

        var fact = Assert.Single(BrowsingHistoryGrouping.Collapse(rows, Module, Sub));

        Assert.Null(fact.Fields["visit_count"]);
    }

    private static Fact Row(string browser, string? profile, string? title, string url, string visit, string? count) =>
        new(Module, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["browser"] = browser,
            ["profile"] = profile,
            ["url"] = url,
            ["title"] = title,
            ["visit_count"] = count,
            ["visit_time_utc"] = visit,
        });
}
