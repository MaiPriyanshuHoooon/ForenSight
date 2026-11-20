using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Collapses Browsing History rows so one page title is one row, mirroring what
/// <c>ChromiumBrowserCollector.ReadSearchTerms</c> does for search terms. Shared by all three browser
/// sub-collectors (Chromium, Firefox, Safari) so a report cannot show three different row shapes for
/// the same idea.
///
/// The clutter is real: on a dev host 16,394 history rows carried only 5,955 distinct titles. Safari
/// stores one row PER VISIT, so a chess game revisited 161 times was 161 near-identical rows; Chromium
/// stores one row per URL, so a page reached through 366 different tracking-parameter URLs was 366.
///
/// <b>Nothing is discarded.</b> The collapse re-shapes N facts into one — every URL and every visit
/// timestamp in the group is carried on the surviving fact (<c>other_urls</c>, <c>other_visits_utc</c>),
/// so facts.json still holds what it did before and the analyzers, which scan every string field, still
/// see every URL. Only the row count changes.
///
/// Two grouping rules exist because the real data punishes the naive version:
///
/// - <b>An untitled row is never grouped.</b> 1,437 of those 16,394 rows had no title at all; keying on
///   the empty string would have fused 1,437 unrelated URLs into one row claiming to be a page.
/// - <b>The host is part of the key.</b> 125 titles spanned more than one domain — "Google" covered
///   accounts.google.co.in, accounts.youtube.com and www.google.com. Grouping on title alone would hide
///   that a distinct host was visited, which is exactly the fact an investigator needs.
/// </summary>
internal static class BrowsingHistoryGrouping
{
    // Defensive bound only, not an editorial one: a group larger than this keeps its most recent
    // entries and says so on the row. Real groups run to the low hundreds.
    private const int MaxGroupMembers = 500;

    /// <summary>Collapses <paramref name="rows"/> in place of the caller's per-URL/per-visit facts.
    /// Input order is preserved (every caller already sorts newest-first).</summary>
    public static IReadOnlyList<Fact> Collapse(IReadOnlyList<Fact> rows, string moduleId, string subArtifact)
    {
        var collapsed = new List<Fact>();
        var groups = new Dictionary<string, List<Fact>>(StringComparer.Ordinal);
        var slotOfKey = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var row in rows)
        {
            var key = GroupKey(row);
            if (key is null)
            {
                collapsed.Add(row); // untitled — nothing to group it BY, so it stays its own row
                continue;
            }

            if (groups.TryGetValue(key, out var existing))
            {
                existing.Add(row);
            }
            else
            {
                groups[key] = new List<Fact> { row };
                slotOfKey[key] = collapsed.Count;
                collapsed.Add(row); // placeholder, rewritten below — keeps newest-first input order
            }
        }

        foreach (var (key, members) in groups)
        {
            if (members.Count > 1)
                collapsed[slotOfKey[key]] = Merge(members, moduleId, subArtifact);
        }

        return collapsed;
    }

    /// <summary>Null for a row that must not be grouped.</summary>
    private static string? GroupKey(Fact row)
    {
        var title = row.Fields.GetValueOrDefault("title");
        if (string.IsNullOrWhiteSpace(title))
            return null;
        return string.Join(' ',
            row.Fields.GetValueOrDefault("browser"),
            row.Fields.GetValueOrDefault("profile"),
            title,
            HostOf(row.Fields.GetValueOrDefault("url")));
    }

    /// <summary>One fact for a group. The FIRST member supplies <c>url</c> and <c>visit_time_utc</c> —
    /// callers hand rows in newest-first order, so the URL shown always belongs to the timestamp shown,
    /// rather than pairing one row's time with another row's link.</summary>
    private static Fact Merge(List<Fact> members, string moduleId, string subArtifact)
    {
        var newest = members[0];
        var fields = new Dictionary<string, string?>(newest.Fields, StringComparer.Ordinal);

        var urls = members.Select(m => m.Fields.GetValueOrDefault("url")).OfType<string>()
            .Distinct(StringComparer.Ordinal).ToList();
        var otherUrls = urls.Skip(1).Take(MaxGroupMembers).ToList();
        var otherVisits = members.Skip(1).Select(m => m.Fields.GetValueOrDefault("visit_time_utc"))
            .OfType<string>().Take(MaxGroupMembers).ToList();

        fields["url_count"] = urls.Count.ToString();
        fields["visit_count"] = SumVisitCounts(members);
        if (otherUrls.Count > 0)
            fields["other_urls"] = string.Join('\n', otherUrls);
        if (otherVisits.Count > 0)
            fields["other_visits_utc"] = string.Join('\n', otherVisits);
        fields["grouped"] =
            $"{members.Count} history record{(members.Count == 1 ? "" : "s")} share this title on this host and were collapsed into " +
            $"one row. 'url' and 'visit_time_utc' are the most recent; the other {otherUrls.Count} " +
            $"URL(s) and {otherVisits.Count} visit time{(otherVisits.Count == 1 ? "" : "s")} are carried in 'other_urls' and " +
            "'other_visits_utc' — nothing was dropped, the records were re-shaped." +
            (members.Count > MaxGroupMembers + 1
                ? $" capped: only the {MaxGroupMembers} most recent of them are listed here."
                : string.Empty);

        return new Fact(moduleId, subArtifact, newest.Classification, fields);
    }

    private static string? SumVisitCounts(List<Fact> members)
    {
        long total = 0;
        var any = false;
        foreach (var m in members)
        {
            if (long.TryParse(m.Fields.GetValueOrDefault("visit_count"), out var n))
            {
                total += n;
                any = true;
            }
        }
        return any ? total.ToString() : null;
    }

    /// <summary>Host of a URL, or the raw value when it will not parse. A <c>file:</c> URL has no host,
    /// so it keys on the scheme and groups per title like anything else.</summary>
    private static string HostOf(string? url)
    {
        if (string.IsNullOrEmpty(url))
            return string.Empty;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri)
            ? (string.IsNullOrEmpty(uri.Host) ? uri.Scheme : uri.Host)
            : url;
    }
}
