using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The "Downloads Without Source URL" panel answers one question: how did this file get here, when
/// no browser download record explains it. These cases pin the two decoded columns that answer it.
/// </summary>
public class QuarantineArrivalTests
{
    // Regression: measured on a real host, all 466 AirDrop rows stored agent name 'sharingd' with a
    // NULL bundle id. A bundle-id-only test reported the machine's entire AirDrop history as
    // "Other Application" — the exact arrival channel the panel exists to surface.
    [Fact]
    public void AirDrop_is_recognised_from_the_agent_name_when_no_bundle_id_is_recorded()
    {
        Assert.Equal("AirDrop", MacExecutionUsageCollector.ArrivalMethod(null, "sharingd"));
        Assert.Equal("AirDrop", MacExecutionUsageCollector.ArrivalMethod("com.apple.sharingd", null));
    }

    [Fact]
    public void Browsers_classify_as_one_channel_rather_than_per_app_names()
    {
        Assert.Equal("Browser Download", MacExecutionUsageCollector.ArrivalMethod("com.brave.Browser", "Brave"));
        Assert.Equal("Browser Download", MacExecutionUsageCollector.ArrivalMethod("com.apple.Safari", "Safari"));
    }

    // §4C: a column that is empty on most rows is noise. This one always says something.
    [Fact]
    public void Arrival_method_is_never_empty()
    {
        Assert.Equal("Unknown (no agent identity recorded)", MacExecutionUsageCollector.ArrivalMethod(null, null));
        Assert.Equal("Other Application (microsoft)", MacExecutionUsageCollector.ArrivalMethod("com.microsoft.Word", "Word"));
        Assert.Equal("Other Application", MacExecutionUsageCollector.ArrivalMethod(null, "somedaemon"));
    }

    // An undocumented type number is disclosed as unrecognised, never mapped to a guess: a wrong
    // label in an evidence report is worse than an honest unknown.
    [Fact]
    public void Quarantine_type_decodes_known_values_and_discloses_unknown_ones()
    {
        Assert.Equal("Web Download", MacExecutionUsageCollector.QuarantineTypeLabel(0));
        Assert.Equal("Instant Message Attachment", MacExecutionUsageCollector.QuarantineTypeLabel(3));
        Assert.Null(MacExecutionUsageCollector.QuarantineTypeLabel(null));
        Assert.Equal("Unrecognized type 6", MacExecutionUsageCollector.QuarantineTypeLabel(6));
    }

    [Fact]
    public void AirDrop_items_close_together_are_one_transfer_and_leave_the_download_list()
    {
        static Fact D(string t, string by) => new("m", "Downloads Without Source URL", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["quarantined_utc"] = t, ["arrival_method"] = by, ["file_name"] = t.Contains(":05") ? "b.jpg" : null });
        var downloads = new List<Fact> { D("2025-01-01T10:00:00Z", "AirDrop"), D("2025-01-01T10:00:05Z", "AirDrop"), D("2025-01-02T10:00:00Z", "AirDrop"), D("2025-01-03T10:00:00Z", "Web") };
        var history = MacAirDropHistory.FromDownloads("m", downloads);
        Assert.Single(downloads);
        Assert.Equal(new[] { "1", "2" }, history.Select(f => f.Fields["item_count"]));
        Assert.Equal(new[] { null, "b.jpg" }, history.Select(f => f.Fields["file_names"]));
        const string id = "0b1f3c1e-7d0f-4c55-9f0e-0c8a2a6d1b11";
        Assert.Equal(id, MacQuarantineNames.EventId("0081;66c9f3a0;sharingd;" + id.ToUpperInvariant()));
        Assert.Null(MacQuarantineNames.EventId("0081;66c9f3a0;Safari;"));
        Assert.Equal(new[] { "/d/F", "/d/F b.txt" }, MacQuarantineNames.Group(new[] { ("/d/F/a.txt", id), ("/d/F b.txt", id), ("/d/F", id) })[id]);
        static Fact L(string t, string way) => new("m", "Unified Logs", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["event"] = "AirDrop Transfer", ["direction"] = way, ["event_time"] = t });
        var log = MacAirDropHistory.FromLog("m", history.Append(L("2025-01-02T10:00:01Z", "Received")).Append(L("2025-01-04T10:00:00Z", "Sent")).ToList());
        Assert.Equal("Sent", Assert.Single(log).Fields["direction"]);
    }
}
