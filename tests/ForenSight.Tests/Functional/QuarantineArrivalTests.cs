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
}
