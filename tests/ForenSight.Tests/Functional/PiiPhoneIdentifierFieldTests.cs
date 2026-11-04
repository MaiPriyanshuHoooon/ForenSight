using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>A phone's own identifier fields (contact number, call counterpart) are not PII hits; the same number in a message body is.</summary>
public sealed class PiiPhoneIdentifierFieldTests
{
    private const string Number = "+91 98765 43210";

    private static async Task<IReadOnlyList<Fact>> AnalyzeAsync(string module, string sub, string field, string value)
    {
        var facts = new List<Fact> { new(module, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { [field] = value }) };
        var context = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        return await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);
    }

    [Theory]
    [InlineData("mobile.ios", "Contacts", "phone_numbers")]
    [InlineData("mobile.android", "Call Log", "counterpart")]
    [InlineData("mobile.ios", "Messages", "counterpart")]
    [InlineData("mobile.android", "Device", "phone_number")]
    [InlineData("mobile.ios", "Contact Interactions", "counterpart")]
    [InlineData("mobile.ios", "Contact Interactions", "counterpart_name")]
    [InlineData("mobile.ios", "Accounts", "account_name")]
    public async Task Identifier_field_phone_number_is_not_a_PII_hit(string module, string sub, string field)
    {
        var findings = await AnalyzeAsync(module, sub, field, Number);
        Assert.DoesNotContain(findings, f => f.SubArtifact == "PII Hit");
    }

    [Theory]
    [InlineData("WhatsApp Group Events", "affected_members")]
    [InlineData("WhatsApp Group Events", "chat_name")]
    [InlineData("WhatsApp Group Summary", "current_members")]
    [InlineData("WhatsApp Group Summary", "former_members")]
    [InlineData("WhatsApp Group Summary", "group_created_by")]
    [InlineData("WhatsApp Calls", "participants")]
    public async Task WhatsApp_roster_numbers_and_digit_runs_are_not_PII_hits(string sub, string field)
    {
        var roster = "Asha (+91 98765 43210), Ravi (+91 91234 56780), Meena (+44 7911 123456)";
        Assert.DoesNotContain(await AnalyzeAsync("mobile.ios", sub, field, roster), f => f.SubArtifact == "PII Hit");
    }

    [Fact]
    public async Task WhatsApp_group_notice_text_number_is_still_a_PII_hit()
    {
        var findings = await AnalyzeAsync("mobile.ios", "WhatsApp Group Events", "notice_text", $"changed their number to {Number}");
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:Phone");
    }

    [Fact]
    public async Task WhatsApp_roster_field_outside_a_mobile_module_is_still_a_PII_hit()
    {
        var findings = await AnalyzeAsync("crossplatform.filecategory", "WhatsApp Group Summary", "current_members", $"Asha ({Number})");
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit");
    }

    [Fact]
    public async Task Contact_email_in_emails_field_is_not_a_PII_hit()
    {
        var findings = await AnalyzeAsync("mobile.ios", "Contacts", "emails", "raj.kapoor@example.com");
        Assert.DoesNotContain(findings, f => f.SubArtifact == "PII Hit");
    }

    [Fact]
    public async Task Same_number_inside_a_message_body_is_still_a_PII_hit()
    {
        var findings = await AnalyzeAsync("mobile.ios", "Messages", "body", $"call me on {Number} tomorrow");
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:Phone");
    }

    [Fact]
    public async Task Same_field_name_outside_a_phone_scan_is_still_a_PII_hit()
    {
        var findings = await AnalyzeAsync("crossplatform.filecategory", "Contacts", "phone_numbers", Number);
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit");
    }
}
