using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>A phone scan through the real ScanRunner and the real analyzers into report.html: the evidence
/// source reaches the shell island, and the analyzers score phone messages like any other text.</summary>
public sealed class MobileReportTests
{
    internal static IReadOnlyList<Fact> SyntheticAndroidFacts()
    {
        Fact F(string sub, Dictionary<string, string?> fields) => new("mobile.android", sub, FactClassification.SystemContextMetric, fields);
        Dictionary<string, string?> Msg(string ts, string dir, string who, string? name, string body, string thread) => new()
        {
            ["timestamp_utc"] = ts, ["direction"] = dir, ["counterpart"] = who, ["counterpart_name"] = name, ["body"] = body,
            ["app"] = "SMS", ["thread_id"] = thread, ["read"] = "true", ["source"] = "collector app",
        };
        return new[]
        {
            F("Device", new() { ["model"] = "Samsung Galaxy A54 5G", ["manufacturer"] = "samsung", ["os_version"] = "Android 14", ["serial"] = "R58N91XYZAB", ["security_patch"] = "2026-09-01", ["connected_via"] = "ADB + Collector app v1.0", ["source"] = "adb + collector app" }),
            F("Messages", Msg("2026-10-25T15:44:00Z", "incoming", "+919876544102", null, "Bro the payment is pending, send today", "3")),
            F("Messages", Msg("2026-10-25T15:46:00Z", "outgoing", "+919876544102", null, "Sending now. Same id na?", "3")),
            F("Messages", Msg("2026-10-25T15:47:00Z", "incoming", "+919876544102", null, "Yes raj.k@okhdfcbank, and the rest to the wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "3")),
            F("Messages", Msg("2026-10-25T15:48:00Z", "outgoing", "+919876544102", null, "Ok. Delete these msgs after", "3")),
            F("Messages", Msg("2026-10-26T09:21:00Z", "incoming", "VK-HDFCBK", null, "Rs 49,000 debited from a/c XX1234", "7")),
            F("Messages", Msg("2026-10-25T08:00:00Z", "incoming", "+919800000001", "Amit (Contact)", "Call me when you reach", "9")),
            F("Call Log", new() { ["timestamp_utc"] = "2026-10-26T09:10:00Z", ["direction"] = "outgoing", ["counterpart"] = "+919876544102", ["duration_seconds"] = "252", ["app"] = "Phone", ["answered"] = "true", ["source"] = "collector app" }),
            F("Call Log", new() { ["timestamp_utc"] = "2026-10-25T17:01:00Z", ["direction"] = "incoming", ["counterpart"] = "+447700900123", ["duration_seconds"] = "1023", ["app"] = "WhatsApp", ["answered"] = "true", ["source"] = "collector app" }),
            F("Call Log", new() { ["timestamp_utc"] = "2026-10-26T05:32:00Z", ["direction"] = "missed", ["counterpart"] = "+919800000001", ["counterpart_name"] = "Amit (Contact)", ["duration_seconds"] = "0", ["app"] = "Phone", ["answered"] = "false", ["source"] = "collector app" }),
            F("Accounts", new() { ["account_name"] = "raj.k@gmail.com", ["account_type"] = "com.google", ["application"] = "Google", ["source"] = "collector app" }),
        };
    }

    [Fact]
    public async Task Phone_report_carries_the_device_and_analyzers_score_message_text()
    {
        using var output = new TempDirectory();
        var registry = new ModuleRegistry().RegisterDefaults();
        var module = new Stub(SyntheticAndroidFacts());
        var result = await ScanRunner.RunAsync(module, registry.Analyzers, "", output.Path, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance,
            caseNumber: "2026-CF-0042", device: new DeviceTarget(TargetKind.AndroidDevice, "R58N91XYZAB"));

        Assert.Equal("Samsung Galaxy A54 5G", result.Metadata.EvidenceSource!.Model);
        // The analyzers read phone text like any other: the UPI id in the SMS body is a PII hit on Messages.
        Assert.Contains(result.Facts, f => f.Fields.GetValueOrDefault("sourceModuleId") == "mobile.android"
                                          && f.Fields.GetValueOrDefault("sourceSubArtifact") == "Messages"
                                          && f.Severity is not null);
        var shell = JsonDocument.Parse(ReportIsland.ShellJson(await File.ReadAllTextAsync(result.ReportPath)));
        Assert.Equal("AndroidPhone", shell.RootElement.GetProperty("ScanMetadata").GetProperty("EvidenceSource").GetProperty("Kind").GetString());

        if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
            File.Copy(result.ReportPath, Path.Combine(dir, "phone-report.html"), overwrite: true);
    }

    private sealed class Stub(IReadOnlyList<Fact> facts) : ICollectorModule
    {
        public string Id => "mobile.android";
        public string DisplayName => "Android Phone";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public TargetKind TargetKind => TargetKind.AndroidDevice;
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) => Task.FromResult(facts);
    }
}
