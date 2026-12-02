using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #29 §10a Q8: severity for recovered keys lives in the analyzer; the collector rows carry none.</summary>
public sealed class MemoryKeySeverityTests
{
    private static Fact Key(string type, string confidence, string? unlocks = null) =>
        new("crossplatform.ramacquisition", "Recovered Encryption Keys", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["key_type"] = type, ["confidence"] = confidence, ["unlocks"] = unlocks, ["key_hex"] = "00ff", ["key_fingerprint"] = "sha256:abc" });

    private static async Task<IReadOnlyList<Fact>> Run(params Fact[] facts) =>
        await new EncryptionSeverityAnalyzer().AnalyzeAsync(new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "." }, CancellationToken.None);

    [Fact]
    public async Task Confirmed_is_High_attributed_Medium_unattributed_Low_rsa_Medium_and_none_is_Critical_or_leaks_the_key()
    {
        var found = await Run(Key("BitLocker volume key", "Confirmed", "C:"), Key("BitLocker volume key", "Plausible"), Key("AES key (unattributed)", "Weak"), Key("RSA private key", "Validated"));
        Assert.Equal(new[] { Severity.High, Severity.Medium, Severity.Low, Severity.Medium }, found.Select(f => f.Severity!.Value).ToArray());
        Assert.DoesNotContain(found, f => f.Severity is Severity.CriticalFde or Severity.CriticalIoc);
        Assert.DoesNotContain(found, f => f.Fields.ContainsKey("key_hex"));
    }
}
