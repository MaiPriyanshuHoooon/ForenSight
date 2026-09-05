using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Logon principal classification (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4, step 3). Every SID here is
/// one measured on the real Windows 11 host, full-forensic-sweep-20260903T001118Z.
/// </summary>
public sealed class WindowsPrincipalNoiseTests
{
    [Theory]
    [InlineData("S-1-5-18", null)]
    [InlineData("S-1-5-19", null)]
    [InlineData("S-1-5-20", null)]
    [InlineData("S-1-5-111-3847866527-469524349-687026318-516638107-1125189541-7936", "sshd_7936")]
    [InlineData("S-1-5-90-0-1", "DWM-1")]
    [InlineData("S-1-5-96-0-0", "UMFD-0")]
    [InlineData("S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003", "MSSQLSERVER")]
    [InlineData(null, "DWM-1")]     // the 4648 records carry no SID at all
    [InlineData(null, "UMFD-2")]
    [InlineData(null, "DESKTOP-69AG4NE$")]
    public void Os_created_principals_are_recognised(string? sid, string? name) =>
        Assert.True(WindowsPrincipals.IsOsCreated(sid, name), $"{sid} / {name}");

    [Theory]
    [InlineData("S-1-5-21-3603412363-1425006129-1808225342-1001", "Priyanshu")]
    [InlineData(null, "Priyanshu")]
    [InlineData("S-1-0-0", "evidence2")]   // a failed logon naming no account — an anomaly, not noise
    [InlineData("S-1-5-7", "ANONYMOUS LOGON")]
    [InlineData(null, "DWM")]              // no session number: not the built-in shape
    [InlineData(null, "umfd-x")]
    [InlineData(null, null)]
    public void People_anomalies_and_unknowns_are_never_os_created(string? sid, string? name) =>
        Assert.False(WindowsPrincipals.IsOsCreated(sid, name), $"{sid} / {name}");

    [Fact]
    public void A_service_principal_logon_is_classified_and_a_persons_is_not()
    {
        var service = Logon("sshd_7936", "S-1-5-111-3847866527-469524349-687026318-516638107-1125189541-7936", "5");
        var person = Logon("Priyanshu", "S-1-5-21-3603412363-1425006129-1808225342-1001", "3");

        var result = NoiseClassifier.Classify(
            new[] { service, person }, HostOs.Windows, null, "/nonexistent-sidecar", new FootprintLog());

        Assert.Equal(2, result.Count);
        Assert.Equal(NoiseClassifier.ClassServicePrincipal, result[0].Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("sshd_7936", result[0].Fields[NoiseClassifier.NoiseReasonField]);
        // The plan's hard requirement: type 3 is how lateral movement looks, and on the measured host
        // every type-3 row was the human user's own SSH session. A person is never hidden.
        Assert.False(result[1].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void A_failed_logon_by_a_service_account_is_never_classified()
    {
        var failed = Logon("DESKTOP-69AG4NE$", "S-1-5-18", "3");
        failed = failed with { Fields = new Dictionary<string, string?>(failed.Fields) { ["audit_result"] = "Audit Failure" } };
        var result = NoiseClassifier.Classify(
            new[] { failed }, HostOs.Windows, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    private static Fact Logon(string name, string sid, string logonType) => new(
        "windows.eventlogs", "Logon Events", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["event_id"] = "4624",
            ["audit_result"] = "Audit Success",
            ["data_TargetUserName"] = name,
            ["data_TargetUserSid"] = sid,
            ["data_LogonType"] = logonType,
            ["account_type"] = WindowsPrincipals.Describe(sid, name),
        });
}
