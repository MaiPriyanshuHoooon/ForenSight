using System;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A field whose declared purpose is to hold one identifier type reports that type by design.
/// Measured on a real host: the ARP table's `mac` column produced three MAC_ADDRESS "findings" and
/// the auth/audit logs' address fields produced eight IP_ADDRESS ones, three of them Docker's own
/// bridge network. None was a discovery.
/// </summary>
public sealed class PiiDeclaredFieldKindTests
{
    [Theory]
    // The column doing its job -- not a finding.
    [InlineData("mac", "MacAddress", true)]
    [InlineData("bssid", "MacAddress", true)]
    [InlineData("remote", "IpAddress", true)]
    [InlineData("addr", "IpAddress", true)]
    [InlineData("gateway", "IpAddress", true)]
    // PAIRWISE: an identifier turning up somewhere it was never meant to be is exactly the anomaly
    // worth surfacing, so only the type the field is FOR is suppressed.
    [InlineData("remote", "Email", false)]
    [InlineData("mac", "CreditCard", false)]
    [InlineData("addr", "BitcoinAddress", false)]
    // The same identifier stays a finding wherever it was not expected -- an IP a person typed into
    // a shell command is their act, and the seeded "ssh root@203.0.113.44" must survive.
    [InlineData("command", "IpAddress", false)]
    [InlineData("command_line", "IpAddress", false)]
    [InlineData("text_content", "IpAddress", false)]
    [InlineData("raw_line", "MacAddress", false)]
    public void Only_the_type_a_field_exists_to_hold_is_suppressed(string fieldName, string kind, bool suppressed)
        => Assert.Equal(suppressed, IsOwn(fieldName, kind));

    // PiiKind is internal, so the [Theory] rows name it as a string and it is parsed here rather
    // than appearing in a public method signature.
    private static bool IsOwn(string fieldName, string kind) =>
        KeywordHashAnalyzerModule.IsFieldsOwnIdentifier(fieldName, Enum.Parse<PiiKind>(kind));

    [Fact]
    public void The_test_is_case_insensitive_because_collectors_name_fields_inconsistently()
    {
        Assert.True(IsOwn("MAC", "MacAddress"));
        Assert.True(IsOwn("Remote_IP", "IpAddress"));
    }
}
