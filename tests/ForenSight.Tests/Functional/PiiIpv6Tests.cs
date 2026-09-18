using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-IPV6: the compressed-IPv6 pattern's lookaround excluded hex letters only, so it matched the
/// tail of a namespace/scope token — "Service::" -> "ce::", "Lib::Class" -> "b::C". MEASURED on
/// the real Windows sweep: 6,426 of 6,502 IP hits had <=2 colon-separated groups (ce:: 2,068,
/// A:: 1,932, b::C 916, b:: 916, B:: 309) — 84% of the whole PII Hit artifact.
/// docs/ANALYSIS-WINDOWS-NOISE-R2.md §3.
/// </summary>
public sealed class PiiIpv6Tests
{
    private static bool Found(string text) =>
        PiiEngine.FindMatches("text_content", text).Any(h => h.Kind == PiiKind.IpAddress);

    [Theory]
    [InlineData("namespace Foo { class Service::Impl {} }")]
    [InlineData("Lib::Class::Method()")]
    [InlineData("using A::B;")]
    public void Namespace_scope_tokens_are_not_reported_as_an_IPv6_address(string text) =>
        Assert.False(Found(text));

    [Theory]
    [InlineData("client connected from fe80::1ff:fe23:4567:890a tonight")]
    [InlineData("route via 2001:db8::1 to the gateway")]
    public void Real_compressed_ipv6_addresses_still_match(string text) =>
        Assert.True(Found(text));
}
