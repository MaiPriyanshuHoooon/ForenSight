using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/ANALYSIS-WINDOWS-NOISE-R2.md §4: Authenticode fields for Amcache/Shimcache rows whose path
/// resolves -- FIELDS ONLY this round, the measurement prerequisite for a future signer-based rule.
/// Reuses AuthenticodeVerifier.Verify/RiskIndicator exactly the way RunKeysCollector already does;
/// this test exercises the pure field-mapping wrapper (SignatureFieldsFor), not the verifier itself
/// (AuthenticodeVerifierTests already covers that on this non-Windows dev host).
/// </summary>
public sealed class AmcacheShimcacheSignatureFieldsTests
{
    [Fact]
    public void A_row_with_no_path_gets_none_of_the_three_fields()
    {
        var (status, signer, risk) = AmcacheShimcacheCollector.SignatureFieldsFor(null);
        Assert.Null(status);
        Assert.Null(signer);
        Assert.Null(risk);
    }

    [Fact]
    public void A_row_with_a_path_gets_a_populated_status_field()
    {
        // On this non-Windows dev host AuthenticodeVerifier itself always answers NotApplicable
        // (see AuthenticodeVerifierTests) -- what this test proves is that SignatureFieldsFor
        // actually CALLS the verifier and surfaces its Status, rather than leaving the field null
        // just because a path was present.
        var expectedStatus = OperatingSystem.IsWindows() ? null : "NotApplicable";
        var (status, _, _) = AmcacheShimcacheCollector.SignatureFieldsFor(@"C:\Program Files\Zoom\Zoom.exe");

        Assert.NotNull(status);
        if (!OperatingSystem.IsWindows())
            Assert.Equal(expectedStatus, status);
    }
}
