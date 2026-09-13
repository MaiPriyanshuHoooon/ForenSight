using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// macOS round three: 8,102 of 8,102 "PII Hit" rows on a real elevated sweep were false positives,
/// and they were the entire PII table. 4,672 were 32-hex GUIDs sitting inside machine-generated temp
/// paths, matched as legacy Bitcoin addresses — base58 omits 0/O/I/l, so ANY lowercase hex id that
/// starts '1' or '3' and contains no '0' fits the address shape exactly. 3,398 more were FSEvents log
/// file names read out of the collector's own <c>source_log_files</c> field.
/// </summary>
public sealed class PiiHexGuidCryptoTests
{
    [Theory]
    // Verbatim from the real sweep — a ForenSight scratch-directory GUID, every one checksumValid=False.
    [InlineData("1a3b32162cd24dc3b71873d4156f443e")]
    [InlineData("1ad3d9aebb6541b1b49ff2c125538d75")]
    [InlineData("3f1db0fd1dd94015871e1a30f1b06331")]
    // Uppercase hex is the same artifact read through a different formatter.
    [InlineData("1A3B32162CD24DC3B71873D4156F443E")]
    public void Hex_identifiers_are_not_reported_as_crypto_addresses(string value)
    {
        Assert.DoesNotContain(PiiEngine.FindMatches("path", value),
            h => h.Kind is PiiKind.BitcoinAddress);
    }

    // A path is a legitimate carrier of real evidence, so the fix had to be about the VALUE's shape,
    // not a blanket exemption on the field. A genuine address inside a path must still be found.
    [Fact]
    public void A_real_bitcoin_address_inside_a_path_is_still_found()
    {
        const string genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        Assert.Contains(PiiEngine.FindMatches("path", $"Users/x/Desktop/wallets/{genesis}.txt"),
            h => h.Kind == PiiKind.BitcoinAddress && h.MatchedValue == genesis);
    }

    // FSEvents log file names are 16 hex digits, so any all-numeric run of them is a 15-digit IMEI
    // shape that passes Luhn by coincidence. The field names files FORENSIGHT read, not content.
    //
    // THIS TEST PREVIOUSLY PASSED WHILE THE DEFECT SHIPPED. Its values were bare file names chosen by
    // hand ("00000000047e7103"), and the "e" in that one means it holds no 15-digit run at all — so
    // the assertion was satisfied by a value that could never have triggered the bug. The real field
    // is a JOINED LIST OF FULL PATHS, and the next sweep still produced 1,527 findings from it. Every
    // value below is now taken verbatim from that sweep's own contextSnippet.
    // Asserted at the ENFORCEMENT SITE, not on the value. PiiEngine has no knowledge of the exempt
    // list — KeywordHashAnalyzerModule skips the engine for these fields before it is ever called — so
    // a PiiEngine.FindMatches assertion would be testing the wrong layer and would fail even with the
    // fix correctly in place. That mismatch is the same mistake in a second form: the first version of
    // this test asserted a real behaviour at a layer that does not implement it.
    [Theory]
    [InlineData("source_log_files")]
    [InlineData("source_file")]
    [InlineData("liveness_checked_at")]
    public void Fields_naming_files_forensight_itself_read_are_exempt(string fieldName) =>
        Assert.Contains(fieldName, KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest);
}
