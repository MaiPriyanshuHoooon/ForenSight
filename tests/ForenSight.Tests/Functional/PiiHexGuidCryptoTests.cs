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

    // FSEvents log file names are 16 hex digits; on the real sweep 3,398 of them passed a Luhn check
    // and were reported as IMEIs. The field names a file ForenSight itself read, like source_file.
    [Theory]
    [InlineData("00000000047e7103")]
    [InlineData("0000000004818621")]
    public void FSEvents_log_file_names_are_not_reported_as_identifiers(string value)
    {
        Assert.Empty(PiiEngine.FindMatches("source_log_files", value));
    }
}
