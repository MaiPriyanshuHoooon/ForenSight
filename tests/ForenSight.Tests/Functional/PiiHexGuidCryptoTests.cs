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

    // Measured on the ELEVATED M6C sweep, 2026-09-22: two more fields of the same class were missing
    // from the exempt list, producing 87 false findings of which 20 shipped at HIGH.
    //
    //  - item_id (78 findings, 13 HIGH) is MacSpotlightCollector's Spotlight inode number in decimal,
    //    its sole emitter. A volume inode is a 19-digit number that often begins with 4 -- the Visa
    //    shape -- and 13 of the 78 passed Luhn, so they were PROMOTED to High. An examiner triaging by
    //    severity saw thirteen "credit cards" that were inode numbers.
    //  - source_doc_sha256 (9 findings, 7 HIGH) is the digest ContentExtraction stamps on every fact
    //    sharing a path. "sha256" was already exempt; this slipped purely because the NAME differs.
    //    One finding was a pii:BitcoinAddress on "bc1d52ac781e7c12dc3cbce1194ba87d7e", a digest whose
    //    first three characters are bech32's "bc1" prefix.
    //
    // Asserted at the ENFORCEMENT SITE for the reason the comment above gives.
    [Theory]
    [InlineData("item_id")]
    [InlineData("source_doc_sha256")]
    public void Fields_holding_a_machine_generated_number_or_digest_are_exempt(string fieldName) =>
        Assert.Contains(fieldName, KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest);

    // THE THIRD FIELD, DECLINED ON MEASURED EVIDENCE -- and it is the keep side that matters.
    //
    // hex_preview contributed 89 more findings on the same sweep and looked like the same fix. It is
    // NOT: hex_preview is a `hexdump -C` rendering, which carries an ASCII GUTTER beside the hex, and
    // that gutter holds genuinely recovered text. One of the 89 is real -- the user's own email
    // address recovered from a binary file, split across two hexdump lines:
    //
    //   000000a0  ... |:"mallikpriyansh|
    //   000000b0  75 30 33 40 67 6d 61 69 6c 2e 63 6f 6d 22 2c 22  |u03@gmail.com","|
    //
    // A blanket exemption would delete evidence carving exists to find. The junk in that field needs a
    // narrower rule (do not match across the hex/gutter boundary, do not match the gutter's padding
    // dots) reasoned on its own. Pinned so nobody "completes" the fix by adding it.
    [Fact]
    public void Hex_preview_is_deliberately_NOT_exempt_because_its_ascii_gutter_holds_real_text() =>
        Assert.DoesNotContain("hex_preview", KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest);

    // The keep side of the two new exemptions: the same shapes in a field a PERSON wrote are still
    // found. An exemption is about the field, never about the value.
    [Fact]
    public void The_same_shapes_are_still_found_in_a_field_a_person_wrote()
    {
        const string card = "4111111111111111"; // the canonical Visa test number, Luhn-valid
        Assert.Contains(PiiEngine.FindMatches("text_content", $"card on file: {card}"),
            h => h.Kind == PiiKind.CreditCard && h.MatchedValue == card);
        const string genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        Assert.Contains(PiiEngine.FindMatches("text_content", $"send to {genesis}"),
            h => h.Kind == PiiKind.BitcoinAddress && h.MatchedValue == genesis);
    }
}
