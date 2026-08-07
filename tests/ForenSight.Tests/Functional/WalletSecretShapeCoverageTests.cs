using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Security-audit round-3 coverage matrix for <see cref="JsonHelpers.LooksLikeSecret"/> — the
/// artifact meant to stop a round four. One row per case: every round-2 leak payload, every hex
/// key length/prefix variant, every mnemonic casing/separator/length variant, every extended-key
/// prefix, and every legitimate value that must survive untouched (round-1's false-positive
/// sentence included). Real BIP-39 wordlist words only; a repeated-word run is a valid input for
/// this detector (it checks wordlist membership + run length, never a checksum).
/// </summary>
public sealed class WalletSecretShapeCoverageTests
{
    public static IEnumerable<object[]> Cases()
    {
        // ---- round-2 leak payloads (must be CAUGHT) ------------------------------------------
        yield return Row("round2: raw private-key hex in 'address'", RawKeyHex64, true);
        yield return Row("round2: raw private-key hex in 'version'", RawKeyHex64, true);
        yield return Row("round2: xprv sitting under a property named 'xpub'", XprvLiteral, true);
        yield return Row("round2: 12-word mnemonic used as 'id'", Mnemonic(12), true);

        // ---- hex private-key length/prefix variants (Blocking 2) ----------------------------
        yield return Row("hex: 0x-prefixed 64-char key", "0x" + RawKeyHex64, true);
        yield return Row("hex: bare 62-char key", new string('a', 62), true);
        yield return Row("hex: bare 64-char key", RawKeyHex64, true);
        yield return Row("hex: bare 65-char key", new string('a', 65), true);
        yield return Row("hex: bare 66-char key (33-byte compressed)", new string('a', 66), true);
        yield return Row("hex: bare 128-char key (ed25519 keypair)", new string('a', 128), true);
        yield return Row("hex: 0x-prefixed 66-char key", "0x" + new string('b', 66), true);

        // ---- mnemonic casing/separator/length variants (Blocking 1 + 3) ---------------------
        yield return Row("mnemonic: lowercase, space-separated, 12 words", Mnemonic(12), true);
        yield return Row("mnemonic: Capitalised first word only", Capitalize(Mnemonic(12), firstOnly: true), true);
        yield return Row("mnemonic: TitleCase every word", Capitalize(Mnemonic(12), firstOnly: false), true);
        yield return Row("mnemonic: hyphen-separated", Mnemonic(12).Replace(' ', '-'), true);
        yield return Row("mnemonic: comma-separated", string.Join(",", Mnemonic(12).Split(' ')), true);
        yield return Row("mnemonic: newline-separated", string.Join("\n", Mnemonic(12).Split(' ')), true);
        yield return Row("mnemonic: 12 words", Mnemonic(12), true);
        yield return Row("mnemonic: 15 words", Mnemonic(15), true);
        yield return Row("mnemonic: 18 words", Mnemonic(18), true);
        yield return Row("mnemonic: 21 words", Mnemonic(21), true);
        yield return Row("mnemonic: 24 words", Mnemonic(24), true);

        // ---- extended private-key prefixes (Blocking 3 + T6) --------------------------------
        yield return Row("extended key: xprv", "xprv9s21ZrQH143K3QTDL9Hpu8mBWWkwx4NGaJnXfR6oSCLzagbeeQIntShNQ3tYnkfe0", true);
        yield return Row("extended key: yprv", "yprv9s21ZrQH143K3QTDL9Hpu8mBWWkwx4NGaJnXfR6oSCLzagbeeQIntShNQ3tYnkfe0", true);
        yield return Row("extended key: zprv", "zprv9s21ZrQH143K3QTDL9Hpu8mBWWkwx4NGaJnXfR6oSCLzagbeeQIntShNQ3tYnkfe0", true);
        yield return Row("extended key: tprv", "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCV", true);
        yield return Row("extended key: uprv (BIP-49 testnet)", "uprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCV", true);
        yield return Row("extended key: vprv (BIP-84 testnet)", "vprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCV", true);

        // ---- legitimate values that must NEVER be redacted -----------------------------------
        yield return Row("legit: xpub", "xpub6jftahH18ngZxsyJjodwXJZWJUYaHtd35ycqRVzZzRhcHfnq", false);
        yield return Row("legit: ypub", "ypub6XmDVQg5xUyKZH8VZQ4Q9K7z2QGm3v8Y5cQm2p6y1", false);
        yield return Row("legit: zpub", "zpub6nSMEfKcTgUqfsCPPTf1dCS3JmDuHTMLNoLDvhpuVW3wcKSnEEgTiZnAaVCLfLTfLcBEzPZs2CqPS8bJdCUX9k2", false);
        yield return Row("legit: 40-hex 0x… ETH address", "0x5aae5f2f1a0b0e4b2c0d4f6a8b9c1d3e5f7a9b1c", false);
        yield return Row("legit: uuid", "3198bc9c-6672-5ab3-d995-4942343ae5b6", false);
        yield return Row("legit: kdf name 'scrypt'", "scrypt", false);
        yield return Row("legit: cipher name 'aes-128-ctr'", "aes-128-ctr", false);
        yield return Row("legit: kdf algorithm 'PBKDF2'", "PBKDF2", false);
        yield return Row("legit: account label 'Account 1'", "Account 1", false);
        yield return Row("legit: base58 BTC address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", false);
        // Blocking 1's exact false-positive sentence, plus two more prose shapes at different lengths.
        yield return Row("legit: free-text prose label, 9 words", "payment for the new car from john smith today", false);
        yield return Row("legit: free-text prose label, 8 words", "the quick brown fox jumps over a fence", false);
        yield return Row("legit: free-text prose label, 20 words",
            "this is a long free text note about the suspect and their financial activity over several months", false);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void LooksLikeSecret_matches_the_coverage_matrix(string label, string value, bool expectSecret)
    {
        var actual = JsonHelpers.LooksLikeSecret(value, out var shapeClass);
        Assert.True(actual == expectSecret,
            $"[{label}] expected LooksLikeSecret={expectSecret} for '{value}', got {actual} (shape='{shapeClass}')");
    }

    private const string RawKeyHex64 = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    private const string XprvLiteral = "xprv9s21ZrQH143K3QTDL9Hpu8mBWWkwx4NGaJnXfR6oSCLzagbeeQIntShNQ3tYnkfe0";

    // Wordlist membership, not checksum validity, is what the detector checks — any real BIP-39
    // words at the target length exercise the same code path a genuine mnemonic would.
    private static string Mnemonic(int words) =>
        string.Join(" ", Enumerable.Repeat("abandon", words - 1).Append("about"));

    private static string Capitalize(string phrase, bool firstOnly)
    {
        var words = phrase.Split(' ');
        for (var i = 0; i < words.Length; i++)
        {
            if (firstOnly && i > 0)
                break;
            words[i] = char.ToUpperInvariant(words[i][0]) + words[i][1..];
        }
        return string.Join(" ", words);
    }

    private static object[] Row(string label, string value, bool expectSecret) => new object[] { label, value, expectSecret };
}
