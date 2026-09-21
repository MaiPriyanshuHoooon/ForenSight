using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// M-FINDING-4, measured on the real macOS whole-disk sweep (M0-R, 2026-09-22).
///
/// The Solana pattern used "decodes to exactly 32 bytes" as its checksum, and that is a LENGTH test
/// restated in other units, not a validator: 43 × log(58)/log(256) ≈ 31.5, so <b>95.06% of RANDOM
/// 43-character base58 strings pass it</b>. Wired into the promotion slot, it promoted <b>all 314
/// Solana-kind hits on the real sweep to High</b>, most of them Google 'ved=' and OAuth URL
/// fragments read out of document text.
///
/// The real property is that a Solana address IS a compressed ed25519 public key, so its 32 bytes
/// must decompress to a point on the curve. Measured: 314 → 229, with the last 5 taken by the
/// URL-context guard. <b>224 survive, 55 distinct, all genuine.</b> Net 90 removed; High-severity
/// PII 2,584 → 2,494. Bitcoin/Ethereum/Tron are untouched — they carry real checksums and only
/// share the 'CRYPTO' report label.
///
/// Both halves are asserted here, and the KEEP half is the important one: a genuine Solana address
/// stays a finding, at High, because it is a crypto address and Solana lacking a checksum must not
/// cost it the severity every other chain gets.
/// </summary>
public sealed class PiiSolanaCurveTests
{
    // Verbatim from the M0-R sweep — Google 'ved=' and OAuth consent parameters, in the URL text
    // they were actually found in. All 14 URL-context hits on the real sweep were junk; the context
    // guard is what removes them, and on the measured data it does so perfectly.
    [Theory]
    [InlineData("2ahUKEwipvfP16tT3AhVFaGwGHboRAKEQ9QF6BAgNEAE",
        "maps/vt?pb=x&ved=2ahUKEwipvfP16tT3AhVFaGwGHboRAKEQ9QF6BAgNEAE&usg=AOvVaw0")]
    [InlineData("mYYxrSEMb4Kcs5FeLffMJB5DVHjdWfDut8rif1shesA",
        "https://accounts.google.com/signin/oauth/consent?as=mYYxrSEMb4Kcs5FeLffMJB5DVHjdWfDut8rif1shesA")]
    // These two land ON the curve by chance, so the maths cannot reject them — 5 such rows on the
    // real sweep. Only the context guard catches them.
    [InlineData("ARY3BdwAXgAkAEAmAHAAaABmA6qAQQwLjEyuAEDyAEA",
        "https://www.google.com/search?q=x&ved=ARY3BdwAXgAkAEAmAHAAaABmA6qAQQwLjEyuAEDyAEA&usg=AI4")]
    [InlineData("2ahUKEwjTjcrq2tKPAxUKT2wGHTRKLPMQ1QJ6BAgYEAE",
        "url%3Dhttps%3A%2F%2Fx&ved=2ahUKEwjTjcrq2tKPAxUKT2wGHTRKLPMQ1QJ6BAgYEAE&sa=U")]
    public void A_base58_run_inside_url_text_is_not_reported(string value, string context)
    {
        Assert.Contains(value, context); // the fixture really does embed the match
        Assert.DoesNotContain(PiiEngine.FindMatches("text_content", context),
            h => h.Kind is PiiKind.SolanaAddress);
    }

    // THE REGRESSION THIS COST A ROUND TO LEARN. A Program Derived Address is OFF-curve by
    // construction, and every Wormhole-wrapped token mint is a PDA. Using the curve test to decide
    // ADMISSION deleted 76 real Solana mints on the real sweep. These are real addresses and must
    // be reported — at Medium, because off-curve means their authenticity cannot be proven.
    [Theory]
    [InlineData("A9mUU4qviSctJVPJdBJWkb28deg915LYJKrzQ19ji3FM")]  // Wormhole USDC
    [InlineData("7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs")]  // Wormhole WBTC
    [InlineData("EPeUFDgHRxs9xxEPVaL6kfGQvCon7jmAWKVUHuux1Tpz")]
    public void An_off_curve_solana_mint_is_still_reported_but_stays_medium(string value)
    {
        var hit = Assert.Single(PiiEngine.FindMatches("text_content",
            $"{{ \"contract_address\": \"{value}\" }}"), h => h.Kind is PiiKind.SolanaAddress);
        Assert.False(hit.ChecksumValid); // present, but not promoted — it cannot be proven
    }

    // THE ASSERTION THAT MATTERS. Real, verifiable Solana mainnet addresses — found on the real host
    // in a wallet's token map. A rule that removed the false positives by also losing these would be
    // the wrong fix.
    [Theory]
    [InlineData("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")]  // USDC
    [InlineData("Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB")]  // USDT
    [InlineData("So11111111111111111111111111111111111111112")]   // Wrapped SOL
    [InlineData("JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN")]   // Jupiter
    [InlineData("J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn")]  // Jito Staked SOL
    [InlineData("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")]   // SPL Token Program
    public void A_real_solana_address_is_still_reported(string value)
    {
        Assert.Contains(PiiEngine.FindMatches("text_content", value),
            h => h.Kind is PiiKind.SolanaAddress);
    }

    // The operator's call, 2026-09-22: a real crypto address is High even though Solana carries no
    // checksum. ChecksumValid is what drives the Medium->High promotion, so the curve test occupies
    // that slot deliberately — it is a genuine deterministic property, not a shape match.
    [Fact]
    public void A_real_solana_address_is_promoted_to_high()
    {
        var hit = Assert.Single(PiiEngine.FindMatches("text_content",
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"), h => h.Kind is PiiKind.SolanaAddress);
        Assert.True(hit.ChecksumValid);
    }

    // The premise the old code rested on, stated as an executable fact so it can never quietly come
    // back: the length test does NOT discriminate, and the curve test does.
    [Fact]
    public void The_length_test_admits_what_the_curve_test_rejects()
    {
        const string urlFragment = "2ahUKEwipvfP16tT3AhVFaGwGHboRAKEQ9QF6BAgNEAE";
        Assert.True(Checksums.Base58Is32Bytes(urlFragment));
        Assert.False(Checksums.Ed25519IsOnCurve(urlFragment));
        Assert.True(Checksums.Ed25519IsOnCurve("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
    }

    // M6 REGRESSION, found on the verification sweep and this is the test that would have caught it.
    // The context window is ContextRadius(80)*2 + the match, ~203 chars. A Google search URL's query
    // is far longer, so a match deep inside one sees no "https://" and no "?key=" — and this value is
    // on-curve, so it shipped at HIGH. The FIELD NAME is the deterministic signal: a browser history
    // row's `url` holds a URL and nothing else.
    [Theory]
    [InlineData("url")]
    [InlineData("other_urls")]
    [InlineData("source_url")]
    public void A_match_in_a_url_typed_field_is_not_reported_however_long_the_url(string fieldName)
    {
        // Verbatim from the M6 sweep: the escape, with no URL marker inside the context window.
        var buried = new string('Z', 200) + "-ARY3BdwAXgAkAEAmAHAAaABmA6qAQQwLjEyuAEDyAEA-" + new string('Q', 200);
        Assert.DoesNotContain(PiiEngine.FindMatches(fieldName, buried),
            h => h.Kind is PiiKind.SolanaAddress);
    }

    // The other half: the field-name rule must not swallow a legitimate address that merely sits in
    // free text, which is where a wallet export or a chat message puts one.
    [Fact]
    public void The_field_rule_does_not_suppress_an_address_in_ordinary_text()
    {
        Assert.Contains(PiiEngine.FindMatches("text_content",
            "wallet: EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
            h => h.Kind is PiiKind.SolanaAddress);
    }

    // Bitcoin, Tron and Ethereum have REAL checksums and must be untouched by this change.
    [Fact]
    public void Other_chains_keep_their_own_validators()
    {
        Assert.True(Checksums.Base58CheckBitcoin("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        Assert.True(Checksums.Eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"));
    }
}
