using ForenSight.Modules.Common;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The expanded forensic-artifact entity set (financial/payment, crypto & web3, credentials,
/// network, mobile ecosystem, cloud, and government/KYC/tax identifiers) added to the PII engine.
///
/// Every fixture is SYNTHETIC — the card, Aadhaar, IBAN and key values below are published test
/// vectors or values generated to satisfy the checksum under test, never real case data.
///
/// Each type gets a positive (it is found, and the deterministic validator agrees) and, where the
/// shape is one an ordinary corpus produces by accident, a negative proving the guard holds.
/// </summary>
public sealed class PiiExpandedEntityTests
{
    private static PiiHit Single(string field, string text, PiiKind kind)
    {
        var hits = PiiEngine.FindMatches(field, text);
        var matching = hits.Where(h => h.Kind == kind).ToList();
        Assert.True(matching.Count == 1, $"expected exactly one {kind} hit, got {matching.Count} — all hits: {string.Join(", ", hits.Select(h => $"{h.Kind}:{h.MatchedValue}"))}");
        return matching[0];
    }

    private static void None(string field, string text, PiiKind kind) =>
        Assert.DoesNotContain(PiiEngine.FindMatches(field, text), h => h.Kind == kind);

    // ---- financial & payment identity ----------------------------------------------------------

    [Fact]
    public void Indian_PAN_is_detected_by_its_holder_type_code()
    {
        Assert.Equal("ABCPK1234M", Single("text_content", "PAN: ABCPK1234M issued 2019", PiiKind.IndianPan).MatchedValue);
    }

    [Fact]
    public void A_ten_character_uppercase_token_with_no_valid_holder_type_code_is_not_a_PAN()
    {
        // 4th character 'Z' is not a holder type the Income Tax Department issues.
        None("text_content", "reference ABCZK1234M", PiiKind.IndianPan);
    }

    [Fact]
    public void IFSC_code_is_detected()
    {
        Assert.Equal("HDFC0001234", Single("text_content", "IFSC HDFC0001234 branch Andheri", PiiKind.Ifsc).MatchedValue);
    }

    [Fact]
    public void A_bank_account_number_is_reported_only_when_labelled()
    {
        Assert.Contains("501001234567", Single("text_content", "A/C No: 501001234567", PiiKind.BankAccount).MatchedValue);
        None("text_content", "order 501001234567 shipped", PiiKind.BankAccount);
    }

    [Fact]
    public void A_valid_IBAN_passes_mod97_and_an_altered_one_is_rejected_entirely()
    {
        var hit = Single("text_content", "Beneficiary IBAN GB82WEST12345698765432 at NatWest", PiiKind.Iban);
        Assert.True(hit.ChecksumValid);

        // One digit changed — mod-97 fails, so it is not reported at all (the shape alone is not
        // evidence of anything, unlike a card where OCR misreads are common enough to keep).
        None("text_content", "Beneficiary IBAN GB82WEST12345698765433 at NatWest", PiiKind.Iban);
    }

    [Fact]
    public void SWIFT_BIC_requires_its_label()
    {
        Assert.Contains("DEUTDEFF", Single("text_content", "SWIFT: DEUTDEFF for the wire", PiiKind.SwiftBic).MatchedValue);
        None("text_content", "DEUTDEFF", PiiKind.SwiftBic);
    }

    [Fact]
    public void CVV_requires_its_label()
    {
        Assert.Contains("737", Single("text_content", "cvv 737", PiiKind.Cvv).MatchedValue);
        None("text_content", "quantity 737 units", PiiKind.Cvv);
    }

    [Fact]
    public void Indian_passport_number_is_detected()
    {
        Assert.Equal("M1234567", Single("text_content", "Passport M1234567 expires 2031", PiiKind.Passport).MatchedValue);
    }

    // ---- payment gateways ----------------------------------------------------------------------

    [Theory]
    [InlineData("https://paypal.me/johndoe123")]
    [InlineData("https://rzp.io/l/abcd1234")]
    [InlineData("https://buy.stripe.com/test_5kA1234567")]
    [InlineData("upi://pay?pa=merchant@okhdfcbank&am=500")]
    public void Payment_gateway_links_are_detected(string link)
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", $"pay here {link} thanks")
            .Where(h => h.Kind == PiiKind.PaymentGatewayLink));
    }

    [Theory]
    [InlineData("rzp_live_A1b2C3d4E5f6G7")]
    [InlineData("sk_live_51H8xKlAbCdEfGhIjKlMnOpQr")]
    public void Payment_gateway_api_key_ids_are_detected(string key)
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", $"key = {key}")
            .Where(h => h.Kind == PiiKind.PaymentGatewayKey));
    }

    // ---- crypto & web3 --------------------------------------------------------------------------

    [Fact]
    public void A_Solana_address_decodes_to_thirty_two_bytes_and_a_base58_token_that_does_not_is_rejected()
    {
        // Wrapped SOL mint — a real, public, on-chain address; 32 bytes when base58-decoded.
        var hit = Single("text_content", "mint So11111111111111111111111111111111111111112 balance 4", PiiKind.SolanaAddress);
        Assert.True(hit.ChecksumValid);

        // A 40-character base58-shaped cache key decodes to the wrong length and must not be
        // reported as a wallet — this is the guard that keeps the crypto tab usable.
        None("text_content", "cachekey 3n8sTqPGzYbXvUeLKm2WdRc7hJfA9NpQyZgB4x6M", PiiKind.SolanaAddress);
    }

    [Fact]
    public void A_Tron_address_passes_base58check_and_a_corrupted_one_is_rejected()
    {
        var hit = Single("text_content", "send to TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t now", PiiKind.TronAddress);
        Assert.True(hit.ChecksumValid);
        None("text_content", "send to TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u now", PiiKind.TronAddress);
    }

    [Fact]
    public void A_Monero_address_is_detected_by_prefix_and_length()
    {
        const string xmr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        Assert.Equal(xmr, Single("text_content", $"donate {xmr} thanks", PiiKind.MoneroAddress).MatchedValue);
    }

    [Fact]
    public void A_twelve_word_BIP39_mnemonic_is_detected_and_ordinary_prose_is_not()
    {
        const string mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        var hit = Single("text_content", $"recovery: {mnemonic} -- keep safe", PiiKind.SeedPhrase);
        Assert.Equal(mnemonic, hit.MatchedValue);

        None("text_content", "the quick brown fox jumps over the lazy dog again and again today", PiiKind.SeedPhrase);
        None("text_content", "\u0967. abandon \u0968. ability \u096E. about, a list numbered with Hindi digits", PiiKind.SeedPhrase); // once crashed the whole analysis
        // ordinary repeated words that pass the checksum by chance, seen on a real Mac, and the published all-"abandon" sample
        None("text_content", "West East, West, West, East East, West, East, West South, North, North,", PiiKind.SeedPhrase);
        None("text_content", "false true false true true false true true true false true false true true false", PiiKind.SeedPhrase);
        None("text_content", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", PiiKind.SeedPhrase);
    }

    [Fact]
    public void A_mnemonic_is_still_found_when_ordinary_prose_around_it_extends_the_wordlist_run()
    {
        // Found on a real corpus run: "mirror" is BIP-39 word 1124, so the sentence that followed
        // the phrase pushed the run of wordlist words to 13 and the strict "the run must be exactly
        // 12 words" rule lost the mnemonic entirely. The checksum is what resolves it — it says which
        // twelve of the thirteen are the phrase.
        var hit = Single("text_content",
            "Recovery: legal winner thank year wave sausage worth useful legal winner thank yellow\n\nMirror at x",
            PiiKind.SeedPhrase);
        Assert.Equal("legal winner thank year wave sausage worth useful legal winner thank yellow", hit.MatchedValue);
        Assert.True(hit.ChecksumValid);
    }

    [Fact]
    public void A_long_run_of_wordlist_words_that_checksums_nowhere_is_not_reported()
    {
        // Thirteen wordlist words in a row with no valid mnemonic inside them. Without the checksum
        // there is nothing separating this from prose, and the length rule refuses to guess.
        const string prose = "arrive open window early orbit crack silver ordinary gentle rapid mountain jacket ribbon";
        None("text_content", prose, PiiKind.SeedPhrase);
    }

    // ---- identity & credentials -----------------------------------------------------------------

    [Fact]
    public void A_PEM_private_key_header_is_detected()
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
            .Where(h => h.Kind == PiiKind.PrivateKeyBlock));
    }

    [Fact]
    public void An_AWS_access_key_id_is_detected()
    {
        Assert.Equal("AKIAIOSFODNN7EXAMPLE", Single("text_content", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", PiiKind.CloudAccessKey).MatchedValue);
    }

    [Theory]
    [InlineData("ghp_016C6F7F0123456789ABCDEFabcdef0123456789")]
    [InlineData("AIzaSyD-1234567890abcdefghijklmnopqrstu")]
    [InlineData("xoxb-1234567890-abcdefghij")]
    public void Service_api_keys_are_detected_by_issuer_prefix(string key)
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", $"token: {key}")
            .Where(h => h.Kind == PiiKind.ApiKeySecret));
    }

    [Fact]
    public void Key_files_are_read_and_each_private_key_is_its_own_finding()
    {
        foreach (var p in new[] { "/h/.env", "/h/p/.env.local", "/h/.ssh/id_rsa", "/h/.ssh/work_key", @"C:\Users\a\.ssh\id_ed25519", "/h/k/server.pem", "/h/.aws/credentials", "/h/.kube/config", "/h/a.yml" })
            Assert.Equal("text", ContentExtraction.FormatFor(p));
        foreach (var p in new[] { "/h/.ssh/known_hosts", "/h/.ssh/id_rsa.pub", "/h/tool", "/h/config" })
            Assert.Null(ContentExtraction.FormatFor(p));

        // the prefixed .env form: '_' before the label is a word character
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "OPENAI_API_KEY=k9Xz2LmQ8vR4tYb7WcN1dF5gH3jK6sA0").Where(h => h.Kind == PiiKind.ApiKeySecret));

        string Pem(char c) => "-----BEGIN OPENSSH PRIVATE KEY-----\n" + string.Concat(Enumerable.Range(0, 400).Select(i => (char)(c + i * 7 % 26))) + "\n-----END OPENSSH PRIVATE KEY-----";
        Assert.Equal(ContentClass.Text, ContentSanitizer.Classify(Pem('A'), out _));   // no spaces and high entropy, but a readable key file
        string Body(string t) => KeywordHashAnalyzerModule.KeyBody(PiiEngine.FindMatches("text_content", t).Single(h => h.Kind == PiiKind.PrivateKeyBlock), t);
        Assert.NotEqual(Body(Pem('A')), Body(Pem('a')));

        // the finding carries the whole key, and a long token uncut
        string? Full(string t, PiiKind k) => KeywordHashAnalyzerModule.FullValue(PiiEngine.FindMatches("text_content", t).Single(h => h.Kind == k), t);
        Assert.Equal(Pem('A'), Full("x\n" + Pem('A') + "\ny", PiiKind.PrivateKeyBlock));
        Assert.Null(Full("-----BEGIN RSA PRIVATE KEY-----", PiiKind.PrivateKeyBlock));
        var jwt = $"eyJ{new string('a', 40)}.{new string('b', 400)}.{new string('c', 43)}";
        Assert.Equal(jwt, Full("token " + jwt, PiiKind.Jwt));
    }

    [Fact]
    public void An_api_key_label_alone_without_an_assigned_value_is_not_a_finding()
    {
        None("text_content", "set your api_key in the settings page before continuing", PiiKind.ApiKeySecret);
    }

    [Fact]
    public void A_database_connection_string_with_an_inline_password_is_detected()
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "DATABASE_URL=postgres://admin:hunter2@db.internal:5432/prod")
            .Where(h => h.Kind == PiiKind.DatabaseCredential));
    }

    [Fact]
    public void A_JWT_is_detected()
    {
        const string jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        Assert.Equal(jwt, Single("text_content", $"Authorization: Bearer {jwt}", PiiKind.Jwt).MatchedValue);
    }

    [Fact]
    public void A_US_SSN_is_detected_and_an_unissued_area_block_is_not()
    {
        Assert.Equal("123-45-6789", Single("text_content", "SSN 123-45-6789", PiiKind.UsSsn).MatchedValue);
        None("text_content", "SSN 000-45-6789", PiiKind.UsSsn);
    }

    // ---- communication networks -------------------------------------------------------------------

    [Fact]
    public void An_IPv4_literal_in_document_text_is_detected_but_placeholders_are_not()
    {
        Assert.Equal("192.168.14.77", Single("text_content", "router at 192.168.14.77 admin", PiiKind.IpAddress).MatchedValue);
        None("text_content", "bind 0.0.0.0 to listen", PiiKind.IpAddress);
    }

    [Fact]
    public void A_dotted_quad_that_is_a_software_version_is_not_reported_as_an_IP()
    {
        // Measured on a real content sweep of this repository: 443 of 443 "IP_ADDRESS" findings were
        // version quads out of dependency manifests. Small octets with no network word beside them
        // are a version, not an address.
        None("text_content", "\"System.Text.Json\": \"8.3.1.1\", \"runtime\": \"2.0.0.0\"", PiiKind.IpAddress);
        None("text_content", "upgraded from 1.4.2.13 to 7.0.93.3 last week", PiiKind.IpAddress);
    }

    [Fact]
    public void A_small_octet_private_address_is_still_found_when_a_network_word_sits_beside_it()
    {
        Assert.Equal("10.0.0.5", Single("text_content", "ssh to the server at 10.0.0.5 tonight", PiiKind.IpAddress).MatchedValue);
    }

    [Fact]
    public void A_repository_URL_is_not_reported_as_a_social_media_handle()
    {
        // github.com/<name> is an identity of a sort, but a sweep of one source tree produced 279 of
        // them out of package manifests. A code host is not a social platform for triage purposes.
        None("text_content", "bugs: https://github.com/jridgewell/remapping/issues", PiiKind.SocialHandle);
        // The genuinely personal platforms are untouched.
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "https://twitter.com/doowb")
            .Where(h => h.Kind == PiiKind.SocialHandle));
    }

    [Fact]
    public void A_dictionary_of_wordlist_words_is_not_reported_as_a_seed_phrase()
    {
        // The embedded BIP-39 wordlist file itself, one word per line, produced 21 "seed phrases" on
        // a real sweep: over hundreds of candidate windows a 4-bit checksum passes by chance. Length
        // is the discriminator — a run this long is a word list, not somebody's recovery phrase.
        var wordlist = string.Join("\n", new[]
        {
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
            "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic",
            "acquire", "across", "act", "action", "actor", "actress", "actual", "adapt", "add",
            "addict", "address", "adjust", "admit", "adult", "advance", "advice", "aerobic", "affair",
            "afford", "afraid", "again", "age", "agent", "agree", "ahead", "aim", "air", "airport",
        });
        None("text_content", wordlist, PiiKind.SeedPhrase);
    }

    [Fact]
    public void An_IP_in_a_machine_metadata_field_is_not_reported_as_the_suspects_data()
    {
        // Same rule the phone detector already follows: a network collector's own address fields
        // hold the machine's data, not a person's, and reporting them buries the real hits.
        None("foreign_address", "192.168.14.77", PiiKind.IpAddress);
    }

    [Fact]
    public void A_MAC_address_is_detected_and_the_all_zero_placeholder_is_not()
    {
        Assert.Equal("a4:83:e7:1f:2b:0c", Single("text_content", "device a4:83:e7:1f:2b:0c joined", PiiKind.MacAddress).MatchedValue);
        None("text_content", "hwaddr 00:00:00:00:00:00 unset", PiiKind.MacAddress);
    }

    // ---- digital identity & mobile ecosystem -------------------------------------------------------

    [Fact]
    public void A_social_media_profile_url_is_detected()
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "follow instagram.com/some.user_99 for updates")
            .Where(h => h.Kind == PiiKind.SocialHandle));
    }

    [Fact]
    public void A_Luhn_valid_IMEI_is_detected_and_a_Luhn_invalid_fifteen_digit_run_is_not()
    {
        var hit = Single("text_content", "IMEI 490154203237518 recovered", PiiKind.Imei);
        Assert.True(hit.ChecksumValid);
        None("text_content", "counter 490154203237519 reached", PiiKind.Imei);
    }

    [Fact]
    public void A_SIM_ICCID_is_detected_by_its_telecom_prefix_and_Luhn()
    {
        var hit = Single("text_content", "ICCID 8991101200003204514", PiiKind.SimIccid);
        Assert.True(hit.ChecksumValid);
    }

    [Fact]
    public void A_Telegram_link_is_detected()
    {
        Assert.NotEmpty(PiiEngine.FindMatches("text_content", "join https://t.me/joinchat/AAAAAEabcdefg now")
            .Where(h => h.Kind == PiiKind.TelegramHandle));
    }

    [Fact]
    public void A_Tor_v3_onion_address_is_detected()
    {
        const string onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        Assert.Equal(onion, Single("text_content", $"mirror at {onion} only", PiiKind.OnionAddress).MatchedValue);
    }

    [Fact]
    public void GPS_coordinates_need_real_precision_on_both_halves()
    {
        Assert.Equal("28.613939, 77.209023", Single("text_content", "meet at 28.613939, 77.209023 tonight", PiiKind.GpsCoordinates).MatchedValue);
        // A two-decimal pair is a spreadsheet cell, a price range or a version — not a fix a device
        // recorded.
        None("text_content", "scaled 28.61, 77.20 for the chart", PiiKind.GpsCoordinates);
    }

    // ---- government documents, KYC & tax ------------------------------------------------------------

    [Fact]
    public void A_GSTIN_passes_its_mod36_check_character_and_a_wrong_one_is_still_reported_but_unvalidated()
    {
        var valid = Single("text_content", "GSTIN 27AAPFU0939F1ZV on the invoice", PiiKind.Gstin);
        Assert.True(valid.ChecksumValid);

        // A wrong check character is REPORTED (OCR of a printed invoice misreads characters often
        // enough that dropping it would lose real evidence) but stays unvalidated, so it stays
        // Medium instead of promoting to High.
        var invalid = Single("text_content", "GSTIN 27AAPFU0939F1ZX on the invoice", PiiKind.Gstin);
        Assert.False(invalid.ChecksumValid);
    }

    [Fact]
    public void An_EIN_requires_its_label()
    {
        Assert.Contains("12-3456789", Single("text_content", "EIN: 12-3456789", PiiKind.Ein).MatchedValue);
        None("text_content", "part 12-3456789 in stock", PiiKind.Ein);
    }

    [Fact]
    public void A_VAT_id_requires_its_label()
    {
        Assert.Contains("DE123456789", Single("text_content", "VAT No: DE123456789", PiiKind.VatId).MatchedValue);
        None("text_content", "DE123456789", PiiKind.VatId);
    }

    [Fact]
    public void An_Indian_TIN_requires_its_label()
    {
        Assert.Contains("29070203030", Single("text_content", "TIN 29070203030", PiiKind.Tin).MatchedValue);
    }

    // ---- cross-cutting: the new table must not re-report what the bespoke detectors already found --

    [Fact]
    public void A_Bitcoin_address_is_not_also_reported_as_a_Solana_address()
    {
        var hits = PiiEngine.FindMatches("text_content", "wallet 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 funded");
        Assert.Contains(hits, h => h.Kind == PiiKind.BitcoinAddress);
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.SolanaAddress);
    }

    [Fact]
    public void Every_kind_maps_to_an_explicitly_published_entity_name()
    {
        // The report's entity vocabulary is what an analyst filters and pivots on, so a kind that
        // fell through to the bare enum-name fallback would surface as "SIMICCID" or
        // "PAYMENTGATEWAYLINK" instead of the readable published form. Two acronym kinds legitimately
        // ARE their own uppercase name, and every wallet kind shares Presidio's single "CRYPTO"
        // label by design — those are the only values allowed to look like a fallback.
        var acronymKinds = new[] { PiiKind.Jwt, PiiKind.Imei };
        foreach (var kind in Enum.GetValues<PiiKind>())
        {
            var name = PiiEngine.PresidioEntityName(kind);
            Assert.Matches("^[A-Z][A-Z0-9_]*$", name);
            if (!acronymKinds.Contains(kind))
                Assert.NotEqual(kind.ToString().ToUpperInvariant(), name);
        }
    }

    [Fact]
    public void A_second_phrase_is_still_found_after_a_numbered_phrase_in_the_same_text()
    {
        var text = "wallet backup\n1. legal\n2. winner\n3. thank\n4. year\n5. wave\n6. sausage\n7. worth\n8. useful\n9. legal\n10. winner\n11. thank\n12. yellow\n" +
            "second copy on paper: letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
        var phrases = PiiEngine.FindMatches("text_content", text).Where(h => h.Kind == PiiKind.SeedPhrase).Select(h => h.MatchedValue).ToList();
        Assert.Equal(2, phrases.Count);
        Assert.Contains(phrases, p => p.StartsWith("legal winner", StringComparison.Ordinal));
        Assert.Contains(phrases, p => p.StartsWith("letter advice", StringComparison.Ordinal));
    }
}
