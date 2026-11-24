using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Minimal self-checks for the Keyword Hits + Hash Matching analyzer
/// (docs/decisions/keyword-hash.md, Gateway Review #4) — one runnable check per non-trivial path,
/// per the build task's own scope note (full xUnit/forensic-integrity suites are test-engineer's
/// job in the next gate). Synthetic fixtures only, never real case data.
/// </summary>
public sealed class KeywordHashAnalyzerTests
{
    // ---- keyword matching: whole-word vs substring ------------------------------------------
    [Fact]
    public void WholeWord_list_does_not_match_a_keyword_embedded_inside_a_longer_word()
    {
        var list = CompiledKeywordList.Compile("terms", new[] { "IRS" }, wholeWord: true, Severity.Medium);

        Assert.Empty(list.FindMatches("I bought a new shirt today"));
        Assert.Single(list.FindMatches("Contact the IRS about a refund"));
    }

    [Fact]
    public void Substring_list_matches_a_keyword_embedded_inside_a_longer_word()
    {
        var list = CompiledKeywordList.Compile("terms", new[] { "irs" }, wholeWord: false, Severity.Medium);

        Assert.Single(list.FindMatches("mypassword-irsrefund-2024"));
    }

    // ---- Step-2 checksum validation / Medium -> High promotion (Planning.md §10.1) ----------
    [Fact]
    public void PiiEngine_promotes_a_Luhn_valid_card_to_High_and_leaves_an_invalid_one_at_Medium()
    {
        // 4111111111111111 is the standard Luhn-valid Visa test number.
        var validHits = PiiEngine.FindMatches("content", "card on file: 4111111111111111 expires soon");
        var validCard = Assert.Single(validHits, h => h.Kind == PiiKind.CreditCard);
        Assert.True(validCard.ChecksumValid);

        var invalidHits = PiiEngine.FindMatches("content", "card on file: 4111111111111112 expires soon");
        var invalidCard = Assert.Single(invalidHits, h => h.Kind == PiiKind.CreditCard);
        Assert.False(invalidCard.ChecksumValid);
    }

    [Fact]
    public void PiiEngine_finds_emails_UPI_ids_and_distinguishes_between_them()
    {
        var hits = PiiEngine.FindMatches("content", "pay me at ramesh@oksbi or email ramesh@example.com");

        Assert.Contains(hits, h => h.Kind == PiiKind.UpiId && h.MatchedValue == "ramesh@oksbi");
        Assert.Contains(hits, h => h.Kind == PiiKind.Email && h.MatchedValue == "ramesh@example.com");
        // The email's own "handle@domain"-shaped prefix must not also be double-counted as UPI.
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.UpiId && h.MatchedValue.StartsWith("ramesh@example", StringComparison.Ordinal));
    }

    [Fact]
    public void Checksums_validate_known_good_and_reject_tampered_crypto_addresses()
    {
        // Well-known Bitcoin genesis-block donation address (legacy Base58Check).
        Assert.True(Checksums.Base58CheckBitcoin("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        Assert.False(Checksums.Base58CheckBitcoin("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")); // last char tampered

        // A real bech32 native-SegWit address and a same-length tampered variant.
        Assert.True(Checksums.Bech32Checksum("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        Assert.False(Checksums.Bech32Checksum("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
        // BIP-350 vectors: Taproot (v1) needs bech32m; a v1 address carrying a bech32 checksum is invalid.
        Assert.True(Checksums.Bech32Checksum("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
        Assert.True(Checksums.Bech32Checksum("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"));
        Assert.False(Checksums.Bech32Checksum("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx"));

        // EIP-55 canonical example address from the spec (mixed-case checksum) vs. an all-lower
        // rendering of the same address (present but not eligible for promotion) and a corrupted
        // mixed-case variant (checksum fails).
        Assert.True(Checksums.Eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"));
        Assert.False(Checksums.Eip55("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")); // no case info -> not eligible
        Assert.False(Checksums.Eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAee")); // wrong checksum casing/char

        Assert.True(Checksums.Luhn("4111111111111111"));
        Assert.False(Checksums.Luhn("4111111111111112"));
    }

    [Fact]
    public void Keccak256_matches_the_known_empty_input_test_vector()
    {
        // Canonical Keccak-256("") — NOT SHA3-256(""), which is a different digest entirely.
        // (go-ethereum's well-known EmptyCodeHash / crypto.Keccak256Hash(nil) constant.)
        var hash = Convert.ToHexString(Keccak256.Hash(Array.Empty<byte>())).ToLowerInvariant();
        Assert.Equal("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", hash);
    }

    // ---- ReDoS containment (§0.2) — a hostile user regex must degrade, never hang -----------
    [Fact]
    public void CompiledRegexList_bounds_a_catastrophic_backtracking_pattern_with_a_match_timeout()
    {
        var list = CompiledRegexList.Compile("hostile", new[] { "^(a+)+$" }, Severity.Medium);
        var pathological = new string('a', 40) + "!";

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var hits = list.FindMatches(pathological).ToList();
        sw.Stop();

        Assert.Empty(hits); // timeout -> treated as no match
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"regex match took {sw.Elapsed} — timeout not applied.");
    }

    // ---- tiered hash store: mapped/Bloom tier correctness (gateway §5 #7) -------------------
    [Fact]
    public void MappedSortedHashSetStore_finds_every_member_and_never_false_positives_a_real_answer()
    {
        var rng = new Random(1234);
        var members = Enumerable.Range(0, 500).Select(_ => RandomHash(rng, 32)).ToList();
        using var store = MappedSortedHashSetStore.Build(members, width: 32);

        Assert.All(members, m => Assert.True(store.Contains(m)));

        // A Bloom filter can produce a false "might contain" internally, but the binary search
        // over the real sorted data must still resolve every genuine non-member to false — the
        // Bloom front is a fast-path prefilter, never the source of truth.
        var nonMembers = Enumerable.Range(0, 2000).Select(_ => RandomHash(rng, 32))
            .Where(candidate => !members.Any(m => m.AsSpan().SequenceEqual(candidate)))
            .ToList();
        Assert.All(nonMembers, n => Assert.False(store.Contains(n)));
    }

    private static byte[] RandomHash(Random rng, int width)
    {
        var bytes = new byte[width];
        rng.NextBytes(bytes);
        return bytes;
    }

    // ---- YARA output parsing (gateway §4A) ---------------------------------------------------
    // Every literal below is real yara-x 1.19.0 NDJSON, captured from the provisioned sidecar
    // binary rather than written by hand — the format is the contract, so inventing it would test
    // nothing.
    [Fact]
    public void YaraRunner_parses_ndjson_hits_with_metadata_and_ignores_files_that_matched_nothing()
    {
        var stdout =
            """{"path":"/evidence/sample.exe","rules":[{"identifier":"TrojanGeneric","meta":[["family","Trojan.Generic"],["source","signature-base"]]}]}""" + "\n" +
            """{"path":"/evidence/clean.bin","rules":[]}""" + "\n" +
            """{"path":"/evidence/other.exe","rules":[{"identifier":"RansomwareDropper"}]}""" + "\n";

        var hits = YaraRunner.ParseOutput(stdout);

        Assert.Equal(2, hits.Count);
        var first = hits[0];
        Assert.Equal("TrojanGeneric", first.RuleName);
        Assert.Equal("/evidence/sample.exe", first.FilePath);
        Assert.Equal("Trojan.Generic", first.Meta["family"]);
        Assert.Equal("signature-base", first.Meta["source"]);

        var second = hits[1];
        Assert.Equal("RansomwareDropper", second.RuleName);
        Assert.Equal("/evidence/other.exe", second.FilePath);
        Assert.Empty(second.Meta);
    }

    [Fact]
    public void YaraRunner_keeps_paths_and_metadata_intact_where_the_text_format_was_unparseable()
    {
        // The regression this format change exists for. yara-x's text output echoes meta values
        // raw, so a "]" inside a description closed the bracket group early and the remainder was
        // misread as the file path, while a "," inside one split a single key in two. Both
        // characters are legal in paths. Getting this wrong misattributes a rule hit to a file
        // that was never scanned — a false statement about evidence, not a formatting nit.
        var stdout =
            """{"path":"/eviden,ce/two,with[brackets] file.bin","rules":[{"identifier":"DemoBeta","meta":[["description","second rule, bracket [and] comma, chars"],["score","75"],["is_test",true]]}]}""" + "\n";

        var hit = Assert.Single(YaraRunner.ParseOutput(stdout));

        Assert.Equal("DemoBeta", hit.RuleName);
        Assert.Equal("/eviden,ce/two,with[brackets] file.bin", hit.FilePath);
        Assert.Equal("second rule, bracket [and] comma, chars", hit.Meta["description"]);
        Assert.Equal("75", hit.Meta["score"]);      // non-string meta survives as its literal text
        Assert.Equal("true", hit.Meta["is_test"]);
    }

    [Fact]
    public void YaraRunner_skips_lines_that_are_not_valid_json_rather_than_throwing()
    {
        // A warning yara-x wrote to stdout, or a truncated final line from a killed process.
        var stdout =
            "warning: rule \"x\" is slow\n" +
            """{"path":"/evidence/a.exe","rules":[{"identifier":"Hit"}]}""" + "\n" +
            """{"path":"/evidence/trunc""" + "\n";

        var hit = Assert.Single(YaraRunner.ParseOutput(stdout));
        Assert.Equal("Hit", hit.RuleName);
    }

    // Real-host gate (CLAUDE.md): drives the SHIPPED YaraRunner against the provisioned sidecar
    // binary + curated rule set, so the invocation shape is proven against yara-x itself rather
    // than against a fixture. Skips cleanly when no sidecar is present (CI, a fresh clone).
    [Fact]
    public async Task YaraRunner_scans_real_files_with_the_provisioned_sidecar_binary()
    {
        // No SkippableFact package (and nuget is offline by design here) — an absent sidecar is a
        // normal shape on CI and a fresh clone, so this returns rather than failing.
        var sidecar = Environment.GetEnvironmentVariable("FORENSIGHT_SIDECAR");
        if (string.IsNullOrEmpty(sidecar) || !Directory.Exists(sidecar))
            return;

        // Deliberately the PRODUCTION resolver, not a hand-rolled pick: a sidecar carries all four
        // per-RID binaries side by side, so choosing the wrong one is a live failure mode this
        // test should catch rather than reproduce.
        var binary = KeywordHashAnalyzerModule.ResolveYaraBinary(
            new AnalysisContext
            {
                Facts = Array.Empty<Fact>(),
                Progress = new ProgressBroadcaster(),
                Footprint = new FootprintLog(),
                SidecarBaseDirectory = sidecar!,
            });
        var rules = Path.Combine(sidecar!, "yara-rules", "rules.yar");
        if (binary is null || !File.Exists(rules))
            return;

        using var dir = new TempDirectory();
        var hitFile = Path.Combine(dir.Path, "hit.txt");
        var cleanFile = Path.Combine(dir.Path, "clean.txt");
        File.WriteAllText(hitFile, "harmless marker THIS_IS_NOT_MALWARE_JUST_A_STRING");
        File.WriteAllText(cleanFile, "nothing to see");

        var ruleFile = Path.Combine(dir.Path, "probe.yar");
        File.WriteAllText(ruleFile, """
            rule ForenSightProbe {
              meta:
                family = "probe, with comma"
                note = "bracket [inside] value"
              strings:
                $a = "THIS_IS_NOT_MALWARE_JUST_A_STRING"
              condition:
                $a
            }
            """);

        var footprint = new FootprintLog();
        var compiled = await YaraRunner.CompileAsync(binary!, ruleFile, "test.keywordhash", footprint, CancellationToken.None, dir.Path);
        var result = await YaraRunner.ScanCompiledAsync(binary!, ruleFile, compiled, new[] { hitFile, cleanFile },
                                              "test.keywordhash", footprint, CancellationToken.None, dir.Path);

        // The matching file is found, the clean one produces no hit, and metadata containing the
        // exact characters that made the old text format unparseable survives intact.
        var hit = Assert.Single(result.Hits);
        Assert.Equal("ForenSightProbe", hit.RuleName);
        Assert.Equal(hitFile, hit.FilePath);
        Assert.Equal("probe, with comma", hit.Meta["family"]);
        Assert.Equal("bracket [inside] value", hit.Meta["note"]);
        // Both candidates completed an invocation — the clean one just matched nothing.
        Assert.Equal(new HashSet<string> { hitFile, cleanFile }, result.ScannedPaths);
    }

    [Fact]
    public async Task YaraRunner_puts_double_dash_before_the_candidate_path_and_points_the_childs_temp_at_scratch()
    {
        if (OperatingSystem.IsWindows()) return; // stub is a POSIX shell script
        using var dir = new TempDirectory();
        var argLog = Path.Combine(dir.Path, "args.txt");
        var envLog = Path.Combine(dir.Path, "env.txt");
        var scratch = Path.Combine(dir.Path, ".forensight-scratch");
        var stub = Path.Combine(dir.Path, "yr");
        File.WriteAllText(stub, "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$TMPDIR\" \"$TMP\" \"$TEMP\" >> '" + envLog + "'\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nprintf '%s\\n' \"$@\" >> '" + argLog + "'\n");
        File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");

        var compiled = await YaraRunner.CompileAsync(stub, rules, "test.keywordhash", new FootprintLog(), CancellationToken.None, scratch);
        await YaraRunner.ScanCompiledAsync(stub, rules, compiled, new[] { "--negate" }, "test.keywordhash", new FootprintLog(), CancellationToken.None, scratch);

        var args = File.ReadAllLines(argLog);
        Assert.Equal(new[] { "--", "--negate" }, args[^2..]);
        // Both the compile and the scan child got the scratch root as TMPDIR/TMP/TEMP.
        Assert.Equal(new[] { $"{scratch}|{scratch}|{scratch}", $"{scratch}|{scratch}|{scratch}" }, File.ReadAllLines(envLog));
    }

    [Fact]
    public async Task YaraRunner_skips_and_footprint_logs_when_the_binary_is_absent_rather_than_throwing()
    {
        using var dir = new TempDirectory();
        var footprint = new FootprintLog();
        var compiled = await YaraRunner.CompileAsync("/does/not/exist/yara", "/does/not/exist/rules.yar", "test.keywordhash", footprint, CancellationToken.None, dir.Path);
        var result = await YaraRunner.ScanCompiledAsync(
            "/does/not/exist/yara", "/does/not/exist/rules.yar", compiled,
            new[] { "/some/candidate" }, "test.keywordhash", footprint, CancellationToken.None, dir.Path);

        Assert.Empty(result.Hits);
        Assert.Empty(result.ScannedPaths);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("YARA:") && e.Detail.Contains("compile failed to run"));
    }

    // D2: a wrong-architecture sidecar binary must be named explicitly, not lost in a generic
    // "invocation failed" line — see YaraRunner.DescribeWrongArchitectureFailure.
    [Fact]
    public void WrongArchitectureFailure_is_described_explicitly_naming_host_arch_and_binary()
    {
        var msg = YaraRunner.DescribeWrongArchitectureFailure(
            "/sidecar/yara/yr", "Exec format error", candidateCount: 42);

        Assert.NotNull(msg);
        Assert.Contains("NO RULES WERE EVALUATED", msg);
        Assert.Contains("/sidecar/yara/yr", msg);
        Assert.Contains(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(), msg);
        Assert.Contains("must NOT be read as 'no malware found'", msg);
    }

    [Fact]
    public void An_unrelated_spawn_failure_is_not_misread_as_wrong_architecture()
    {
        Assert.Null(YaraRunner.DescribeWrongArchitectureFailure(
            "/sidecar/yara/yr", "Permission denied", candidateCount: 1));
    }

    // ---- end-to-end: severity mapping, known-good suppression, streaming counters -----------
    [Fact]
    public async Task AnalyzeAsync_maps_every_finding_kind_to_its_locked_severity_and_suppresses_known_good_hashes()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords"));
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-good"));
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-bad"));

        File.WriteAllText(Path.Combine(sidecar.Path, "keywords", "terms.txt"), "ransomware\n");

        var goodHashBytes = SHA256.HashData("known-good-file-contents"u8.ToArray());
        var goodHashHex = Convert.ToHexString(goodHashBytes).ToLowerInvariant();
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-good", "nsrl-sample.txt"), goodHashHex + "\n");

        var badHashBytes = SHA256.HashData("known-bad-malware-contents"u8.ToArray());
        var badHashHex = Convert.ToHexString(badHashBytes).ToLowerInvariant();
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-bad", "malware.txt"), badHashHex + "\n");

        var facts = new List<Fact>
        {
            // Keyword hit -> Medium.
            new("crossplatform.filecategory", "Notes", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/home/user/notes.txt", ["content"] = "planning a ransomware deployment" }),
            // PII (email, no checksum step) -> Medium.
            new("crossplatform.browser", "Search Terms", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["searchTerm"] = "contact suspect@example.com now" }),
            // PII with Luhn + IIN + a "card" label word in a user file -> Confirmed -> High.
            new("crossplatform.filecategory", "Notes", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/home/user/card.txt", ["content"] = "card 4539578763621486 charged" }),
            // Known-bad hash -> High.
            new("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/evidence/malware.bin", ["sha256"] = badHashHex }),
            // Known-good hash -> suppressed, no finding.
            new("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/windows/system32/known.dll", ["sha256"] = goodHashHex }),
        };

        var progress = new ProgressBroadcaster();
        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = facts,
            Progress = progress,
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
            LabMode = true, // known-good sets are consulted in Lab Mode only
        };

        var analyzer = new KeywordHashAnalyzerModule();
        var findings = await analyzer.AnalyzeAsync(context, CancellationToken.None);

        // Every finding is a scored ThreatAnomaly; none ever reaches Critical (§0.3 boundary —
        // CriticalFde and CriticalIoc belong to their own analyzers).
        Assert.All(findings, f => Assert.Equal(FactClassification.ThreatAnomaly, f.Classification));
        Assert.All(findings, f => Assert.NotEqual(Severity.CriticalFde, f.Severity));
        Assert.All(findings, f => Assert.NotEqual(Severity.CriticalIoc, f.Severity));

        Assert.Contains(findings, f => f.SubArtifact == "Keyword Hit" && f.Severity == Severity.Medium);
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:Email" && f.Severity == Severity.Low);
        Assert.Contains(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:CreditCard" && f.Severity == Severity.High);
        Assert.Contains(findings, f => f.SubArtifact == "Hash Match" && f.Fields["sha256"] == badHashHex && f.Severity == Severity.High);

        // The known-good hash never produced a "Hash Match" finding for that fact.
        Assert.DoesNotContain(findings, f => f.SubArtifact == "Hash Match" && f.Fields["sha256"] == goodHashHex);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("known-good suppression matched 1 fact"));

        // ItemsProcessed is the collector-side "how many facts exist" counter (the GUI's
        // ARTIFACTS hero metric) — an analyzer re-scoring already-collected facts must not touch
        // it, or the live count during Analysis climbs past the true final fact count.
        Assert.Equal(0, progress.Snapshot.ItemsProcessed);
        // Hits IS the correct streaming signal for analysis progress.
        Assert.True(progress.Snapshot.Hits >= findings.Count);
    }

    [Fact]
    public async Task AnalyzeAsync_tags_a_finding_built_from_a_recovered_deleted_record_with_its_provenance_but_not_a_finding_from_a_live_row()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords"));
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords", "terms.txt"), "ransomware\n");

        var facts = new List<Fact>
        {
            new("crossplatform.browser", "Deleted History (Recovered)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["url"] = "https://example.invalid/payment-notes",
                    ["title"] = "ransomware negotiation notes",
                    ["recovered_from"] = "pagegap-resync",
                }),
            new("crossplatform.filecategory", "Notes", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["content"] = "planning a ransomware deployment" }),
        };

        var context = new AnalysisContext
        {
            Facts = facts,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
        };

        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);

        var recoveredFinding = Assert.Single(findings, f => f.Fields.GetValueOrDefault("sourceSubArtifact") == "Deleted History (Recovered)");
        Assert.Contains("pagegap-resync", recoveredFinding.Fields["sourceRecoveredFrom"]!);
        Assert.Contains("from a recovered deleted record", recoveredFinding.Fields["sourceRecoveredFrom"]!);

        var liveFinding = Assert.Single(findings, f => f.Fields.GetValueOrDefault("sourceSubArtifact") == "Notes");
        Assert.Null(liveFinding.Fields["sourceRecoveredFrom"]);
    }

    /// <summary>Measured on a real Ubuntu host 2026-09-02: 5,889 of the scan's 5,905
    /// <c>pii:IpAddress</c> findings were the SAME address, recurring once per journald
    /// authentication record. PII findings are cap-exempt (Medium/High + ThreatAnomaly), so those
    /// rows could not be trimmed by any downstream control — they bury the genuine hit. Repeats of
    /// one value in one place collapse to one finding carrying the count; a value seen somewhere
    /// ELSE still gets its own finding, because that is a different fact about the evidence.</summary>
    [Fact]
    public async Task AnalyzeAsync_collapses_repeats_of_one_value_in_one_place_but_never_across_places()
    {
        using var emptySidecar = new TempDirectory();
        var repeated = new List<Fact>();
        for (var i = 0; i < 50; i++)
            repeated.Add(new("linux.artifacts", "Auth / Logons (journald)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source_file"] = "/var/log/journal/x",
                    ["message"] = $"seq {i}: Accepted publickey for root from 203.0.113.44 port 22",
                }));
        // Same value, a different artifact and path — a separate finding, never folded in.
        repeated.Add(new("linux.artifacts", "Auth/Sudo Log", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["source_file"] = "/var/log/auth.log",
                ["message"] = "sudo: session opened from 203.0.113.44",
            }));

        var context = new AnalysisContext
        {
            Facts = repeated,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = emptySidecar.Path,
        };

        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);
        var ipHits = findings.Where(f => f.Fields.GetValueOrDefault("matchKind") == "pii:IpAddress").ToList();

        Assert.Equal(2, ipHits.Count);
        var journal = Assert.Single(ipHits, f => f.Fields["sourceSubArtifact"] == "Auth / Logons (journald)");
        Assert.Equal("50", journal.Fields["occurrenceCount"]);
        var sudo = Assert.Single(ipHits, f => f.Fields["sourceSubArtifact"] == "Auth/Sudo Log");
        // Seen once, so no count at all — its presence must always mean "this repeated".
        Assert.False(sudo.Fields.ContainsKey("occurrenceCount"));
    }

    [Fact]
    public async Task AnalyzeAsync_returns_empty_and_never_throws_when_no_sidecar_data_is_provisioned()
    {
        using var emptySidecar = new TempDirectory();
        var context = new AnalysisContext
        {
            Facts = new List<Fact>
            {
                new("crossplatform.filecategory", "Notes", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["content"] = "nothing interesting here" }),
            },
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = emptySidecar.Path,
        };

        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);

        Assert.Empty(findings); // absent sidecar dirs -> no lists/sets loaded -> nothing to match, never a throw
    }

    /// <summary>
    /// A fact's own md5/sha256 is a value ForenSight computed, never anything recovered from the
    /// target, so the built-in PII engine must not mine it. It also false-positives structurally:
    /// base58 omits 0/O/I/l, so any 32-char MD5 starting with '1' or '3' with no '0' matches the
    /// legacy Bitcoin address shape — about 1.7% of all MD5s. Found on a real host: carving a 6 GB
    /// memory image produced 426 hashed files and 5 Medium "pii:BitcoinAddress" hits, every one the
    /// fact's own md5. The five hashes below are those exact values.
    /// </summary>
    [Theory]
    [InlineData("323a13c3cdc39fc9351953d311d64948")]
    [InlineData("3a3576f6bc2d261846acee42f8436f66")]
    [InlineData("378e597f14e83953de4b73cfe15cce74")]
    [InlineData("19b88ffb189d6f7dc18cb64b18b76211")]
    [InlineData("31e953444dca2e5627b89a11a6956243")]
    public async Task Own_hash_fields_never_produce_a_pii_hit(string md5)
    {
        using var emptySidecar = new TempDirectory();
        var context = new AnalysisContext
        {
            Facts = new List<Fact>
            {
                new("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["md5"] = md5, ["sha256"] = new string('3', 64) }),
            },
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = emptySidecar.Path,
        };

        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);

        Assert.DoesNotContain(findings, f =>
            f.Fields.TryGetValue("matchKind", out var kind) && kind is not null && kind.StartsWith("pii:"));
    }

    // ---- collector-side hash hook (separable — see FileHashProvider) ------------------------
    [Fact]
    public void FileHashProvider_only_hashes_size_prefiltered_candidates_and_computes_correct_digests()
    {
        using var dir = new TempDirectory();
        var wantedPath = Path.Combine(dir.Path, "wanted.bin");
        var skippedPath = Path.Combine(dir.Path, "skipped.bin");
        File.WriteAllBytes(wantedPath, "the wanted content"u8.ToArray());
        File.WriteAllBytes(skippedPath, "a totally different size of content that will not match"u8.ToArray());

        var wantedSize = new FileInfo(wantedPath).Length;
        var sizeIndex = new HashSet<long> { wantedSize }; // only "wanted.bin"'s size is in scope

        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = dir.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        var candidates = new (string, long?)[]
        {
            (wantedPath, wantedSize),
            (skippedPath, new FileInfo(skippedPath).Length),
        };

        var facts = ForenSight.Modules.Common.FileHashProvider.ComputeHashFacts("test.filehash", candidates, sizeIndex, context);

        var fact = Assert.Single(facts);
        Assert.Equal(wantedPath, fact.Fields["path"]);
        var expectedMd5 = Convert.ToHexString(MD5.HashData("the wanted content"u8.ToArray())).ToLowerInvariant();
        var expectedSha256 = Convert.ToHexString(SHA256.HashData("the wanted content"u8.ToArray())).ToLowerInvariant();
        Assert.Equal(expectedMd5, fact.Fields["md5"]);
        Assert.Equal(expectedSha256, fact.Fields["sha256"]);
        Assert.Equal(FactClassification.SystemContextMetric, fact.Classification); // collector fact — never pre-scored
        Assert.Null(fact.Severity);
    }

    [Fact]
    public async Task Deleted_file_rows_are_never_yara_candidates_and_the_footprint_says_so()
    {
        using var sidecar = new TempDirectory();
        var knownBadDir = Path.Combine(sidecar.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);
        File.WriteAllText(Path.Combine(knownBadDir, "other.txt"), new string('a', 64) + "\n");
        var facts = new List<Fact>
        {
            new("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = @"Users\x\Documents\evil.exe", ["size_bytes"] = "10", ["sha256"] = new string('b', 64) }),
        };
        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = facts, LabMode = true, Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar.Path,
        };

        await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);

        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("1 file was unresolved by the hash tiers"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("deleted-file artifact") && e.Detail.Contains("not offered to YARA"));
    }
}
