using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>CorrelationVerdict over synthetic facts only (docs/gateways/triage-verdict.md §6, §7, §10); calibration replay lives in TriageVerdictCalibrationTests.</summary>
public sealed class CorrelationVerdictTests
{
    private const string KH = "analyzers.keywordhash";

    // ---- builders ------------------------------------------------------------------------------------------

    private static Fact Benign() => Art("Amcache", ("path", @"C:\Tools\neutral.exe"), ("key_last_write_utc", "2026-10-01T00:00:00Z"));

    private static Fact Yara(string? lens = null, string path = "C:/Users/a/Documents/y.bin", string src = "crossplatform.filecategory", string rule = "r1")
    {
        var f = new List<(string, string)> { ("sourceModuleId", src), ("path", path), ("ruleName", rule) };
        if (lens is not null) f.Add((CorrelationVerdict.YaraLensMeta, lens));
        return Finding("analyzers.yara", "YARA Hit", Severity.High, f.ToArray());
    }

    private static Fact HashHit(string set, string path = "C:/Users/a/Documents/x.jpg", string src = "crossplatform.filecategory") =>
        Finding(KH, "Hash Match", Severity.High, ("sourceModuleId", src), ("listOrSet", set), ("path", path));

    private static Fact Watch(string list, string addr = "1ExampleSyntheticAddr0000000000000000", string src = "crossplatform.contentextraction") =>
        Finding(KH, "Crypto Address Watchlist Hit", Severity.High, ("sourceModuleId", src), ("listName", list), ("address", addr), ("path", "C:/Users/a/Documents/w.txt"));

    private static Fact Kw(string list, string sub = "Document Content", string field = "text_content", string sub2 = "Keyword Hit") =>
        Finding(KH, sub2, Severity.Medium, ("sourceModuleId", "crossplatform.contentextraction"), ("sourceSubArtifact", sub), ("fieldName", field), ("listName", list), ("matchedValue", "synthetic-term"), ("path", "C:/Users/a/Documents/n.txt"));

    private static Fact Pii(string kind, string checksum, string sub = "Document Content", string field = "text_content") =>
        Finding(KH, "PII Hit", Severity.Medium, ("sourceModuleId", "crossplatform.contentextraction"), ("sourceSubArtifact", sub), ("fieldName", field), ("matchKind", "pii:" + kind), ("checksumValid", checksum), ("matchedValue", "XXXX"), ("path", "C:/Users/a/Documents/p.txt"));

    private static Fact KnownBad(Severity? sev = Severity.High, bool running = false) =>
        new("analyzers.liveioc", "Known-Bad Process Image", FactClassification.ThreatAnomaly, Fields(("path", "C:/Users/a/AppData/Roaming/syn.exe"), ("currently_running", running ? "true" : "false"), ("sourceModuleId", "crossplatform.liveioc")), sev);

    private static Fact C2(Severity sev) =>
        new("analyzers.liveioc", "C2 Endpoint Match", FactClassification.ThreatAnomaly, Fields(("remote_address", "203.0.113.9:443"), ("owner_command", "syn.exe")), sev);

    private static Fact Presence(string sub, string app) => Mod("crossplatform.filecategory", sub, ("record_type", "installed item"), ("app", app), ("path", "C:/Program Files/" + app));

    private static Fact Fde() => new("crossplatform.encryption", "Active Full-Disk Encryption", FactClassification.ThreatAnomaly, Fields(("volume", "C:")), Severity.CriticalFde);

    // ---- helpers -------------------------------------------------------------------------------------------

    private static Fact Verdict(IEnumerable<Fact> facts, string? sidecar = null, bool off = false) =>
        Assert.Single(Run(facts, new FootprintLog(), sidecar ?? "/nonexistent-sidecar", off), f => f.ModuleId == Corr && f.SubArtifact == CorrelationVerdict.Sub);

    private static Fact Verdict(params Fact[] facts) => Verdict((IEnumerable<Fact>)facts);

    private static JsonElement Lens(Fact v, string key) =>
        JsonDocument.Parse(v.Fields["lenses"]).RootElement.EnumerateArray().First(l => l.GetProperty("key").GetString() == key).Clone();

    private static List<JsonElement> Inds(Fact v) =>
        JsonDocument.Parse(v.Fields["lenses"]).RootElement.EnumerateArray().SelectMany(l => l.GetProperty("indicators").EnumerateArray().Select(i => i.Clone())).ToList();

    private static JsonElement Ind(Fact v, string id) => Inds(v).Single(i => i.GetProperty("id").GetString() == id);

    private static bool Has(Fact v, string id) => Inds(v).Any(i => i.GetProperty("id").GetString() == id);

    private static int Score(Fact v) => int.Parse(v.Fields["score"]!);

    private static int LensScore(Fact v, string k) => Lens(v, k).GetProperty("score").GetInt32();

    private static int LensRaw(Fact v, string k) => Lens(v, k).GetProperty("raw").GetInt32();

    private static string State(Fact v, string k) => Lens(v, k).GetProperty("state").GetString()!;

    private static List<JsonElement> Reasons(Fact v) => JsonDocument.Parse(v.Fields["reasons"]).RootElement.EnumerateArray().Select(e => e.Clone()).ToList();

    private static void Sidecar(TempDirectory t, string rel, string content = "d41d8cd98f00b204e9800998ecf8427e\n")
    {
        var p = Path.Combine(t.Path, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
    }

    // ---- tiers ---------------------------------------------------------------------------------------------

    [Fact]
    public void A_scan_with_nothing_of_interest_is_LOW_PRIORITY_with_the_fixed_caveat_and_no_confidence()
    {
        var v = Verdict(Benign());
        Assert.Equal("LOW", v.Fields["verdict"]);
        Assert.StartsWith("LOW PRIORITY", v.Fields["verdict_text"]);
        Assert.Equal("0", v.Fields["score"]);
        Assert.Equal("", v.Fields["override"]);
        Assert.Equal("", v.Fields["confidence"]);
        Assert.Equal(CorrelationVerdict.Caveat, v.Fields["caveat"]);
        Assert.Contains("RAM was not captured.", v.Fields["not_examined"]);
        Assert.Null(v.Severity);
    }

    [Fact]
    public void One_strong_reason_gives_REVIEW_ON_SCENE_and_never_SEIZE()
    {
        var v = Verdict(Benign(), Yara());
        Assert.Equal("REVIEW", v.Fields["verdict"]);
        Assert.StartsWith("REVIEW ON SCENE", v.Fields["verdict_text"]);
        Assert.Equal("8", v.Fields["score"]);
        Assert.Contains("only one area", v.Fields["tier_explanation"]);
    }

    [Fact]
    public void Four_presence_indicators_over_two_areas_reach_REVIEW_but_three_do_not()
    {
        var three = new[] { Benign(), Presence("Dark-Web Apps", "Tor Browser"), Presence("VPN Apps", "SynVpn"), Presence("P2P Apps", "SynTorrent") };
        Assert.Equal("LOW", Verdict(three).Fields["verdict"]);
        var four = three.Append(Presence("Crypto Wallet Apps", "SynWallet")).ToArray();
        var v = Verdict(four);
        Assert.Equal("REVIEW", v.Fields["verdict"]);
        Assert.True(Score(v) < CorrelationVerdict.ReviewScore);
    }

    [Fact]
    public void Two_strong_reasons_in_two_areas_below_50_points_stay_REVIEW()
    {
        var v = Verdict(Benign(), Yara(), HashHit("unflagged"));
        Assert.Equal("REVIEW", v.Fields["verdict"]);
        Assert.Equal("18", v.Fields["score"]);
        Assert.Contains("SEIZE also needs", v.Fields["tier_explanation"]);
    }

    [Fact]
    public void Three_strong_reasons_across_areas_give_SEIZE_without_any_override()
    {
        var v = Verdict(Benign(), Yara(), HashHit("unflagged"), Watch("wl"));
        Assert.Equal("SEIZE", v.Fields["verdict"]);
        Assert.StartsWith("SEIZE", v.Fields["verdict_text"]);
        Assert.Equal("", v.Fields["override"]);
        Assert.Equal("28", v.Fields["score"]);
    }

    [Fact]
    public void One_loud_area_at_its_cap_cannot_make_SEIZE()
    {
        var v = Verdict(Benign(), Yara(), KnownBad(), C2(Severity.High));
        Assert.Equal(20, LensScore(v, "compromise"));
        Assert.Equal(26, LensRaw(v, "compromise"));
        Assert.True(Lens(v, "compromise").GetProperty("capped").GetBoolean());
        Assert.Equal("REVIEW", v.Fields["verdict"]);
        Assert.Equal("20", v.Fields["score"]);
    }

    [Fact]
    public void Confidence_counts_distinct_collector_modules_and_ignores_analyzers()
    {
        var weak = Verdict(Benign(), Yara());
        Assert.Equal("Weak", weak.Fields["confidence"]);
        var mod = Verdict(Benign(), Yara(src: "windows.artifacts"), HashHit("u", src: "crossplatform.filecategory"), Watch("w", src: "crossplatform.contentextraction"));
        Assert.Equal("Moderate", mod.Fields["confidence"]);
        var strong = Verdict(Benign(), Yara(src: "windows.artifacts"), HashHit("u", src: "crossplatform.filecategory"), Watch("w", src: "crossplatform.contentextraction"), KnownBad());
        Assert.Equal("Strong", strong.Fields["confidence"]);
        Assert.DoesNotContain("analyzers.", strong.Fields["confidence_modules"]);
    }

    // ---- CriticalIoc override ------------------------------------------------------------------------------

    [Fact]
    public void A_running_known_bad_image_forces_SEIZE_whatever_the_score()
    {
        var v = Verdict(Benign(), KnownBad(Severity.CriticalIoc, running: true));
        Assert.Equal("SEIZE", v.Fields["verdict"]);
        Assert.Equal("critical_ioc", v.Fields["override"]);
        Assert.Contains("live indicator", v.Fields["tier_explanation"]);
        Assert.Equal("known-bad-image", Reasons(v)[0].GetProperty("reason_id").GetString());
        Assert.Contains("Isolate the network", v.Fields["actions"]);
    }

    [Fact]
    public void An_established_C2_socket_forces_SEIZE_but_an_attempt_alone_does_not()
    {
        var live = Verdict(Benign(), C2(Severity.CriticalIoc));
        Assert.Equal("critical_ioc", live.Fields["override"]);
        Assert.Equal("SEIZE", live.Fields["verdict"]);
        var attempt = Verdict(Benign(), C2(Severity.High));
        Assert.Equal("", attempt.Fields["override"]);
        Assert.Equal("REVIEW", attempt.Fields["verdict"]);
        Assert.Equal(0, Ind(Verdict(Benign(), C2(Severity.CriticalIoc), C2(Severity.High)), "c2-attempt").GetProperty("pts").GetInt32());
    }

    [Fact]
    public void CriticalIoc_takes_precedence_over_a_seize_list_in_the_override_field()
    {
        using var t = new TempDirectory();
        Sidecar(t, "hashsets/known-bad/vic.seize.txt");
        var v = Verdict(new[] { Benign(), HashHit("vic"), KnownBad(Severity.CriticalIoc, true) }, t.Path);
        Assert.Equal("critical_ioc", v.Fields["override"]);
    }

    // ---- seize-on-match ------------------------------------------------------------------------------------

    private static Fact SeizeHit(string rel, string list) => rel.Split('/')[0] switch
    {
        "hashsets" => HashHit(list),
        "keywords" => Kw(list),
        "keywords-regex" => Kw(list, sub2: "Regex Hit"),
        _ => Watch(list),
    };

    [Theory]
    [InlineData("hashsets/known-bad/csam.seize.txt", "csam", true)]
    [InlineData("hashsets/known-bad/vic.high.seize.csv", "vic", true)]
    [InlineData("hashsets/known-bad/CSAM.SEIZE.TXT", "CSAM", true)]
    [InlineData("hashsets/known-bad/Csam.Seize.txt", "Csam", true)]
    [InlineData("hashsets/known-bad/a.b.c.seize.txt", "a.b.c", true)]
    [InlineData("hashsets/known-bad/csam.seize.seize.txt", "csam.seize", true)]
    [InlineData("hashsets/known-bad/x..escape.seize.txt", "x..escape", true)]
    [InlineData("hashsets/known-bad/..escape.seize.txt", "..escape", false)]   // a dot-file is filesystem metadata, skipped by every loader
    [InlineData("hashsets/known-bad/._csam.seize.txt", "csam", false)]
    [InlineData("hashsets/known-bad/csam%2F..%2Fx.seize.txt", "csam%2F..%2Fx", true)]
    [InlineData("hashsets/known-bad/csam.seized.txt", "csam.seized", false)]
    [InlineData("hashsets/known-bad/csam.seize-old.txt", "csam.seize-old", false)]
    [InlineData("hashsets/known-bad/unseize.txt", "unseize", false)]
    [InlineData("hashsets/known-bad/seize.txt", "seize", false)]
    [InlineData("hashsets/known-bad/csam_seize.txt", "csam_seize", false)]
    [InlineData("hashsets/known-bad/csamseize.txt", "csamseize", false)]
    [InlineData("hashsets/known-bad/csam.seize", "csam", false)]
    [InlineData("hashsets/known-bad/csam.seize.txt.bak", "csam", false)]
    [InlineData("hashsets/known-bad/csam.txt", "csam", false)]
    [InlineData("hashsets/known-good/csam.seize.txt", "csam", false)]
    [InlineData("hashsets/known-bad/nested/csam.seize.txt", "csam", false)]
    [InlineData("hashsets/csam.seize.txt", "csam", false)]
    [InlineData("keywords/terms.seize.txt", "terms", true)]
    [InlineData("keywords/terms.substr.seize.txt", "terms", true)]
    [InlineData("keywords/terms.seize.substr.txt", "terms.seize", false)]
    [InlineData("keywords/terms.seize.csv", "terms", false)]
    [InlineData("keywords-regex/cards.high.seize.txt", "cards", true)]
    [InlineData("keywords-regex/cards.seize.high.txt", "cards.seize", false)]
    [InlineData("crypto-addresses/wl.high.seize.txt", "wl", true)]
    [InlineData("crypto-addresses/wl.seize.txt", "wl", true)]
    [InlineData("crypto-addresses/wl.seize.high.txt", "wl.seize", false)]
    public void A_seize_token_in_the_file_name_decides_the_override(string rel, string list, bool seize)
    {
        using var t = new TempDirectory();
        Sidecar(t, rel);
        var v = Verdict(new[] { Benign(), SeizeHit(rel, list) }, t.Path);
        Assert.Equal(seize ? "seize_on_match" : "", v.Fields["override"]);
        if (seize) Assert.Equal("SEIZE", v.Fields["verdict"]);
        else Assert.NotEqual("SEIZE", v.Fields["verdict"]);
    }

    [Fact]
    public void A_backslash_in_a_list_file_name_is_part_of_the_name_not_a_path_separator()
    {
        if (OperatingSystem.IsWindows()) return;   // a backslash is a separator on Windows, so the file name cannot exist there
        using var t = new TempDirectory();
        Sidecar(t, @"hashsets/known-bad/x\y.seize.txt");
        Assert.Equal("seize_on_match", Verdict(new[] { Benign(), HashHit(@"x\y") }, t.Path).Fields["override"]);
        Assert.Equal("", Verdict(new[] { Benign(), HashHit("y") }, t.Path).Fields["override"]);
    }

    [Fact]
    public void A_directory_named_like_a_seize_list_and_a_list_with_no_hit_force_nothing()
    {
        using var t = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(t.Path, "hashsets", "known-bad", "csam.seize.txt"));
        Assert.Equal("", Verdict(new[] { Benign(), HashHit("csam") }, t.Path).Fields["override"]);
        Sidecar(t, "hashsets/known-bad/vic.seize.txt");
        var quiet = Verdict(new[] { Benign() }, t.Path);
        Assert.Equal("", quiet.Fields["override"]);
        Assert.Equal("LOW", quiet.Fields["verdict"]);
        Assert.Equal("", Verdict(new[] { Benign(), HashHit("other") }, t.Path).Fields["override"]);
    }

    [Fact]
    public void A_seize_override_names_the_list_in_the_explanation_and_the_first_reason()
    {
        using var t = new TempDirectory();
        Sidecar(t, "hashsets/known-bad/vic.seize.txt");
        var v = Verdict(new[] { Benign(), Yara(), HashHit("vic") }, t.Path);
        Assert.Contains("hash set 'vic'", v.Fields["tier_explanation"]);
        var first = Reasons(v)[0];
        Assert.Equal("hash-match", first.GetProperty("reason_id").GetString());
        Assert.Contains("seize-on-match", first.GetProperty("text").GetString());
    }

    [Fact]
    public void A_flagged_keyword_list_hit_outside_user_text_scores_nothing_and_forces_nothing()
    {
        using var t = new TempDirectory();
        Sidecar(t, "keywords/terms.seize.txt", "synthetic-term\n");
        var v = Verdict(new[] { Benign(), Kw("terms", sub: "Browser History", field: "url") }, t.Path);
        Assert.Equal("", v.Fields["override"]);
        Assert.False(Has(v, "keyword"));
        Assert.Equal("LOW", v.Fields["verdict"]);
    }

    // ---- handling flags ------------------------------------------------------------------------------------

    [Fact]
    public void Full_disk_encryption_is_a_handling_flag_that_earns_no_points_and_no_override()
    {
        var plain = Verdict(Benign());
        var v = Verdict(Benign(), Fde());
        Assert.Equal(Score(plain), Score(v));
        Assert.Equal("LOW", v.Fields["verdict"]);
        Assert.Equal("", v.Fields["override"]);
        Assert.Empty(Inds(v));
        Assert.Contains("C:", JsonDocument.Parse(v.Fields["handling_flags"]!).RootElement.GetProperty("fde_volumes").EnumerateArray().Select(e => e.GetString()));
        var first = JsonDocument.Parse(v.Fields["actions"]!).RootElement[0].GetProperty("text").GetString();
        Assert.Contains("Do not power off", first);
    }

    [Fact]
    public void A_running_encryptor_adds_its_flag_without_points()
    {
        var enc = new Fact("crossplatform.encryption", "Running Encryptor Process", FactClassification.ThreatAnomaly, Fields(("process_name", "synthcrypt")), Severity.CriticalFde);
        var v = Verdict(Benign(), enc);
        Assert.Equal("0", v.Fields["score"]);
        Assert.Contains("synthcrypt", v.Fields["handling_flags"]);
        Assert.Contains("Do not power off", v.Fields["actions"]);
    }

    // ---- not assessed vs partly assessed -------------------------------------------------------------------

    [Fact]
    public void A_lens_with_no_prerequisite_met_is_Not_assessed_and_one_with_some_met_is_Partly_assessed()
    {
        var v = Verdict(Benign());
        foreach (var k in new[] { "money", "content" })
        {
            Assert.Equal("unassessed", State(v, k));
            Assert.StartsWith("Not assessed:", Lens(v, k).GetProperty("state_note").GetString());
        }
        Assert.Equal("partial", State(v, "concealment"));
        Assert.StartsWith("Partly assessed:", Lens(v, "concealment").GetProperty("state_note").GetString());
        foreach (var l in JsonDocument.Parse(v.Fields["lenses"]!).RootElement.EnumerateArray())
            Assert.NotEqual("assessed", l.GetProperty("state").GetString());   // a lens whose checks did not all run is never presented as a clean zero
    }

    [Fact]
    public void A_lens_with_a_hit_but_missing_checks_is_Partly_assessed_not_Not_assessed()
    {
        var v = Verdict(Benign(), Watch("wl"));
        Assert.Equal("partial", State(v, "money"));
        Assert.Equal(10, LensScore(v, "money"));
        Assert.Contains("no crypto address watchlist was loaded", Lens(v, "money").GetProperty("state_note").GetString());
    }

    [Fact]
    public void A_lens_is_Assessed_only_when_every_prerequisite_held()
    {
        using var t = new TempDirectory();
        Sidecar(t, "crypto-addresses/wl.txt", "1ExampleSyntheticAddr0000000000000000\n");
        var v = Verdict(new[] { Benign(), Mod("crossplatform.filecategory", "Installed Apps", ("name", "x")), Mod("crossplatform.contentextraction", "Document Content", ("text", "x")) }, t.Path);
        Assert.Equal("assessed", State(v, "money"));
        Assert.Equal("", Lens(v, "money").GetProperty("state_note").GetString());
    }

    [Fact]
    public void With_the_correlation_rules_switched_off_the_act_lenses_are_Not_assessed_and_the_gap_is_listed()
    {
        var v = Verdict(new[] { Benign() }, null, off: true);
        foreach (var k in new[] { "compromise", "concealment", "data" }) Assert.Equal("unassessed", State(v, k));
        Assert.Contains("Correlation rules were switched off", v.Fields["not_examined"]);
    }

    // ---- presence and heuristics never reach SEIZE ---------------------------------------------------------

    [Fact]
    public void Presence_and_heuristic_facts_however_many_never_reach_SEIZE()
    {
        var facts = new List<Fact>
        {
            Benign(), Presence("Dark-Web Apps", "Tor Browser"), Presence("VPN Apps", "SynVpn"), Presence("P2P Apps", "SynTorrent"),
            Presence("Encryption & Anti-Forensics", "SynCrypt"), Mod("crossplatform.filecategory", "Encrypted Archive", ("path", "C:/Users/a/Documents/z.zip")),
            Finding("analyzers.binaryintegrity", "Binary Integrity Heuristic", Severity.Medium, ("path", "C:/Users/a/Downloads/h.exe")),
            Pii("CreditCard", "True"), Kw("terms"),
        };
        for (var i = 0; i < 500; i++) facts.Add(Presence("Crypto Wallet Apps", "SynWallet" + i));
        var v = Verdict(facts);
        Assert.NotEqual("SEIZE", v.Fields["verdict"]);
        Assert.Equal("REVIEW", v.Fields["verdict"]);
        Assert.DoesNotContain(Reasons(v), r => r.GetProperty("class").GetString() is "H");
        Assert.All(Inds(v), i => Assert.NotEqual("H", i.GetProperty("class").GetString()));
    }

    // ---- one lens per indicator, no double counting --------------------------------------------------------

    [Fact]
    public void An_indicator_scores_once_however_many_records_repeat_it()
    {
        var facts = new List<Fact> { Benign() };
        for (var i = 0; i < 100; i++) facts.Add(Yara(path: $"C:/Users/a/Documents/y{i}.bin", rule: "r" + i));
        var v = Verdict(facts);
        Assert.Equal(8, LensRaw(v, "compromise"));
        Assert.Equal(100, Ind(v, "yara").GetProperty("rows").GetInt32());
        Assert.Equal(3, Ind(v, "yara").GetProperty("cited").GetArrayLength());   // up to three cited records
    }

    [Fact]
    public void A_weaker_form_is_dropped_when_the_stronger_is_present()
    {
        var v = Verdict(Benign(), Presence("Encryption & Anti-Forensics", "SynCrypt"),
            new Fact("crossplatform.encryption", "Encrypted Container (corroborated by history)", FactClassification.ThreatAnomaly, Fields(("path", "C:/Users/a/v.hc"))));
        Assert.Equal(0, Ind(v, "enc-tool").GetProperty("pts").GetInt32());
        Assert.Equal("container", Ind(v, "enc-tool").GetProperty("superseded_by").GetString());
        Assert.Equal(2, LensRaw(v, "concealment"));
    }

    [Fact]
    public void Each_indicator_id_sits_in_exactly_one_lens_and_the_points_add_up()
    {
        var v = Verdict(RichScenario());
        var ids = Inds(v).Select(i => i.GetProperty("id").GetString()!).ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
        var lenses = JsonDocument.Parse(v.Fields["lenses"]!).RootElement.EnumerateArray().ToList();
        foreach (var l in lenses)
        {
            var raw = l.GetProperty("indicators").EnumerateArray().Sum(i => i.GetProperty("pts").GetInt32());
            Assert.Equal(raw, l.GetProperty("raw").GetInt32());
            Assert.Equal(Math.Min(CorrelationVerdict.LensCap, raw), l.GetProperty("score").GetInt32());
        }
        Assert.Equal(lenses.Sum(l => l.GetProperty("score").GetInt32()), Score(v));
        Assert.InRange(Reasons(v).Count, 1, 5);
        Assert.All(Reasons(v).GroupBy(r => r.GetProperty("lens").GetString()), g => Assert.True(g.Count() <= 2));
    }

    // ---- PII and keyword scope -----------------------------------------------------------------------------

    [Theory]
    [InlineData("CreditCard", "True", "Document Content", "text_content", 3)]
    [InlineData("Iban", "True", "Document Content", "text_content", 3)]
    [InlineData("BitcoinAddress", "True", "Document Content", "text_content", 3)]
    [InlineData("EthereumAddress", "True", "Document Content", "text_content", 3)]
    [InlineData("TronAddress", "True", "Document Content", "text_content", 3)]
    [InlineData("CreditCard", "True", "Other Sub", "text_content", 3)]
    [InlineData("CreditCard", "False", "Document Content", "text_content", 0)]
    [InlineData("CreditCard", "True", "Installed Applications", "name", 0)]
    [InlineData("CreditCard", "True", "Browser History", "url", 0)]
    [InlineData("IndianAadhaar", "True", "Document Content", "text_content", 0)]
    [InlineData("Imei", "True", "Document Content", "text_content", 0)]
    [InlineData("SimIccid", "True", "Document Content", "text_content", 0)]
    [InlineData("Gstin", "True", "Document Content", "text_content", 0)]
    [InlineData("IndianPan", "True", "Document Content", "text_content", 0)]
    [InlineData("UpiId", "True", "Document Content", "text_content", 0)]
    [InlineData("Phone", "True", "Document Content", "text_content", 0)]
    [InlineData("Email", "False", "Document Content", "text_content", 0)]
    public void Only_checksum_valid_card_iban_or_crypto_in_user_files_scores(string kind, string checksum, string sub, string field, int pts)
    {
        var v = Verdict(Benign(), Pii(kind, checksum, sub, field));
        Assert.Equal(pts, LensRaw(v, "money"));
        Assert.Equal(pts > 0, Has(v, "fin-number"));
        Assert.NotEqual("SEIZE", v.Fields["verdict"]);
    }

    [Fact]
    public void Hundreds_of_valid_card_rows_still_score_three_points_once()
    {
        var facts = new List<Fact> { Benign() };
        for (var i = 0; i < 289; i++) facts.Add(Pii("CreditCard", "True") with { Fields = new Dictionary<string, string?>(Pii("CreditCard", "True").Fields) { ["matchedValue"] = "XXXX" + i } });
        Assert.Equal(3, LensRaw(Verdict(facts), "money"));
    }

    [Theory]
    [InlineData("Document Content", "text_content", true)]
    [InlineData("Search Terms", "term", true)]
    [InlineData("Browser History", "url", false)]
    [InlineData("Downloads", "source_url", false)]
    [InlineData("Bookmarks", "url", false)]
    [InlineData("Cookies", "host", false)]
    public void A_keyword_hit_scores_only_in_user_file_text_or_typed_searches_never_in_a_URL(string sub, string field, bool scores)
    {
        var v = Verdict(Benign(), Kw("terms", sub, field));
        Assert.Equal(scores, Has(v, "keyword"));
        Assert.Equal(scores ? 4 : 0, LensRaw(v, "content"));
    }

    [Fact]
    public void A_regex_hit_in_a_URL_does_not_score()
    {
        var v = Verdict(Benign(), Kw("cards", "Browser History", "url", "Regex Hit"));
        Assert.False(Has(v, "keyword"));
    }

    // ---- YARA lens meta ------------------------------------------------------------------------------------

    [Theory]
    [InlineData(null, "compromise", "yara")]
    [InlineData("", "compromise", "yara")]
    [InlineData("bogus", "compromise", "yara")]
    [InlineData("compromise", "compromise", "yara")]
    [InlineData("concealment", "concealment", "yara@concealment")]
    [InlineData("data", "data", "yara@data")]
    [InlineData("money", "money", "yara@money")]
    [InlineData("content", "content", "yara@content")]
    [InlineData("  CONTENT ", "content", "yara@content")]
    public void The_yara_meta_forensight_lens_picks_the_lens_and_defaults_to_Compromise(string? meta, string lens, string id)
    {
        var v = Verdict(Benign(), Yara(meta));
        Assert.Equal(8, LensRaw(v, lens));
        Assert.True(Has(v, id));
        Assert.Equal(8, Score(v));
    }

    [Fact]
    public void One_rule_file_can_mix_lenses_and_each_scores_once_in_its_own_lens()
    {
        var v = Verdict(Benign(), Yara(null, rule: "a"), Yara("money", rule: "b"), Yara("money", rule: "c"), Yara("content", rule: "d"));
        Assert.Equal(8, LensRaw(v, "compromise"));
        Assert.Equal(8, LensRaw(v, "money"));
        Assert.Equal(8, LensRaw(v, "content"));
        Assert.Equal("SEIZE", v.Fields["verdict"]);
    }

    // ---- COR-CHAIN-01 hub regression -----------------------------------------------------------------------

    private static List<Fact> Chain(string file, string t, string sid, string parent) => new()
    {
        Mod("crossplatform.browser", "Downloads", ("target_path", $@"C:\Users\raj\Downloads\{file}"), ("start_utc", t), ("source_url", "https://example.test/" + file)),
        Art("Run Keys", ("name", "Upd" + file), ("hive", "HKCU"), ("executable", $@"C:\Users\raj\Downloads\{file}"), ("command", $@"C:\Users\raj\Downloads\{file}")),
        Evt("Process Execution", "4688", t.Replace("T09", "T10"), ("data_NewProcessName", $@"C:\Users\raj\Downloads\{file}"), ("data_ParentProcessName", parent), ("data_SubjectUserSid", sid), ("data_CommandLine", $@"C:\Users\raj\Downloads\{file}")),
    };

    [Fact]
    public void A_stock_tree_launcher_never_bridges_two_unrelated_chains()
    {
        var facts = new List<Fact>();
        facts.AddRange(Chain("alpha_syn.exe", "2026-10-02T09:00:00Z", Dom + "-1001", @"C:\Windows\explorer.exe"));
        facts.AddRange(Chain("beta_syn.exe", "2026-10-03T09:00:00Z", Dom + "-1001", @"C:\Windows\explorer.exe"));
        // the launcher itself carries a signal, so the old rule kept it as a bridge
        facts.Add(Evt("Process Execution", "4688", "2026-10-04T09:00:00Z", ("data_NewProcessName", @"C:\Windows\explorer.exe"), ("data_ParentProcessName", @"C:\Windows\System32\userinit.exe"), ("data_SubjectUserSid", Dom + "-1001"), ("data_CommandLine", @"C:\Windows\explorer.exe powershell -nop -w hidden -enc SQBFAFgA")));
        var chains = Findings(Run(facts), "COR-CHAIN-01");
        Assert.NotEmpty(chains);
        Assert.DoesNotContain(chains, c => string.Concat(c.Fields.Values).Contains("alpha_syn", StringComparison.Ordinal) && string.Concat(c.Fields.Values).Contains("beta_syn", StringComparison.Ordinal));
    }

    [Fact]
    public void A_generic_chain_scores_zero_in_the_verdict()
    {
        var v = Verdict(DropChain("gamma_syn.exe").Append(Benign()));
        Assert.Equal("0", v.Fields["score"]);
        Assert.Equal("LOW", v.Fields["verdict"]);
    }

    // ---- determinism and traceability ----------------------------------------------------------------------

    private static List<Fact> RichScenario() => new()
    {
        Benign(), Yara(null, rule: "a"), Yara(null, "C:/Users/a/Documents/y.bin", rule: "dup"), Yara("money", rule: "m"), HashHit("unflagged"), HashHit("unflagged", "C:/Users/a/Documents/x2.jpg"),
        Watch("wl"), Kw("terms"), Pii("CreditCard", "True"), KnownBad(), C2(Severity.High), Fde(),
        Presence("Dark-Web Apps", "Tor Browser"), Presence("VPN Apps", "SynVpn"), Presence("P2P Apps", "SynTorrent"), Presence("Crypto Wallet Apps", "SynWallet"),
        Finding("analyzers.binaryintegrity", "Binary Integrity Heuristic", Severity.Medium, ("path", "C:/Users/a/Downloads/h.exe")),
        Finding("analyzers.binaryintegrity", "Binary Integrity Heuristic", Severity.Medium, ("path", "C:/Users/a/Downloads/h.exe"), ("note", "same display text")),
    };

    [Fact]
    public void The_same_facts_in_any_order_give_an_identical_verdict_points_reasons_and_citations()
    {
        var baseline = Run(RichScenario(), new FootprintLog(), "/nonexistent-sidecar");
        var want = Dump(baseline.Where(f => f.SubArtifact == CorrelationVerdict.Sub));
        var wantRefs = RefsDump(baseline);
        for (var seed = 1; seed <= 12; seed++)
        {
            var rnd = new Random(seed);
            var shuffled = RichScenario().OrderBy(_ => rnd.Next()).ToList();
            var run = Run(shuffled, new FootprintLog(), "/nonexistent-sidecar");
            Assert.Equal(want, Dump(run.Where(f => f.SubArtifact == CorrelationVerdict.Sub)));
            Assert.Equal(wantRefs, RefsDump(run));
        }
    }

    [Fact]
    public void The_points_table_hash_is_stable_and_stated_on_the_verdict_and_in_the_footprint()
    {
        var fp = new FootprintLog();
        var v = Assert.Single(Run(new[] { Benign() }, fp), f => f.SubArtifact == CorrelationVerdict.Sub);
        Assert.Equal(CorrelationVerdict.TableSha256(), v.Fields["points_table_sha256"]);
        Assert.Matches("^[0-9a-f]{64}$", v.Fields["points_table_sha256"]!);
        Assert.Equal(CorrelationVerdict.TableSha256(), CorrelationVerdict.TableSha256());
        Assert.Contains(fp.Snapshot(), e => e.Detail.StartsWith("Triage verdict:", StringComparison.Ordinal) && e.Detail.Contains(v.Fields["points_table_sha256"]!));
    }

    [Fact]
    public void A_phone_only_scan_emits_no_verdict()
    {
        var run = Run(new[] { Mod("mobile.android", "Installed Apps", ("name", "x")) });
        Assert.DoesNotContain(run, f => f.SubArtifact == CorrelationVerdict.Sub);
    }
}
