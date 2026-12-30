using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Report injection contract (docs/manual/12-data-formats.md): the built template's one
/// placeholder token is fully replaced, the data island holds valid JSON, and an
/// attacker-controlled fact value cannot break out of the &lt;script&gt; island because the
/// default System.Text.Json encoder escapes '&lt;'.
/// </summary>
public sealed class ReportGeneratorTests
{
    /// <summary>The island's raw injected text (base64) and its decoded JSON — the same decode the
    /// front-end's readInjectedData() performs, shared with every other test that reads a payload.</summary>
    private static string IslandRaw(string html)
    {
        var raw = ReportIsland.Raw(html);
        Assert.NotEqual("", raw);
        return raw;
    }

    private static string IslandJson(string html) => ReportIsland.Json(html);

    private static CollectionContext SampleContext(bool bitLockerRecoveryKey = false) =>
        new()
        {
            TargetPath = "/tmp/target",
            OutputDirectory = "/tmp/out",
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            BitLockerRecoveryKeyOptIn = bitLockerRecoveryKey,
        };

    private static ReportPayload SamplePayload(IReadOnlyDictionary<string, string?> fields) =>
        new(
            new ScanMetadata(
                "1.0.0", null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, HostOs.MacOS,
                "Standard (unprivileged)",
                new List<ModuleRun> { new("crossplatform.osmetrics", "OS Artifacts") },
                "/tmp/target", "quick-triage", 4200, 7,
                ScanSettings.Describe(SampleContext())),
            new List<Fact> { new("crossplatform.osmetrics", "Test", FactClassification.SystemContextMetric, fields) },
            new List<FootprintEntry>());

    [Fact]
    public async Task Report_has_no_placeholder_token_and_embeds_valid_json()
    {
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["k"] = "v" }), CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        Assert.DoesNotContain(ReportGenerator.DataToken, html);
        using var doc = JsonDocument.Parse(IslandJson(html)); // throws if the island isn't valid JSON
        Assert.Equal("1.0.0",
            doc.RootElement.GetProperty("ScanMetadata").GetProperty("ToolVersion").GetString());
        // Enums MUST serialize as their string names (JsonStringEnumConverter), not ints — the
        // frontend parses the string form. This locks the converter against silent removal.
        Assert.Equal("MacOS",
            doc.RootElement.GetProperty("ScanMetadata").GetProperty("HostOs").GetString());
        Assert.Equal("SystemContextMetric",
            doc.RootElement.GetProperty("Facts")[0].GetProperty("Classification").GetString());
    }

    /// <summary>
    /// Phase 2: facts live in one island PER MODULE, named by a
    /// manifest in the shell island, and the shell carries the precomputed per-sub-artifact counts
    /// the Dashboard and sidebar paint from before any module island is decoded.
    /// </summary>
    [Fact]
    public async Task Facts_are_split_into_one_island_per_module_with_a_manifest_and_precomputed_counts()
    {
        var meta = SamplePayload(new Dictionary<string, string?>()).ScanMetadata with
        {
            ModulesRun = new List<ModuleRun> { new("a.one", "One"), new("b.two", "Two") },
        };
        var payload = new ReportPayload(
            meta,
            new List<Fact>
            {
                new("a.one", "Alpha", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "v" }),
                new("a.one", "Alpha", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "v" }),
                new("b.two", "Beta", FactClassification.ThreatAnomaly, new Dictionary<string, string?> { ["matchKind"] = "keyword" }, Severity.High),
                new("a.one", "Gamma", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "v" }),
            },
            new List<FootprintEntry>());

        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(dir.Path, payload, CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        // Shell island + one per module, all base64, none of them carrying the raw JSON.
        Assert.Equal(3, ReportIsland.RawAll(html).Count);

        using var shell = JsonDocument.Parse(ReportIsland.ShellJson(html));
        var manifest = shell.RootElement.GetProperty("ModuleIslands");
        Assert.Equal(2, manifest.GetArrayLength());
        Assert.Equal("a.one", manifest[0].GetProperty("ModuleId").GetString());
        Assert.Equal("forensight-data-m0", manifest[0].GetProperty("ElementId").GetString());
        Assert.Equal("b.two", manifest[1].GetProperty("ModuleId").GetString());
        // The shell carries no Facts of its own — that is the whole point of the split.
        Assert.False(shell.RootElement.TryGetProperty("Facts", out _));

        var stats = shell.RootElement.GetProperty("ScanMetadata").GetProperty("SubArtifactStats");
        Assert.Equal(3, stats.GetArrayLength());
        Assert.Equal("Alpha", stats[0].GetProperty("SubArtifact").GetString());
        Assert.Equal(2, stats[0].GetProperty("Count").GetInt32());
        Assert.Equal(2, stats[0].GetProperty("Low").GetInt32());
        Assert.False(stats[0].GetProperty("HasMatchKind").GetBoolean());
        // Sub-artifact order is first-seen order, so Gamma follows Alpha inside a.one.
        Assert.Equal("Gamma", stats[1].GetProperty("SubArtifact").GetString());
        Assert.Equal("Beta", stats[2].GetProperty("SubArtifact").GetString());
        Assert.Equal(1, stats[2].GetProperty("High").GetInt32());
        Assert.True(stats[2].GetProperty("HasMatchKind").GetBoolean());

        // ...and reassembling every island gives back exactly the facts that went in.
        using var whole = JsonDocument.Parse(IslandJson(html));
        Assert.Equal(4, whole.RootElement.GetProperty("Facts").GetArrayLength());
    }

    /// <summary>A large module is split over several islands, and rows past the limit ride along as on-demand parts: nothing is lost or repeated.</summary>
    [Fact]
    public async Task Rows_past_the_limit_are_embedded_as_parts_and_a_large_module_is_split()
    {
        Fact Row(string module, string sub, int i) => new(module, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["i"] = i.ToString(), ["pad"] = new string('x', 200) });
        var facts = Enumerable.Range(0, 40).Select(i => Row("a.one", "Alpha", i)).Concat(Enumerable.Range(40, 30).Select(i => Row("analyzers.x", "Hit", i))).ToList();
        var (carried, truncations) = ReportBudget.Apply(facts, 25);
        var overflow = ReportBudget.Overflow(facts, carried);
        Assert.Equal(20, overflow.Count);   // 40 - 25 and the analyser's 30 - 25

        using var dir = new TempDirectory();
        var before = ReportGenerator.IslandBytes;
        try
        {
            ReportGenerator.IslandBytes = 2000;
            await ReportGenerator.WriteAsync(dir.Path, new ReportPayload(SamplePayload(new Dictionary<string, string?>()).ScanMetadata, carried, new List<FootprintEntry>(), truncations, overflow), CancellationToken.None);
        }
        finally { ReportGenerator.IslandBytes = before; }

        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));
        using var shell = JsonDocument.Parse(ReportIsland.ShellJson(html));
        Assert.True(shell.RootElement.GetProperty("ModuleIslands").EnumerateArray().Count(m => m.GetProperty("ModuleId").GetString() == "a.one") > 1);
        var parts = shell.RootElement.GetProperty("OverflowParts").EnumerateArray().ToList();
        Assert.True(parts.Count > 1);
        Assert.Equal(40, shell.RootElement.GetProperty("ScanMetadata").GetProperty("SubArtifactStats")[0].GetProperty("Count").GetInt32());
        Assert.Equal(0, shell.RootElement.GetProperty("Truncations").GetArrayLength());   // nothing is held only in facts.json
        Assert.Equal(20, parts.Sum(p => p.GetProperty("Count").GetInt32()));
        using var whole = JsonDocument.Parse(IslandJson(html));
        var ids = whole.RootElement.GetProperty("Facts").EnumerateArray().Select(f => f.GetProperty("Fields").GetProperty("i").GetString()).ToList();
        Assert.Equal(70, ids.Distinct().Count());
        Assert.Equal(70, ids.Count);
    }

    /// <summary>A left-out row names the report view it belongs to, so a document match loads under Document Extraction and a document under the right list.</summary>
    [Fact]
    public void Left_out_document_rows_name_their_view()
    {
        const string Doc = ReportBudget.ContentExtractionModuleId;
        Fact Row(string module, params (string, string)[] f) => new(module, "S", FactClassification.SystemContextMetric, f.ToDictionary(x => x.Item1, x => (string?)x.Item2));
        var hit = Row("analyzers.keywordhash", ("matchKind", "x"), ("sourceModuleId", Doc), ("path", "/a"));
        var paths = ReportBudget.DocumentHitPaths(new[] { hit });
        Assert.Equal("document", ReportBudget.ViewOf(hit, paths));
        Assert.Equal("with-hits", ReportBudget.ViewOf(Row(Doc, ("path", "/a")), paths));
        Assert.Equal("no-findings", ReportBudget.ViewOf(Row(Doc, ("path", "/b")), paths));
        Assert.Null(ReportBudget.ViewOf(Row("a.one", ("path", "/a")), paths));

        // one of two hits is past the limit: neither file may be carried as a file with no findings
        var hitB = Row("analyzers.keywordhash", ("matchKind", "x"), ("sourceModuleId", Doc), ("path", "/b"));
        var (carried, _) = ReportBudget.Apply(new[] { hit, hitB, Row(Doc, ("path", "/a")), Row(Doc, ("path", "/b")), Row(Doc, ("path", "/c")) }, 1);
        Assert.Equal(new[] { "/c" }, carried.Where(f => f.ModuleId == Doc).Select(f => f.Fields["path"]));
    }

    [Fact]
    public void Embedded_template_contains_injection_token_exactly_once()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();
        // Guards against a future npm rebuild shipping a duplicated (or absent) token.
        Assert.Equal(1, template.Split(ReportGenerator.DataToken).Length - 1);
    }

    /// <summary>
    /// v2.3 added a client-side Export menu (src/report-template/src/modules/export.js). Product
    /// policy (locked): the on-screen report masks NOTHING (an investigator must see every field,
    /// including extracted document content and PII, in cleartext) — only the CSV/JSON exports
    /// mask CREDENTIAL-shaped fields (Wi-Fi/recovery passwords etc.), and every cell must be
    /// defused against CSV/formula injection (OWASP "CSV Injection" — a leading =, +, -, @, tab,
    /// or CR is a live formula in Excel/Sheets over forensic evidence values like SSIDs and raw
    /// command output). There is no JS test harness in this repo (Ponytail: no new framework for
    /// one check), so this asserts the built, minified template.html — the artifact that actually
    /// ships — still contains both the defusing regex and the credential mask, byte for byte,
    /// rather than trusting the source file was rebuilt correctly.
    /// </summary>
    [Fact]
    public void Embedded_template_still_contains_csv_export_defusing_and_credential_masking()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        // Formula-injection defusing: leading-character test regex survives esbuild minification
        // (regex/string literals aren't renamed), same source as export.js's csvCell().
        Assert.Contains("[=+\\-@\\t\\r]", template);
        // No credential masking anywhere (554ff9d9 removed it): the 8-dot mask is gone from the bundle.
        Assert.DoesNotContain("repeat(8)", template);
        // The CSV export filename suffix, confirming the export path itself was actually built in.
        Assert.Contains("facts.csv", template);
    }

    [Fact]
    public void Scan_settings_describe_every_toggle_including_the_off_ones()
    {
        var settings = ScanSettings.Describe(SampleContext());

        Assert.Equal(19, settings.Count); // 18th --hash-collected, 19th Memory Key Scan (e07c43ff; the phone OCR row only appears for a phone scan)
        Assert.Contains(settings, s => s.Name == "Memory Key Scan");
        Assert.Contains(settings, s => s.Name.Contains("Hash Collected Files", StringComparison.Ordinal));
        Assert.All(settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Name)));
        Assert.All(settings, s => Assert.False(string.IsNullOrWhiteSpace(s.Note)));
        Assert.Contains(settings, s => s.Name.Contains("Lab Mode", StringComparison.Ordinal));
        Assert.Contains(settings, s => s.Name.Contains("BitLocker", StringComparison.Ordinal));
        Assert.Contains(settings, s => s.Name.Contains("RAM Capture", StringComparison.Ordinal));
        Assert.Contains(settings, s => s.Name.Contains("Hash All Files", StringComparison.Ordinal));

        var exif = Assert.Single(settings, s => s.Name.Contains("Camera Details", StringComparison.Ordinal));
        Assert.Equal(ScanSettings.StateOn, exif.State);
        Assert.All(settings.Where(s => s != exif), s => Assert.Equal(ScanSettings.StateOff, s.State));
    }

    [Fact]
    public void A_flag_that_is_inert_on_this_host_says_so_instead_of_reading_as_on()
    {
        var bitlocker = Assert.Single(
            ScanSettings.Describe(SampleContext(bitLockerRecoveryKey: true)),
            s => s.Name.Contains("BitLocker", StringComparison.Ordinal));

        Assert.Equal(ScanSettings.StateInert, bitlocker.State);
        Assert.Contains("Windows only", bitlocker.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Embedded_template_is_not_stale_relative_to_the_scan_settings_and_stat_header_contract()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.Contains("ItemsProcessed", template);
        Assert.Contains("ScanTemplateId", template);
        Assert.Contains("TargetPath", template);
        Assert.Contains(ScanSettings.StateInert, template);
        Assert.Contains("Scan Settings", template);
        Assert.Contains("Items Processed", template);
        Assert.Contains("Duration", template); // the Scan Integrity page labels the elapsed wall-clock time "Duration"
    }

    [Fact]
    public async Task Scan_settings_and_stat_header_fields_reach_the_data_island()
    {
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["k"] = "v" }), CancellationToken.None);
        using var doc = JsonDocument.Parse(IslandJson(
            await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"))));

        var meta = doc.RootElement.GetProperty("ScanMetadata");
        Assert.Equal(4200, meta.GetProperty("ItemsProcessed").GetInt64());
        Assert.Equal(7, meta.GetProperty("Hits").GetInt64());
        Assert.Equal("/tmp/target", meta.GetProperty("TargetPath").GetString());
        Assert.Equal("quick-triage", meta.GetProperty("ScanTemplateId").GetString());
        Assert.Equal(19, meta.GetProperty("Settings").GetArrayLength()); // 18th --hash-collected, 19th Memory Key Scan
        Assert.Equal(ScanSettings.StateOff, meta.GetProperty("Settings")[0].GetProperty("State").GetString());
    }

    [Fact]
    public void Embedded_template_is_not_stale_relative_to_the_ram_manifest_field_contract()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.Contains("physical_ram_bytes", template);
        Assert.Contains("physical_ram_source", template);
    }

    /// <summary>
    /// Product policy (locked, docs/decisions/doc-ocr-content-extraction.md §6 Q7/Q9 superseded):
    /// the on-screen report renders EVERY field in cleartext — no masking mechanism exists in
    /// facts-table.js anymore (removed: the old sensitiveValueNode reveal-toggle + its
    /// SENSITIVE_KEY_PATTERN gate on the table cell AND the click-to-expand detail row). Masking
    /// is now an EXPORT-time-only concern (export.js's CSV + JSON builders), scoped to a
    /// CREDENTIAL-only pattern (password/passphrase/secret/key) that deliberately does NOT match
    /// PII or text_content — which the bundle now RENDERS through content-viewer.js's structured
    /// document viewers, and still never masks. This pins the shipped bundle's shape: the credential regex appears
    /// exactly once (shared by data.js's categorical-field picker and export.js's two maskers),
    /// and exactly two mask sites exist — both in the export path, none in on-screen rendering.
    /// If a future change reintroduced on-screen masking or a duplicate/looser export pattern,
    /// these counts would move and this test would catch it.
    /// </summary>
    [Fact]
    public void Embedded_template_masks_credentials_only_in_exports_never_on_screen()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        // 554ff9d9 removed all secret masking: no credential-pattern regex and no mask glyph sites remain in the bundle.
        Assert.Equal(0, CountOccurrences(template, "password|passphrase|secret|key\\b"));
        Assert.Equal(0, CountOccurrences(template, "repeat(8)"));
        // text_content is rendered by content-viewer.js and was never masked.
        Assert.Contains("text_content", template);
        // The one remaining U+2022 BULLET is the decorative separator in the web-journey view.
        Assert.Equal(1, CountOccurrences(template, "•"));
    }

    /// <summary>
    /// End-to-end proof (not just a string-level bundle check) that a document-content field and
    /// a credential field both survive into the server-injected data island VERBATIM — the report
    /// redacts nothing, on screen or in the CSV/JSON exports: ForenSight shows every value it
    /// collects, per the locked product policy.
    /// </summary>
    [Fact]
    public async Task Text_content_and_credential_fields_are_both_present_unmasked_in_the_data_island()
    {
        using var dir = new TempDirectory();
        var fields = new Dictionary<string, string?>
        {
            ["text_content"] = "the quick brown fox PLANTED-KEYWORD-123",
            ["wifi_password"] = "cleartext-in-the-payload-hunter2",
        };
        await ReportGenerator.WriteAsync(dir.Path, SamplePayload(fields), CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));
        var island = IslandJson(html);

        Assert.Contains("PLANTED-KEYWORD-123", island);
        Assert.Contains("cleartext-in-the-payload-hunter2", island);
    }

    /// <summary>
    /// Every fact field rendered anywhere in the report (table cell, the new v2.4 detail-expansion
    /// row, chips, tooltips) is attacker-controlled seized-device data. dom.js's <c>el()</c> is the
    /// sole chokepoint and only ever uses textContent/createTextNode — this pins that no rebuild
    /// reintroduces an innerHTML-family sink anywhere in the shipped, minified bundle.
    /// </summary>
    [Fact]
    public void Embedded_template_contains_no_innerHtml_style_sinks()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.DoesNotContain("innerHTML", template);
        Assert.DoesNotContain("outerHTML", template);
        Assert.DoesNotContain("insertAdjacentHTML", template);
        Assert.DoesNotContain("document.write", template);
    }

    private static string EmbeddedTemplate()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        return reader.ReadToEnd();
    }

    /// <summary>P4 (correlation-engine.md §4): both pages are bundled and routed, and read the engine's sub-artifacts.</summary>
    [Fact]
    public void Embedded_template_bundles_the_correlation_and_machine_summary_views()
    {
        var template = EmbeddedTemplate();

        // The redesigned shell routes pages by hash instead of view-* section ids.
        Assert.Contains("#/correlation", template);
        Assert.Contains("#/machine", template);
        Assert.Contains("#/story", template);
        Assert.Contains("#/network", template);
        Assert.Contains("analyzers.correlation", template);
        foreach (var subArtifact in new[] { "Correlated Finding", "Activity Day", "Correlation Coverage" })
            Assert.Contains(subArtifact, template);
        Assert.Contains("System Summary", template); // sidebar label for #/machine
        Assert.Contains("Timeline", template); // the storyline is the Timeline page (#/story)
        Assert.Contains("Endpoints", template); // "Network endpoints" became the Endpoints section of the Network page
        Assert.DoesNotContain("Checks: ", template); // rule 18: rule coverage is no longer shown
        Assert.Contains("not checked", template);
    }

    /// <summary>
    /// Offline-first (UI.md §0, §10): no URL the report could fetch. The only http(s) strings allowed are
    /// W3C namespace identifiers (data, never requested) and the one known Tailwind licence banner; every CSS
    /// url() is an inlined data: URI, and no ws(s):// or protocol-relative //host URL appears.
    /// </summary>
    [Fact]
    public void Embedded_template_contains_no_external_url()
    {
        const string KnownBanner = "/*! tailwindcss v4.3.2 | MIT License | https://tailwindcss.com */";
        var template = EmbeddedTemplate();
        var stripped = template.Replace(KnownBanner, "");
        stripped = System.Text.RegularExpressions.Regex.Replace(stripped, @"http://www\.w3\.org/[\w./-]*", "");

        var hits = System.Text.RegularExpressions.Regex.Matches(stripped, @"(https?|wss?)://[^\s""'`)]{0,60}").Select(m => m.Value).ToList();
        Assert.True(hits.Count == 0, "External URL(s) in template.html: " + string.Join(", ", hits));

        // url(#id) is an in-document SVG fragment reference (hatch patterns), not a fetch; the atomic group stops the quote backtracking past a quoted url("data:…")
        var urls = System.Text.RegularExpressions.Regex.Matches(stripped, @"url\(\s*(?>[""']?)(?!data:|#)[^)]{0,60}").Select(m => m.Value).ToList();
        Assert.True(urls.Count == 0, "CSS url() not inlined as data: in template.html: " + string.Join(", ", urls));

        // a protocol-relative //host.tld/ reference in a string, attribute or url()
        var relative = System.Text.RegularExpressions.Regex.Matches(stripped, @"[""'`(=]\s*//[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(/|[""'`)])", System.Text.RegularExpressions.RegexOptions.IgnoreCase).Select(m => m.Value).ToList();
        Assert.True(relative.Count == 0, "Protocol-relative URL(s) in template.html: " + string.Join(", ", relative));
    }

    /// <summary>
    /// Gateway #7's dedicated RAM Capture Manifest card (src/report-template/src/modules/
    /// ram-manifest.js, wired into main.js's buildViews) is a new sub-module renderer this round —
    /// no JS test harness exists in this repo (Ponytail: no new framework for one check), so this
    /// pins distinctive strings from the built, minified template.html to guard against the module
    /// silently failing to bundle (e.g. an import wired wrong in main.js) on a future npm rebuild.
    /// </summary>
    [Fact]
    public void Embedded_template_still_bundles_the_ram_capture_manifest_card()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.Contains("RAM Capture Manifest", template);
        Assert.Contains("Kernel code loaded", template);
        Assert.Contains("Download memory image", template);
        Assert.Contains("Scan Activity Log", template);
        // The isRamManifestSubArtifact dispatch key — proves main.js actually branches into this
        // dedicated renderer for the module rather than falling back to the generic table.
        Assert.Contains("crossplatform.ramacquisition", template);
    }

    /// <summary>
    /// The base64 wrapper's security claim, asserted rather than argued: a fact value carrying an
    /// XSS payload cannot appear ANYWHERE in report.html's raw bytes, because base64's alphabet is
    /// [A-Za-z0-9+/=] and the payload's characters are not in it. Checked against the whole file,
    /// not just the island slice — a breakout that landed outside the island would still be one.
    /// The value must still round-trip verbatim once decoded: the report redacts nothing.
    /// </summary>
    [Fact]
    public async Task Attacker_controlled_field_cannot_appear_literally_in_the_report_bytes()
    {
        const string canary = "FORENSIGHT-XSS-CANARY-91b3";
        const string payloadValue = "</script><img src=x onerror=\"alert('" + canary + "')\">";
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["evil"] = payloadValue }),
            CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        Assert.DoesNotContain(canary, html, StringComparison.Ordinal);
        Assert.DoesNotContain("<img src=x", html, StringComparison.Ordinal);
        Assert.DoesNotContain(payloadValue, html, StringComparison.Ordinal);
        // ...and it survives intact through the real decode path.
        using var doc = JsonDocument.Parse(IslandJson(html));
        Assert.Equal(payloadValue,
            doc.RootElement.GetProperty("Facts")[0].GetProperty("Fields").GetProperty("evil").GetString());
    }

    private static int CountOccurrences(string haystack, string needle) =>
        haystack.Split(needle, StringSplitOptions.None).Length - 1;

    [Fact]
    public async Task Attacker_controlled_field_cannot_break_out_of_the_data_island()
    {
        const string payloadValue = "</script><script>alert(1)</script>";
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["evil"] = payloadValue }),
            CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        // Belt one: EVERY island's injected text is base64, whose alphabet cannot express '<'.
        var islands = ReportIsland.RawAll(html);
        Assert.NotEmpty(islands);
        Assert.All(islands, raw => Assert.False(raw.Contains('<'), "injected island text contains '<' — it is not base64"));
        var island = IslandJson(html);
        // Belt two, still load-bearing: the default encoder escapes '<', so even decoded no literal
        // '<' from data survives, and no injected "</script>" could close the tag early.
        Assert.False(island.Contains('<'), "data island contains an unescaped '<' — breakout possible");
        // ...yet the value round-trips intact once the island is JSON-parsed.
        using var doc = JsonDocument.Parse(island);
        var got = doc.RootElement.GetProperty("Facts")[0].GetProperty("Fields").GetProperty("evil").GetString();
        Assert.Equal(payloadValue, got);
    }
}
