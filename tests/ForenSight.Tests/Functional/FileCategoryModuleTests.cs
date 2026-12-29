using System.Diagnostics;
using System.Reflection;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// File Category Scanner (docs/decisions/file-category.md): catalog parsing, the Stage-2
/// magic-number confirm on synthetic headers, and the parent module's runtime-OS-gating
/// contract (§4). <see cref="FileCategoryEngine"/>'s root resolution ultimately bottoms out
/// in <see cref="BrowserHomes"/>, which resolves the REAL current-user home with no injection
/// seam (same limitation BrowserProfileDiscoveryTests documents) — so, mirroring
/// BrowserArtifactsModuleTests, the end-to-end module test forces a Windows-shaped HostOs on
/// this macOS test host: every Windows catalog path is built from
/// AppData/Roaming/AppData/Local under this Mac's real (non-Windows-shaped) home, so nothing
/// under it actually exists, and Environment.SpecialFolder.ProgramFiles* resolves to "" on
/// this CLR (verifying the NullIfEmpty guard added for exactly this case) — the real walk code
/// runs for real while touching zero genuine personal data.
/// </summary>
public sealed class FileCategoryModuleTests
{
    // ---- user file counts ----------------------------------------------------------------
    [Fact]
    public async Task User_file_counts_group_by_type_and_leave_program_folders_out()
    {
        using var home = new TempDirectory();
        void Put(string rel, string body = "x") { var f = Path.Combine(home.Path, rel); Directory.CreateDirectory(Path.GetDirectoryName(f)!); File.WriteAllText(f, body); }
        Put("Documents/a.pdf", "12345"); Put("Documents/deep/er/B.PDF"); Put("Documents/c.docx"); Put("Documents/noext"); Put("loose.xlsx");
        Put("Library/x.pdf"); Put("Documents/node_modules/y.pdf"); Put("Documents/.hidden/z.pdf"); Put("Documents/Tool.app/q.pdf"); Put("Documents/.DS_Store");

        var ctx = new CollectionContext { TargetPath = home.Path, OutputDirectory = Path.Combine(home.Path, "Documents", "report"), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.MacOS };
        Put("Documents/report/own.pdf");
        var facts = await UserFileCounts.RunAsync("m", new[] { home.Path }, ctx, default);

        Assert.Equal(new[] { "Documents/Other=1", "Documents/PDF=2", "Documents/Word=1", "Home folder/Excel=1" },
            facts.Where(f => f.SubArtifact == UserFileCounts.Sub).Select(f => $"{f.Fields["folder"]}/{f.Fields["file_type"]}={f.Fields["file_count"]}").Order(StringComparer.Ordinal));
        var listed = facts.Where(f => f.SubArtifact == UserFileCounts.FilesSub).ToDictionary(f => f.Fields["file_name"]!);
        Assert.Equal(new[] { "B.PDF", "a.pdf", "c.docx", "loose.xlsx", "noext" }, listed.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(("5", "PDF"), (listed["a.pdf"].Fields["size_bytes"], listed["a.pdf"].Fields["file_type"]));
        Assert.All(listed.Values, f => Assert.True(File.Exists(f.Fields["path"])));
        Assert.Equal("6", facts.Single(f => f.SubArtifact == UserFileCounts.Sub && f.Fields["file_type"] == "PDF").Fields["total_size_bytes"]);
    }

    // ---- catalog parsing -----------------------------------------------------------------
    [Fact]
    public void Embedded_catalog_covers_all_11_v1_categories_and_every_OS()
    {
        var context = NewContext(HostOs.MacOS);
        var rules = LoadEmbeddedOnly(context);

        var categories = rules.Select(r => r.Category).Distinct().ToList();
        Assert.Equal(11, categories.Count);

        // Every non-"any" rule OS actually appears somewhere — catches a catalog entry with a
        // typo'd "os" value that ParseOs would silently coerce to "any" via its default arm.
        Assert.Contains(rules, r => r.Os == RuleOs.Windows);
        Assert.Contains(rules, r => r.Os == RuleOs.MacOS);
        Assert.Contains(rules, r => r.Os == RuleOs.Linux);
        Assert.Contains(rules, r => r.Os == RuleOs.Any);
        Assert.True(rules.Count > 100, $"expected a substantial v1 catalog, got {rules.Count} rules.");
    }

    [Fact]
    public void ParseCatalog_maps_every_field_including_defaults()
    {
        const string json =
            """
            {
              "categories": [
                {
                  "category": "Test Category",
                  "rules": [
                    {
                      "app": "Full Rule",
                      "os": "linux",
                      "root": "system",
                      "systemBase": "opt",
                      "relativePath": "SomeApp",
                      "fileMask": "*.bin",
                      "recursive": true,
                      "entryKind": "directory",
                      "matchType": "extension",
                      "signature": "vmDisk",
                      "removableEligible": true
                    },
                    {
                      "app": "Minimal Rule",
                      "os": "any",
                      "root": "home"
                    }
                  ]
                }
              ]
            }
            """;

        var rules = FileCategoryCatalog.ParseCatalog(json);

        Assert.Equal(2, rules.Count);
        var full = rules.Single(r => r.App == "Full Rule");
        Assert.Equal("Test Category", full.Category);
        Assert.Equal(RuleOs.Linux, full.Os);
        Assert.Equal(RuleRoot.System, full.Root);
        Assert.Equal("opt", full.SystemBase);
        Assert.Equal("SomeApp", full.RelativePath);
        Assert.Equal("*.bin", full.FileMask);
        Assert.True(full.Recursive);
        Assert.Equal(RuleEntryKind.Directory, full.EntryKind);
        Assert.Equal("extension", full.MatchType);
        Assert.Equal("vmDisk", full.SignatureId);
        Assert.True(full.RemovableEligible);

        // Defaults for an intentionally sparse rule (dir-presence shorthand): recursive=false,
        // entryKind=file, matchType falls back to "path", removableEligible=false, no mask/signature.
        var minimal = rules.Single(r => r.App == "Minimal Rule");
        Assert.Equal(RuleOs.Any, minimal.Os);
        Assert.Equal(RuleRoot.Home, minimal.Root);
        Assert.Null(minimal.FileMask);
        Assert.False(minimal.Recursive);
        Assert.Equal(RuleEntryKind.File, minimal.EntryKind);
        Assert.Equal("path", minimal.MatchType);
        Assert.Null(minimal.SignatureId);
        Assert.False(minimal.RemovableEligible);
    }

    // ---- B1 regression (fix round): the two removable-media rules ("Wallet File (removable)",
    // "Ethereum Keystore (removable)") were nested inside the "Virtual Machine Disk Files"
    // category array in the catalog JSON, so a wallet found on removable media was emitted with
    // SubArtifact/category "Virtual Machine Disk Files". Prove both the catalog row AND the
    // actual emitted Fact (BuildFact) now carry "Crypto Wallet Files" through. ------------------
    [Fact]
    public void Removable_wallet_and_keystore_rules_are_catalogued_and_emitted_under_Crypto_Wallet_Files()
    {
        var rules = LoadEmbeddedOnly(NewContext(HostOs.MacOS));

        var walletRule = rules.Single(r => r.App == "Wallet File (removable)");
        var keystoreRule = rules.Single(r => r.App == "Ethereum Keystore (removable)");

        Assert.Equal("Crypto Wallet Files", walletRule.Category);
        Assert.Equal("Crypto Wallet Files", keystoreRule.Category);
        Assert.Equal(RuleRoot.Removable, walletRule.Root);
        Assert.Equal(RuleRoot.Removable, keystoreRule.Root);
        Assert.NotEqual("Virtual Machine Disk Files", walletRule.Category);
        Assert.NotEqual("Virtual Machine Disk Files", keystoreRule.Category);

        // Not just the catalog row — the emitted Fact's SubArtifact/"category" field is what
        // actually drives the report's category grouping, so prove BuildFact carries the fix
        // through for a genuine removable-media hit (a real SQLite-header wallet.dat).
        using var dir = new TempDirectory();
        var walletPath = Path.Combine(dir.Path, "wallet.dat");
        File.WriteAllBytes(walletPath, "SQLite format 3\0"u8.ToArray().Concat(new byte[16]).ToArray());

        var fact = InvokeBuildFact(walletRule, walletPath, RuleEntryKind.File, onRemovable: true, sourceVolume: "/Volumes/USBSTICK");

        Assert.Equal("Crypto Wallet Files", fact.SubArtifact);
        Assert.Equal("Crypto Wallet Files", fact.Fields["category"]);
        Assert.Equal("True", fact.Fields["onRemovableMedia"]);
    }

    private static Fact InvokeBuildFact(FileCategoryRule rule, string path, RuleEntryKind entryKind, bool onRemovable, string? sourceVolume)
    {
        var method = typeof(FileCategoryEngine).GetMethod("BuildFact", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FileCategoryEngine), "BuildFact");
        var fact = (Fact?)method.Invoke(null, new object?[] { "test.filecategory", rule, path, entryKind, onRemovable, sourceVolume });
        Assert.NotNull(fact);
        return fact!;
    }

    // ---- M2 regression (fix round): CompilePattern built regexes with no MatchTimeout, and a
    // Lab-Mode override rule with a pathological "regex:" mask (classic nested-quantifier
    // catastrophic backtracking) matched against a crafted filename would hang the walk thread
    // indefinitely. A bounded matchTimeout must turn that into a fast RegexMatchTimeoutException
    // instead. ------------------------------------------------------------------------------
    [Fact]
    public void CompilePattern_bounds_a_catastrophic_backtracking_regex_with_a_match_timeout()
    {
        var compile = typeof(FileCategoryEngine).GetMethod("CompilePattern", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FileCategoryEngine), "CompilePattern");

        var pattern = (Regex)compile.Invoke(null, new object[] { "regex:^(a+)+$" })!;

        // Classic ReDoS trigger for a nested-quantifier pattern: a long run of 'a's followed by
        // a character that can never complete the match, forcing exponential backtracking
        // absent a bounded timeout — reproduced exactly as the finding described it.
        var pathological = new string('a', 40) + "!";

        var sw = Stopwatch.StartNew();
        var ex = Record.Exception(() => pattern.IsMatch(pathological));
        sw.Stop();

        Assert.IsType<RegexMatchTimeoutException>(ex);
        // Generous bound (the fix uses a 1s matchTimeout) — unbounded, 40 'a's against this
        // pattern is far beyond a human timescale; completing well under 5s here proves the
        // timeout is actually wired into the compiled Regex, not merely present in source.
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"regex match took {sw.Elapsed} — timeout not applied.");
    }

    // ---- Stage-2 magic-number confirm (docs/decisions/file-category.md §5 #1) --------------
    [Fact]
    public void FileSignatures_confirms_a_genuine_sqlite_header_and_rejects_a_renamed_text_file()
    {
        using var dir = new TempDirectory();

        var realSqlite = Path.Combine(dir.Path, "wallet.dat");
        File.WriteAllBytes(realSqlite, "SQLite format 3\0"u8.ToArray().Concat(new byte[16]).ToArray());

        // The exact evasion Stage-2 exists to catch: a plain-text file renamed to look like a
        // wallet.dat. Stage-1 (filename match) would still flag it; Stage-2 must say "no".
        var renamedText = Path.Combine(dir.Path, "not-really-a-wallet.dat");
        File.WriteAllText(renamedText, "just a renamed text file, not a real wallet");

        Assert.True(FileSignatures.Verify("walletDb", realSqlite));
        Assert.False(FileSignatures.Verify("walletDb", renamedText));
    }

    [Fact]
    public void FileSignatures_confirms_berkeley_db_header_for_legacy_wallet_dat()
    {
        using var dir = new TempDirectory();
        var berkeleyWallet = Path.Combine(dir.Path, "wallet.dat");
        var header = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x62, 0x31, 0x05, 0x00 }.Concat(new byte[24]).ToArray();
        File.WriteAllBytes(berkeleyWallet, header);

        Assert.True(FileSignatures.Verify("walletDb", berkeleyWallet));
    }

    [Fact]
    public void FileSignatures_returns_null_for_an_unknown_signature_id_or_a_vanished_file()
    {
        Assert.Null(FileSignatures.Verify("not-a-real-signature-id", "/does/not/matter"));

        using var dir = new TempDirectory();
        var missing = Path.Combine(dir.Path, "gone.dat");
        Assert.Null(FileSignatures.Verify("walletDb", missing));
    }

    // ---- parent module: runtime OS gating + real-run safety (§4) --------------------------
    [Fact]
    public async Task CollectAsync_returns_empty_and_logs_nothing_on_an_unsupported_host()
    {
        var context = NewContext(HostOs.Unknown);

        var facts = await new FileCategoryModule().CollectAsync(context, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(context.Footprint.Snapshot());
    }

    [Fact]
    public async Task CollectAsync_runs_the_real_walk_for_a_supported_OS_without_throwing_or_touching_real_data()
    {
        // Windows-shaped catalog paths resolved against THIS Mac's real home — same "exercise
        // the real code path, touch zero simulated case data" technique BrowserArtifactsModuleTests
        // established for this dev host. Unlike the browser module, this must NOT assert a fully
        // empty result: several catalog rules (Dropbox/OneDrive/iCloud Drive/Nextcloud) are
        // deliberately home-TOP-LEVEL, not namespaced under "AppData" — that is genuinely where
        // Dropbox lives on a real Windows install too — so if this dev machine happens to run
        // real Dropbox (it does), the Windows rule set legitimately, correctly matches it. What
        // must never happen is a match resolved off a relative "" base — that would mean
        // ResolveSystemBase's NullIfEmpty guard regressed and the walk crawled the test process's
        // own working directory. Asserted as "every path is fully qualified and outside the working
        // directory" rather than "no path contains AppData": on a real Windows host an AppData match
        // is the correct answer (a genuine Electrum/Exodus/Cryptomator install lives exactly there),
        // so the old assertion failed on Windows for doing its job. Found on the VM, 2026-08-15.
        var context = NewContext(HostOs.Windows);

        var facts = await new FileCategoryModule().CollectAsync(context, CancellationToken.None);

        var cwd = Directory.GetCurrentDirectory();
        // Only walk-produced facts carry a path. The post-walk intelligence stage also emits
        // account, torrent and posture facts that legitimately have none, so this filters rather
        // than indexing — the claim under test is about the paths the walk DID produce.
        foreach (var path in facts.Select(f => f.Fields.GetValueOrDefault("path")).Where(p => !string.IsNullOrEmpty(p)).Select(p => p!))
        {
            Assert.True(Path.IsPathFullyQualified(path), $"catalog walk produced a relative path: '{path}'");
            Assert.False(path.StartsWith(cwd, StringComparison.Ordinal), $"catalogue walk crawled its own working directory: '{path}'");
        }

        // The upfront Stage-1/Stage-2 disclosure must still fire regardless of hit count — it is
        // a MECHANISM disclosure ("this is how the module reads files"), not a per-hit one.
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("Stage-1 name/path matching"));
    }

    /// <summary>The walk is catalog-driven and never crawls --target. Measured on the Linux VM
    /// 2026-08-17: pointing --target at a directory full of planted files returned zero facts with
    /// nothing in the footprint saying the target had not been searched — an operator reads that as
    /// "nothing there". The scope line must name the roots AND state the --target exclusion.</summary>
    [Fact]
    public async Task CollectAsync_discloses_its_scope_and_that_target_is_not_walked()
    {
        var context = NewContext(HostOs.Linux);

        await new FileCategoryModule().CollectAsync(context, CancellationToken.None);

        var scope = Assert.Single(context.Footprint.Snapshot(), e => e.Detail.StartsWith("File Categories scope:", StringComparison.Ordinal));
        Assert.Contains("from the catalogue exist on this host", scope.Detail);
        Assert.Contains("is not itself walked by this", scope.Detail);
        Assert.Contains(context.TargetPath, scope.Detail);
    }

    [Fact]
    public async Task CollectAsync_facts_are_all_System_Context_Metric_never_pre_scored()
    {
        // §6.1: collectors never emit ThreatAnomaly — that is the analyzer's promotion to make.
        // Runs against the real macOS host so any genuinely-installed app on this dev machine
        // (if one happens to match a catalog rule) still proves the classification contract on
        // real facts, not just an empty result.
        var context = NewContext(HostOs.MacOS);

        var facts = await new FileCategoryModule().CollectAsync(context, CancellationToken.None);

        Assert.All(facts, f => Assert.Equal(FactClassification.SystemContextMetric, f.Classification));
        Assert.All(facts, f => Assert.Equal("crossplatform.filecategory", f.ModuleId));
    }

    // ---- per-OS catalog gating (docs/decisions/file-category.md §5 #9 "per-OS catalog sections
    // return empty + yield cleanly on the wrong OS") — FileCategoryEngine.MatchesHost is the
    // exact filter ScanAsync applies before ANY root is resolved/walked (engine line 42), so
    // exercising it directly via reflection is a fast, deterministic proof that a Windows-only
    // rule can never reach the walker on macOS/Linux and vice versa, independent of whatever
    // happens to exist on this dev host's real filesystem. -------------------------------------
    // RuleOs is internal (InternalsVisibleTo covers this test assembly, but a PUBLIC xUnit
    // [Theory] method still can't expose an internal type in its own signature) — InlineData
    // carries the rule-os name as a string and the method parses it to the real enum.
    [Theory]
    [InlineData("windows", HostOs.Windows, true)]
    [InlineData("windows", HostOs.MacOS, false)]
    [InlineData("windows", HostOs.Linux, false)]
    [InlineData("macos", HostOs.MacOS, true)]
    [InlineData("macos", HostOs.Windows, false)]
    [InlineData("linux", HostOs.Linux, true)]
    [InlineData("linux", HostOs.MacOS, false)]
    [InlineData("any", HostOs.Windows, true)]
    [InlineData("any", HostOs.MacOS, true)]
    [InlineData("any", HostOs.Linux, true)]
    public void MatchesHost_gates_a_rule_to_exactly_its_declared_os_or_Any(string ruleOsName, HostOs hostOs, bool expected)
    {
        var ruleOs = Enum.Parse<RuleOs>(ruleOsName, ignoreCase: true);
        var matches = (bool)InvokeMatchesHost(ruleOs, hostOs)!;
        Assert.Equal(expected, matches);
    }

    [Fact]
    public void Embedded_catalog_filtered_for_macOS_contains_no_windows_only_rule_and_vice_versa()
    {
        var context = NewContext(HostOs.MacOS);
        var rules = LoadEmbeddedOnly(context);

        var applicableToMac = rules.Where(r => (bool)InvokeMatchesHost(r.Os, HostOs.MacOS)!).ToList();
        var applicableToWindows = rules.Where(r => (bool)InvokeMatchesHost(r.Os, HostOs.Windows)!).ToList();

        Assert.DoesNotContain(applicableToMac, r => r.Os == RuleOs.Windows);
        Assert.DoesNotContain(applicableToMac, r => r.Os == RuleOs.Linux);
        Assert.DoesNotContain(applicableToWindows, r => r.Os == RuleOs.MacOS);
        // Sanity: the catalog really does carry macOS-only rules that got excluded above, so
        // this isn't vacuously true because the filter matched everything.
        Assert.Contains(rules, r => r.Os == RuleOs.MacOS);
        Assert.Contains(rules, r => r.Os == RuleOs.Windows);
    }

    private static object? InvokeMatchesHost(RuleOs ruleOs, HostOs hostOs)
    {
        var method = typeof(FileCategoryEngine).GetMethod("MatchesHost", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FileCategoryEngine), "MatchesHost");
        return method.Invoke(null, new object[] { ruleOs, hostOs });
    }

    // ---- Lab-Mode external catalog override (docs/decisions/file-category.md §5 #3) — a bad or
    // missing override must degrade to embedded-only, never crash, never partially merge, and
    // must never even be consulted outside Lab Mode. The env var is scoped to this test class
    // only (no other suite reads FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE) and every test
    // restores it in a finally, so this is safe under xUnit's default "sequential within a
    // class" execution. -------------------------------------------------------------------------
    private const string OverrideEnvVar = "FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE";

    [Fact]
    public void Load_in_LabMode_merges_a_valid_external_override_catalog_onto_the_embedded_set()
    {
        using var dir = new TempDirectory();
        var overridePath = Path.Combine(dir.Path, "override.json");
        File.WriteAllText(overridePath,
            """
            { "categories": [ { "category": "Lab Injected", "rules": [
                { "app": "Injected Tool", "os": "any", "root": "home" }
            ] } ] }
            """);

        var baselineCount = LoadEmbeddedOnly(NewContext(HostOs.MacOS)).Count;

        RunWithOverrideEnvVar(overridePath, () =>
        {
            var context = NewContext(HostOs.MacOS, labMode: true);
            var rules = FileCategoryCatalog.Load("test.filecategory", context);

            Assert.Equal(baselineCount + 1, rules.Count);
            Assert.Contains(rules, r => r.App == "Injected Tool" && r.Category == "Lab Injected");
            Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("merged 1 rule"));
        });
    }

    [Fact]
    public void Load_in_LabMode_with_malformed_override_json_fails_safe_to_embedded_only_and_logs_footprint()
    {
        using var dir = new TempDirectory();
        var overridePath = Path.Combine(dir.Path, "hostile.json");
        // Deliberately hostile: truncated/invalid JSON, not merely an empty schema — this must
        // hit the JsonException catch, not silently parse into a partial rule set.
        File.WriteAllText(overridePath, "{ \"categories\": [ { \"category\": \"Broken\", NOT VALID JSON");

        var baselineCount = LoadEmbeddedOnly(NewContext(HostOs.MacOS)).Count;

        RunWithOverrideEnvVar(overridePath, () =>
        {
            var context = NewContext(HostOs.MacOS, labMode: true);

            var rules = FileCategoryCatalog.Load("test.filecategory", context);

            // Fail-safe: exactly the embedded set, nothing partially merged, nothing thrown.
            Assert.Equal(baselineCount, rules.Count);
            Assert.Contains(context.Footprint.Snapshot(),
                e => e.Detail.Contains("failed to load") && e.Detail.Contains(overridePath));
        });
    }

    [Fact]
    public void Load_in_LabMode_with_a_missing_override_path_fails_safe_to_embedded_only()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), "forensight-does-not-exist-" + Guid.NewGuid().ToString("N") + ".json");
        var baselineCount = LoadEmbeddedOnly(NewContext(HostOs.MacOS)).Count;

        RunWithOverrideEnvVar(missingPath, () =>
        {
            var context = NewContext(HostOs.MacOS, labMode: true);

            var ex = Record.Exception(() => FileCategoryCatalog.Load("test.filecategory", context));

            Assert.Null(ex);
            var rules = FileCategoryCatalog.Load("test.filecategory", context);
            Assert.Equal(baselineCount, rules.Count);
        });
    }

    [Fact]
    public void Load_ignores_override_env_var_entirely_when_not_in_LabMode()
    {
        using var dir = new TempDirectory();
        var overridePath = Path.Combine(dir.Path, "override.json");
        File.WriteAllText(overridePath,
            """
            { "categories": [ { "category": "Lab Injected", "rules": [
                { "app": "Should Never Appear", "os": "any", "root": "home" }
            ] } ] }
            """);

        var baselineCount = LoadEmbeddedOnly(NewContext(HostOs.MacOS)).Count;

        RunWithOverrideEnvVar(overridePath, () =>
        {
            var context = NewContext(HostOs.MacOS, labMode: false); // Live Triage — override must be ignored
            var rules = FileCategoryCatalog.Load("test.filecategory", context);

            Assert.Equal(baselineCount, rules.Count);
            Assert.DoesNotContain(rules, r => r.App == "Should Never Appear");
            Assert.Empty(context.Footprint.Snapshot());
        });
    }

    private static void RunWithOverrideEnvVar(string path, Action body)
    {
        var previous = Environment.GetEnvironmentVariable(OverrideEnvVar);
        Environment.SetEnvironmentVariable(OverrideEnvVar, path);
        try { body(); }
        finally { Environment.SetEnvironmentVariable(OverrideEnvVar, previous); }
    }

    // ---- Stage-2 signature confirm — bounds + failure modes (docs/decisions/file-category.md
    // §5 #1: "bounded 32-byte reads", never a full-file read) ---------------------------------
    [Fact]
    public void FileSignatures_returns_false_not_null_for_a_zero_byte_or_truncated_header_file()
    {
        using var dir = new TempDirectory();

        var zeroByte = Path.Combine(dir.Path, "empty.dat");
        File.WriteAllBytes(zeroByte, Array.Empty<byte>());
        Assert.False(FileSignatures.Verify("walletDb", zeroByte));

        var truncated = Path.Combine(dir.Path, "truncated.dat");
        File.WriteAllBytes(truncated, new byte[] { 0x53, 0x51 }); // 2 bytes, shorter than every candidate magic
        Assert.False(FileSignatures.Verify("walletDb", truncated));
    }

    [Fact]
    public void FileSignatures_confirms_vmdk_sparse_header_and_rejects_a_decoy_vmdk()
    {
        using var dir = new TempDirectory();

        var realVmdk = Path.Combine(dir.Path, "real.vmdk");
        File.WriteAllBytes(realVmdk, "KDMV"u8.ToArray().Concat(new byte[28]).ToArray());
        Assert.True(FileSignatures.Verify("vmDisk", realVmdk));

        var decoyVmdk = Path.Combine(dir.Path, "decoy.vmdk");
        File.WriteAllText(decoyVmdk, "just a text file renamed to look like a VM disk image");
        Assert.False(FileSignatures.Verify("vmDisk", decoyVmdk));
    }

    [Fact]
    public void FileSignatures_reads_a_bounded_header_and_still_confirms_a_genuine_match_in_a_large_file()
    {
        // Read-cap proxy (no timing assertion): Verify uses a single stackalloc'd 32-byte
        // buffer and ONE Stream.Read call (FileSignatures.cs), which structurally cannot pull
        // more than HeaderReadBytes off disk regardless of file size. An 8 MB file whose magic
        // sits only in the first 32 bytes still resolving correctly demonstrates the header
        // check never needed (and never attempted) the rest of the body.
        using var dir = new TempDirectory();
        var big = Path.Combine(dir.Path, "big-wallet.dat");
        using (var fs = new FileStream(big, FileMode.Create, FileAccess.Write))
        {
            fs.Write("SQLite format 3\0"u8);
            fs.Write(new byte[16]); // pad past HeaderReadBytes
            fs.SetLength(8 * 1024 * 1024); // 8 MB total, rest unwritten/sparse
        }

        Assert.Equal(32, FileSignatures.HeaderReadBytes);
        Assert.True(FileSignatures.Verify("walletDb", big));
    }

    // ---- CategoryIntelligence.EnsureConsistentRecordTypePerSubArtifact --------------------------
    // The regression: a sub-artifact with SOME stamped facts and SOME unstamped ones collapses the
    // report's per-shape split back to one blank-heavy table. The fix must catch this regardless of
    // which appended fact set (including one appended after any single call site) carries the stamp.
    [Fact]
    public void EnsureConsistentRecordType_stamps_unstamped_facts_in_a_mixed_sub_artifact()
    {
        var walkFact = MakeFact("Cloud-Sync"); // no record_type, like the generic walk
        var stampedLate = MakeFact("Cloud-Sync", recordType: "cloud account"); // appended AFTER any single call site

        var result = CategoryIntelligence.EnsureConsistentRecordTypePerSubArtifact(new[] { walkFact, stampedLate });

        Assert.Equal(2, result.Count);
        Assert.All(result, f => Assert.True(f.Fields.ContainsKey("record_type")));
        Assert.Equal("installed item", result.Single(f => f.Fields["record_type"] != "cloud account").Fields["record_type"]);
        Assert.Equal("cloud account", result.Single(f => f.Fields["record_type"] == "cloud account").Fields["record_type"]);
    }

    [Fact]
    public void EnsureConsistentRecordType_leaves_an_untouched_sub_artifact_unstamped()
    {
        var facts = new[] { MakeFact("Crypto Wallet Files"), MakeFact("Crypto Wallet Files") };

        var result = CategoryIntelligence.EnsureConsistentRecordTypePerSubArtifact(facts);

        Assert.All(result, f => Assert.False(f.Fields.ContainsKey("record_type")));
    }

    [Fact]
    public void EnsureConsistentRecordType_never_relabels_an_already_stamped_fact()
    {
        var already = MakeFact("Dark-Web Apps", recordType: "tor configuration");
        var unstamped = MakeFact("Dark-Web Apps");

        var result = CategoryIntelligence.EnsureConsistentRecordTypePerSubArtifact(new[] { already, unstamped });

        Assert.Equal("tor configuration", result.Single(f => f == already).Fields["record_type"]);
    }

    private static Fact MakeFact(string subArtifact, string? recordType = null)
    {
        var fields = new Dictionary<string, string?> { ["path"] = "/some/path" };
        if (recordType is not null)
            fields["record_type"] = recordType;
        return new Fact("test.filecategory", subArtifact, FactClassification.SystemContextMetric, fields);
    }

    // ---- helpers ----------------------------------------------------------------------------
    private static IReadOnlyList<FileCategoryRule> LoadEmbeddedOnly(CollectionContext context) =>
        FileCategoryCatalog.Load("test.filecategory", context); // LabMode=false on NewContext → embedded only

    private static CollectionContext NewContext(HostOs hostOs, bool labMode = false)
    {
        // File Categories never reads TargetPath (it discovers its own roots, like Browser
        // Artifacts) and never writes to OutputDirectory directly — a shared placeholder is fine.
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            HomeDirectoryOverride = Path.Combine(placeholder, "forensight-no-such-home"),   // never count the developer's own files
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = hostOs,
            LabMode = labMode,
        };
    }
}
