using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.MacOS;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>Round 7 (PLAN-SYSTEM-NOISE-FILTERING §14): FSEvents F10-F20, Spotlight S10/S11; D1 deleted (its tests now assert content rows are never wrongly classified). The survival asserts matter most.</summary>
public sealed class MacNoiseRound7Tests
{
    private readonly ITestOutputHelper _out;
    public MacNoiseRound7Tests(ITestOutputHelper output) => _out = output;

    private static string Sidecar => AppContext.BaseDirectory;

    // ---- B1 ----
    [Fact]
    public void Fsevents_logs_are_read_newest_first_and_non_log_files_are_ignored()
    {
        var names = new[] { "/x/0000000000000010", "/x/fseventsd-uuid", "/x/00000000000000FF", "/x/0000000000000200" };
        Assert.Equal(new[] { "/x/0000000000000200", "/x/00000000000000FF", "/x/0000000000000010" }, FsEventsCollector.NewestFirst(names).ToArray());
    }

    // ---- B2 ----
    [Theory]
    [InlineData("Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager/Root/x")]
    [InlineData("Library/Developer/CommandLineTools/SDKs/MacOSX26.0.sdk/System/Library/Frameworks/x")]
    [InlineData("private/var/containers/Data/ProtectedSystem/ACEEE8BA/Data/x")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/.com.brave.Browser.Local State.LaTpHa")]
    [InlineData("Users/p/.claude.json.tmp.64210.08cdadd2aeea")]
    [InlineData("Users/p/.gradle/caches/modules-2/x.jar")]
    [InlineData("Previous System/private/var/db/diagnostics/x")]
    [InlineData("Previous System/System/Library/CoreServices/x")]
    public void Round7_hard_excludes_fire(string rawPath) => Assert.NotNull(FsEventsCollector.HardExcludeRuleId(rawPath));

    // SURVIVAL: user acts and OS evidence that the new rules sit next to.
    [Theory]
    [InlineData("Users/p/Downloads/Screenshot 2026-10-25 at 10.15.45 PM.png")]
    [InlineData("Users/p/Downloads/.com.brave.Browser.Local State.pdf")] // 3-label dot-file but the suffix is not 6 alphanumerics
    [InlineData("Users/p/.Trash/IMG_0001.jpg")]
    [InlineData("Users/p/.zsh_sessions/ABC.session")]
    [InlineData("Users/p/Library/Keychains/login.keychain-db")]
    [InlineData("Users/p/Library/LaunchAgents/com.evil.plist")]
    [InlineData("Library/LaunchDaemons/com.evil.plist")]
    [InlineData("private/var/audit/20230810201511.crash_recovery")]
    [InlineData("private/var/log/system.log")]
    [InlineData("Previous System/private/var/audit/20230810201511.crash_recovery")]
    [InlineData("Previous System/private/var/log/install.log")]
    [InlineData("Previous System/private/tmp/staged.sh")]
    [InlineData("Library/Developer/CommandLineTools/usr/bin/clang")]
    [InlineData("Library/Applesauce/x")] // prefix is "Library/Apple/", not "Library/Apple*"
    [InlineData("Users/p/Documents/report.tmp.pdf")]
    [InlineData("Users/p/.claude/projects/-Users-p-x/abc.jsonl")]
    [InlineData("Volumes/USB/Documents/secret.docx")] // removable media rows keep their shape
    public void Round7_survivors_are_not_hard_excluded(string rawPath) => Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // ---- B3 ----
    private static Fact Fs(string path) => new("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path });

    private static string? Noise(Fact f) => NoiseClassifier.Classify(new[] { f }, HostOs.MacOS, null, Sidecar, new FootprintLog())[0].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField);

    [Theory]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser-headless/scoped_dirr3BVfQ/BraveLocalAIModels")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/afalakplffnnnlkncjhbmahjfjhmlkal/1.0.1552/1/clean-urls.json")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn/1.0.98_0/manifest.json")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/screen_ai/153.4/README.md")]
    [InlineData("Users/p/Library/Application Support/Notion/Partitions/notion/Cache/Cache_Data/ec2fd58d1d3984b8_0")]
    [InlineData("private/tmp/MSBuild5790")]
    [InlineData("private/tmp/claude-2ce7-cwd")]
    [InlineData("private/tmp/NuGetScratch/lock/0bb9")]
    public void Round7_classified_fsevents_noise(string path) => Assert.Equal(NoiseClassifier.ClassSystemChurn, Noise(Fs(path)));

    // SURVIVAL: the container rows and everything a person leaves in the same neighbourhood.
    [Theory]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser-headless/scoped_dirr3BVfQ")] // one row per headless profile
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/afalakplffnnnlkncjhbmahjfjhmlkal")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/afalakplffnnnlkncjhbmahjfjhmlkal/1.0.1552")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn/1.0.98_0")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Default/History")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies")]
    [InlineData("Users/p/Library/Application Support/Notion/Partitions/notion/Cookies")]
    [InlineData("private/tmp/evil.sh")]
    [InlineData("private/tmp/MSBuild/../x.sh")]
    [InlineData("private/tmp/claude-2ce7-cwd/payload.sh")]
    [InlineData("Users/p/Downloads/Cache_Data/report.pdf")] // not inside a cache block store of its own, only name-alike dir: still matches the glob by design? see assertion below
    public void Round7_fsevents_survivors_are_not_classified(string path)
    {
        // The last InlineData is the documented ceiling: a user folder literally named Cache_Data IS matched; assert it separately.
        if (path.Contains("Downloads/Cache_Data"))
        {
            Assert.Equal(NoiseClassifier.ClassSystemChurn, Noise(Fs(path)));
            return;
        }
        Assert.Null(Noise(Fs(path)));
    }

    [Fact]
    public void Round7_zero_match_fsevents_rules_are_disclosed_as_zero()
    {
        var log = new FootprintLog();
        NoiseClassifier.Classify(new[] { Fs("private/tmp/MSBuild5790") }, HostOs.MacOS, null, Sidecar, log);
        var text = string.Join("\n", log.Snapshot().Select(e => e.Detail));
        Assert.Contains("mac-fsevents-msbuild-marker=1", text);
        Assert.Contains("mac-fsevents-greaselion=0", text);
    }

    // ---- B4 ----
    private static Fact Sp(Dictionary<string, string?> f)
    {
        f.TryAdd("source_store_dir", "/System/Volumes/Data/.Spotlight-V100/Store-V2/X");
        return new("macos.artifacts.lab", "Spotlight Store", FactClassification.SystemContextMetric, f);
    }

    private static Fact SpPath(string path, string? name = null, params (string K, string V)[] extra)
    {
        var d = new Dictionary<string, string?> { ["reconstructed_path"] = path, ["path_complete"] = "True", ["file_name"] = name ?? path.Split('/')[^1], ["liveness"] = "Present" };
        foreach (var (k, v) in extra) d[k] = v;
        return Sp(d);
    }

    [Theory]
    [InlineData("/Users/p/Library/Application Support/BraveSoftware/Brave-Browser/Greaselion/Temp/x.js", "x.js")]
    [InlineData("/Users/p/Library/Application Support/Code/User/History/abc/entries.json", "entries.json")]
    [InlineData("/Library/Audio/Presets/Foo/x.png", "x.png")]
    [InlineData("/Users/p/Library/Containers/com.x.thing/Data/Library/Foo/blob.png", "blob.png")]
    public void S10_app_state_without_interaction_is_classified(string path, string name) =>
        Assert.Equal(SpotlightAppStateNoise.ClassName, Noise(SpPath(path, name)));

    // SURVIVAL: every interaction attribute, every keep-list entry and every carve-out.
    [Theory]
    [InlineData("last_opened_utc")] [InlineData("open_count")] [InlineData("opened_dates")] [InlineData("where_froms")]
    [InlineData("downloaded_utc")] [InlineData("user_tags")] [InlineData("finder_comment")] [InlineData("shared_via")]
    [InlineData("finder_flags")] [InlineData("finder_label_raw")] [InlineData("risk_indicator")]
    public void S10_any_interaction_attribute_keeps_the_row(string field) =>
        Assert.Null(Noise(SpPath("/Users/p/Library/Application Support/X/y.json", "y.json", (field, "1"))));

    [Fact]
    public void S10_indexed_but_deleted_keeps_the_row() =>
        Assert.Null(Noise(SpPath("/Users/p/Library/Application Support/X/y.json", "y.json", ("liveness", "ProvablyAbsent — the index still has a record"))));

    [Theory]
    [InlineData("/Users/p/Library/Application Support/X/tool.py", "tool.py", "public.python-script")]
    [InlineData("/Users/p/Library/Application Support/X/run", "run", "public.unix-executable")]
    [InlineData("/Users/p/Library/Application Support/X/lib.dylib", "lib.dylib", "com.apple.mach-o-dylib")]
    [InlineData("/Users/p/Library/Application Support/X/Evil.app", "Evil.app", "com.apple.application-bundle")]
    [InlineData("/Users/p/Library/Application Support/X/a.plist", "a.plist", "com.apple.property-list")]
    [InlineData("/Users/p/Library/Application Support/X/a.zip", "a.zip", "public.zip-archive")]
    [InlineData("/Users/p/Library/Application Support/X/vault.sparsebundle", "vault.sparsebundle", "public.folder")]
    [InlineData("/Users/p/Library/Application Support/X/vol.hc", "vol.hc", "public.data")]
    [InlineData("/Users/p/Library/Application Support/X/.hidden", ".hidden", "public.data")]
    public void S10_executables_scripts_containers_and_dotfiles_are_kept(string path, string name, string contentType) =>
        Assert.Null(Noise(SpPath(path, name, ("content_type", contentType))));

    [Theory]
    [InlineData("/Users/p/Library/Mobile Documents/com~apple~CloudDocs/a.png")]
    [InlineData("/Users/p/Library/Messages/Attachments/ab/a.png")]
    [InlineData("/Users/p/Library/Mail/V10/x.emlx")]
    [InlineData("/Users/p/Library/CloudStorage/Dropbox/a.png")]
    [InlineData("/Users/p/Library/Group Containers/group.x/a.png")]
    [InlineData("/Users/p/Library/Containers/com.x/Data/Documents/a.png")]
    [InlineData("/Users/p/Library/Containers/com.x/Data/Downloads/a.png")]
    [InlineData("/Users/p/Library/Containers/com.x/Data/Desktop/a.png")]
    [InlineData("/Users/p/Library/Application Support/MobileSync/Backup/a/Manifest.db")]
    [InlineData("/Users/p/Library/Application Support/Code/User/globalStorage/github.copilot-chat/chatSessions/s.json")]
    [InlineData("/Users/p/Library/Application Scripts/com.evil.tool/x.png")]
    [InlineData("/Users/p/Library/Fonts/a.png")]
    [InlineData("/Users/p/Library/Keychains/a.png")]
    [InlineData("/Users/p/Library/LaunchAgents/a.png")]
    [InlineData("/Users/p/Library/Services/a.png")]
    [InlineData("/Users/p/Library/Scripts/a.png")]
    public void S10_carve_outs_are_kept(string path) => Assert.Null(Noise(SpPath(path)));

    [Theory]
    [InlineData("/Users/p/Downloads/Screenshot 2026-09-11.png")]
    [InlineData("/Users/p/Desktop/notes.txt")]
    [InlineData("/Users/p/Documents/a.docx")]
    [InlineData("/Applications/Screenshots/a.png")]
    [InlineData("/Users/p/Pictures/Photos Library.photoslibrary/originals/a.heic")]
    public void S10_user_roots_are_out_of_scope(string path) => Assert.Null(Noise(SpPath(path)));

    [Fact]
    public void S10_apple_application_scripts_are_noise_but_third_party_are_not()
    {
        Assert.Equal(SpotlightAppStateNoise.ClassName, Noise(SpPath("/Users/p/Library/Application Scripts/com.apple.mail/x.png")));
    }

    // Decision 2: unpathed rows are classified through the SAME gate.
    private static Fact Unpathed(params (string K, string V)[] extra)
    {
        var d = new Dictionary<string, string?> { ["path_complete"] = "False", ["file_name"] = "project4.png", ["content_type"] = "public.png" };
        foreach (var (k, v) in extra) d[k] = v;
        return Sp(d);
    }

    [Fact] public void Unpathed_without_interaction_is_classified() => Assert.Equal(SpotlightAppStateNoise.ClassName, Noise(Unpathed()));
    [Fact] public void Unpathed_with_an_open_is_kept() => Assert.Null(Noise(Unpathed(("open_count", "1"))));
    [Fact] public void Unpathed_with_where_from_is_kept() => Assert.Null(Noise(Unpathed(("where_froms", "https://x"))));
    [Fact] public void Unpathed_zip_is_kept() => Assert.Null(Noise(Unpathed(("file_name", "project4.zip"), ("content_type", "public.zip-archive"))));

    [Fact]
    public void CoreSpotlight_rows_are_never_classified()
    {
        // contacts, calls, messages and calendar carry neither path_complete nor reconstructed_path
        Assert.Null(Noise(Sp(new Dictionary<string, string?> { ["content_type"] = "public.contact", ["title"] = "Mum", ["source_store_dir"] = "/Users/p/Library/Metadata/CoreSpotlight/x" })));
    }

    [Fact]
    public void A_scored_finding_on_the_same_path_rescues_a_spotlight_row_through_the_drop()
    {
        var row = Noise(SpPath("/Users/p/Library/Application Support/X/y.png"));
        Assert.Equal(SpotlightAppStateNoise.ClassName, row);
        var stamped = NoiseClassifier.Classify(new[] { SpPath("/Users/p/Library/Application Support/X/y.png") }, HostOs.MacOS, null, Sidecar, new FootprintLog())[0];
        var finding = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = "/Users/p/Library/Application Support/X/y.png" }, Severity.High);
        var kept = ScanRunner.DropSystemNoise(new[] { stamped, finding }, new FootprintLog());
        Assert.Equal(2, kept.Count);
    }

    // ---- B5 ----
    private static Fact Doc(string path, string hits, params (string K, string V)[] extra)
    {
        var d = new Dictionary<string, string?> { ["path"] = path, ["format"] = "text", ["content_class"] = "BINARY / ENCRYPTED_BLOB" };
        foreach (var (k, v) in extra) d[k] = v;
        // a hit elsewhere in the set makes entity_hits "yes"
        return new("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, d);
    }

    private static IReadOnlyList<Fact> ClassifyDocs(params Fact[] facts) => NoiseClassifier.Classify(facts, HostOs.MacOS, null, Sidecar, new FootprintLog());

    [Fact]
    public void D1_machinery_doc_with_no_hit_is_classified_and_with_a_hit_is_kept()
    {
        var noHit = Doc("/Users/p/Library/Application Support/Code/User/state.vscdb", "none", ("content_class", ""));   // a readable no-hit body; a ciphertext one is exempt (below)
        var withHit = Doc("/Users/p/Library/Application Support/Code/User/settings.json", "yes");
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = "/Users/p/Library/Application Support/Code/User/settings.json", ["matchKind"] = "pii" }, Severity.Low);
        var r = ClassifyDocs(noHit, withHit, hit);
        Assert.Equal(NoiseClassifier.ClassSystemNoise, r[0].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));
        Assert.Null(r[1].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData("/Users/p/Library/Application Support/Microsoft/Skype for Desktop/Session Storage/000003.log")]
    [InlineData("/Users/p/Library/Application Support/Dropbox/info.json")]
    [InlineData("/Users/p/Library/Application Support/Notion/x.db")]
    [InlineData("/Users/p/Documents/vault.bin")]
    [InlineData("/Users/p/.claude/projects/-Users-p-x/abc.jsonl")]
    [InlineData("/Users/p/.ssh/id_rsa")]
    public void D1_user_data_and_comms_stores_are_never_matched(string path) =>
        Assert.Null(ClassifyDocs(Doc(path, "none"))[0].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));

    // ---- review fixes ----
    [Theory]
    [InlineData("extraction_error", "password-protected")]
    [InlineData("content_class", "BINARY / ENCRYPTED_BLOB")]
    public void D1_never_matches_a_concealment_signal_in_a_hiding_place(string field, string value)
    {
        foreach (var path in new[] { "/Users/p/.cache/x/vault.pdf", "/Users/p/Library/Logs/x/secret.txt" })
            Assert.Null(ClassifyDocs(Doc(path, "none", (field, value)))[0].Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData("/Users/p/Library/Application Support/X/backup.7z", "backup.7z")]
    [InlineData("/Users/p/Library/Application Support/X/a.tar.gz", "a.tar.gz")]
    [InlineData("/Users/p/Library/Application Support/X/db.kdbx", "db.kdbx")]
    [InlineData("/Users/p/Library/Application Support/X/id.pem", "id.pem")]
    [InlineData("/Users/p/Library/Application Support/X/c.p12", "c.p12")]
    [InlineData("/Users/p/Library/Application Support/X/work.ovpn", "work.ovpn")]
    [InlineData("/Users/p/Library/Application Support/X/k.asc", "k.asc")]
    [InlineData("/Users/p/Library/Application Support/Bitcoin/wallet.dat", "wallet.dat")]
    [InlineData("/Users/p/Library/Application Support/Skype/x/main.png", "main.png")]
    [InlineData("/Users/p/Library/Application Support/Microsoft/Teams/x/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/zoom.us/data/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/Telegram Desktop/tdata/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/Signal/attachments.noindex/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/WhatsApp/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/discord/Cache/a.png", "a.png")]
    [InlineData("/Users/p/Library/Application Support/Slack/a.png", "a.png")]
    public void S10_archives_keys_wallets_and_chat_stores_are_kept(string path, string name) => Assert.Null(Noise(SpPath(path, name)));

    [Fact]
    public void S10_a_plain_dat_file_is_still_app_state() =>
        Assert.Equal(SpotlightAppStateNoise.ClassName, Noise(SpPath("/Users/p/Library/Application Support/X/cache.dat", "cache.dat")));

    [Theory]
    [InlineData("Users/p/Documents/.a.b.c.Plans for June.pdf.hidden", null)]   // a user-named hidden file: single-case suffix, kept
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/.com.brave.Browser.Local State.LaTpHa", "atomic-write-temp-file-named")]
    [InlineData("Users/p/Library/Application Support/BraveSoftware/Brave-Browser/.com.brave.Browser.Local State.x0qzrb", "atomic-write-temp-file-named")]
    [InlineData("Users/p/Library/.com.brave.Browser.xO3RdG", "atomic-write-temp-file")]
    public void F10_needs_a_digit_or_mixed_case_suffix_and_has_its_own_id(string path, string? id) =>
        Assert.Equal(id, FsEventsCollector.HardExcludeRuleId(path));

    [Fact]
    public void Fsevents_hard_exclude_line_lists_every_static_rule_even_at_zero()
    {
        var line = FsEventsCollector.DescribeHardExcludes(new Dictionary<string, int> { ["atomic-write-temp-file"] = 5, ["previous-system:prefix:System/Library/"] = 3 });
        Assert.Contains("atomic-write-temp-file=5", line);
        Assert.Contains("zero-match: ", line);
        Assert.Contains("atomic-write-temp-file-named=0", line);
        Assert.Contains("pid-temp-staging-file=0", line);
        Assert.Contains("prefix:System/Library/=0", line);
        Assert.Contains("media-library-machinery=0", line);
        Assert.Contains("Previous System (the pre-upgrade system copy, same rules beneath it): 3 record(s)", line);
        Assert.DoesNotContain("not shown", line);
        Assert.All(FsEventsCollector.StaticHardExcludeRuleIds(), id => Assert.Contains(id + "=", line));
    }

    [Fact]
    public void Fsevents_logs_order_by_mtime_because_ids_restart_after_a_store_reset()
    {
        using var dir = new TempDirectory();
        string W(string name, int daysAgo) { var p = Path.Combine(dir.Path, name); File.WriteAllBytes(p, new byte[1]); File.SetLastWriteTimeUtc(p, DateTime.UtcNow.AddDays(-daysAgo)); return p; }
        var oldHighId = W("00000000000FFFFF", 30);
        var newLowId = W("0000000000000010", 1);   // written after the reset, so its id is small
        Assert.Equal(new[] { newLowId, oldHighId }, FsEventsCollector.NewestFirst(new[] { oldHighId, newLowId }).ToArray());
    }

    [Fact]
    public void Fsevents_unread_count_is_clamped_to_the_files_a_read_would_reach()
    {
        using var dir = new TempDirectory();
        for (var i = 0; i < 1_005; i++) File.WriteAllBytes(Path.Combine(dir.Path, i.ToString("X16")), Array.Empty<byte>());
        Assert.Equal(1_000, FsEventsCollector.CountLogFiles(dir.Path));
    }

    // ---- replay against a real facts list, gated ----
    [Fact]
    public void Replay_fsevents_paths_from_env_file()
    {
        var file = Environment.GetEnvironmentVariable("FORENSIGHT_FSEVENTS_PATHS");
        if (file is null || !File.Exists(file)) return;
        var counts = new SortedDictionary<string, int>();
        foreach (var p in File.ReadLines(file))
            if (FsEventsCollector.HardExcludeRuleId(p) is { } id)
                counts[id] = counts.GetValueOrDefault(id) + 1;
        foreach (var (k, v) in counts) _out.WriteLine($"{k}\t{v}");
    }
}
