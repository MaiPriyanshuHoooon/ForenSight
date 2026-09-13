using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/PLAN-FIXES-2026-09-10.md Item 1 §(d) — the FSEvents noise-reduction pass. Measured against
/// a real 1.18 GB operator report: macOS FSEvents was 1,370,460 raw facts, 91% of that scan.
/// Exercises <see cref="FsEventsCollector.HardExcludeRuleId"/>, <see cref="FsEventsCollector.Accumulator"/>
/// and <see cref="FsEventsCollector.ToAggregatedFact"/> directly (pure logic, no I/O, no real
/// <c>.fseventsd</c> directory needed) rather than through <see cref="FsEventsCollector.Collect"/>,
/// which only ever resolves fixed real-host paths — mirroring how <see cref="FsEventsParser.Parse"/>
/// is already tested standalone from the file-reading half of the collector.
///
/// Point 7's leading-slash pair is the load-bearing assertion in this file: FSEvents paths are
/// stored WITHOUT a leading slash on real disk, and a hard-exclude prefix constant written WITH one
/// would compile, run, and silently match nothing — indistinguishable from "no noise here" per the
/// Real-Host Verification Gate. This collector's hard-excludes are written to match the no-leading-
/// slash shape; the WITH-leading-slash variant is asserted to NOT match, proving the two forms are
/// not treated as equivalent by accident.
///
/// Never real case data.
/// </summary>
public sealed class FsEventsAggregationTests
{
    private static FsEventsParser.FsEventRecord Rec(string path, ulong eventId, uint flags, FsEventsParser.DlsVersion version = FsEventsParser.DlsVersion.V2) =>
        new(path, eventId, flags, version == FsEventsParser.DlsVersion.V1 ? null : 1UL, version);

    // ============================================================================================
    // §(c)1 — aggregation: multi-record merge into one Accumulator / one emitted Fact
    // ============================================================================================

    [Fact]
    public void Multiple_records_for_the_same_path_merge_into_one_fact_with_a_flag_union_and_event_id_span()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("Users/test/Desktop/report.docx", eventId: 100, flags: (uint)FsEventsParser.FsEventFlag.Created), "fileA");
        acc.Add(Rec("Users/test/Desktop/report.docx", eventId: 150, flags: (uint)FsEventsParser.FsEventFlag.Modified), "fileA");
        acc.Add(Rec("Users/test/Desktop/report.docx", eventId: 120, flags: (uint)FsEventsParser.FsEventFlag.PermissionChanged), "fileB");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Desktop/report.docx", acc, sweepRoots: Array.Empty<string>());

        Assert.Equal("3", fact.Fields["record_count"]);
        Assert.Equal("100", fact.Fields["first_event_id"]);
        Assert.Equal("150", fact.Fields["last_event_id"]);
        // Created (0x1) | Modified (0x10) | PermissionChanged (0x100) = 0x111
        Assert.Equal("0x00000111", fact.Fields["event_flags_raw"]);
        Assert.Contains("fileA", fact.Fields["source_log_files"]);
        Assert.Contains("fileB", fact.Fields["source_log_files"]);
        Assert.Equal(FactClassification.SystemContextMetric, fact.Classification);
        Assert.Null(fact.Severity); // collectors never score (CLAUDE.md)
    }

    [Fact]
    public void Item_type_and_dls_version_come_from_the_highest_event_id_record_not_processing_order()
    {
        var acc = new FsEventsCollector.Accumulator();
        // Processed out of event-id order on purpose — file iteration order is not guaranteed to be
        // event-id order across multiple log files.
        acc.Add(Rec("Users/test/Desktop/Folder", eventId: 500, flags: 0, FsEventsParser.DlsVersion.V1), "fileA");
        acc.Add(Rec("Users/test/Desktop/Folder", eventId: 200, flags: (uint)FsEventsParser.FsEventFlag.IsDirectory, FsEventsParser.DlsVersion.V3), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Desktop/Folder", acc, Array.Empty<string>());

        Assert.Equal("File", fact.Fields["item_type"]); // the eventId=500 record wins; it carries no IsDirectory bit
        Assert.Equal("DLS1", fact.Fields["dls_version"]);
    }

    // ============================================================================================
    // §(c)1 — created_then_deleted: "Yes" or omitted, never "No"
    // ============================================================================================

    [Fact]
    public void Created_then_deleted_is_Yes_when_both_flags_were_seen_across_the_merged_records()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("private/tmp/evidence.zip", eventId: 1, flags: (uint)FsEventsParser.FsEventFlag.Created), "fileA");
        acc.Add(Rec("private/tmp/evidence.zip", eventId: 2, flags: (uint)FsEventsParser.FsEventFlag.Removed), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "private/tmp/evidence.zip", acc, Array.Empty<string>());

        Assert.Equal("Yes", fact.Fields["created_then_deleted"]);
        Assert.Equal("Created then deleted", fact.Fields["risk_indicator"]);
    }

    [Fact]
    public void Created_then_deleted_is_omitted_not_No_when_only_created_was_seen()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("Users/test/Downloads/installer.pkg", eventId: 1, flags: (uint)FsEventsParser.FsEventFlag.Created), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Downloads/installer.pkg", acc, Array.Empty<string>());

        Assert.False(fact.Fields.ContainsKey("created_then_deleted"));
    }

    [Fact]
    public void Risk_indicator_is_Deleted_when_only_removed_was_seen()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("Users/test/Desktop/old.txt", eventId: 1, flags: (uint)FsEventsParser.FsEventFlag.Removed), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Desktop/old.txt", acc, Array.Empty<string>());

        Assert.False(fact.Fields.ContainsKey("created_then_deleted"));
        Assert.Equal("Deleted", fact.Fields["risk_indicator"]);
    }

    // ============================================================================================
    // risk_indicator's third rung: a known user-content root, via the SAME DocumentRoots.LabelFor
    // every other module already uses — no second path-labelling helper.
    // ============================================================================================

    [Fact]
    public void Risk_indicator_names_the_document_root_when_neither_created_nor_removed_was_seen()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("Users/test/Desktop/notes.txt", eventId: 1, flags: (uint)FsEventsParser.FsEventFlag.Modified), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Desktop/notes.txt", acc,
            sweepRoots: new[] { "/Users/test/Desktop", "/Users/test/Downloads" });

        Assert.Equal("Desktop", fact.Fields["risk_indicator"]);
    }

    [Fact]
    public void Risk_indicator_is_null_when_the_path_matches_no_known_document_root()
    {
        var acc = new FsEventsCollector.Accumulator();
        acc.Add(Rec("Users/test/Library/SomeAppSupport/state.db", eventId: 1, flags: (uint)FsEventsParser.FsEventFlag.Modified), "fileA");

        var fact = FsEventsCollector.ToAggregatedFact("macos.artifacts.lab", "/", "Users/test/Library/SomeAppSupport/state.db", acc,
            sweepRoots: new[] { "/Users/test/Desktop", "/Users/test/Downloads" });

        Assert.Null(fact.Fields["risk_indicator"]);
    }

    // ============================================================================================
    // §(c)0 — THE TRAP: hard-exclude prefixes must match the real no-leading-slash shape, and must
    // NOT match a leading-slash variant. This is the assertion that would catch the exact bug class
    // that already shipped twice on this collector (CLAUDE.md's Real-Host Verification Gate).
    // ============================================================================================

    [Fact]
    public void Hard_exclude_matches_the_real_no_leading_slash_path_shape()
    {
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId("private/var/db/somefile"));
    }

    [Fact]
    public void Hard_exclude_does_NOT_match_a_leading_slash_variant_of_the_same_path()
    {
        // Deliberately the WRONG shape (real FSEvents paths never carry a leading slash). This must
        // stay unmatched: were this collector's prefixes ever accidentally written WITH a leading
        // slash, THIS assertion is what would flip and expose it — a leading-slash bug would make
        // this test fail, not the one above.
        Assert.Null(FsEventsCollector.HardExcludeRuleId("/private/var/db/somefile"));
    }

    // ============================================================================================
    // §(c)2 bucket A — every named hard-exclude actually fires on a representative synthetic path
    // ============================================================================================

    [Theory]
    [InlineData("private/var/db/diagnostics/somefile")]
    [InlineData("private/var/root/Library/Preferences/foo.plist")]
    [InlineData("System/Library/AssetsV2/foo")]
    [InlineData("Library/Application Support/AddressBook/Sources/ABC-123/Metadata/ABC-123:ABInfo.abcdi")]
    [InlineData("Library/Application Support/Knowledge/knowledgeC.db")]
    [InlineData("Library/Application Support/CrashReporter/Foo_2026-09-10.crash")]
    [InlineData("Library/Logs/CrashReporter/Foo_2026-09-10.crash")]
    [InlineData("Library/Biome/streams/restricted/Siri.Remembers.AudioHistory/foo")]
    [InlineData("opt/homebrew/Cellar/foo/1.0/bin/foo")]
    [InlineData("Users/test/project/node_modules/leftpad/index.js")]
    [InlineData("Users/test/.npm/_cacache/foo")]
    [InlineData("Users/test/.cache/pip/http/foo")]
    [InlineData("Users/test/.dotnet/tools/foo")]
    [InlineData("Users/test/.nuget/packages/foo")]
    public void Bucket_A_hard_excludes_fire_on_their_representative_path(string rawPath)
    {
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(rawPath));
    }

    [Theory]
    [InlineData("Users/priyanshu/Library/Containers/com.apple.geod/Data/tmp/foo")]
    [InlineData("Users/priyanshu/Library/Group Containers/group.com.apple.iCloudDrive/File Provider Storage/staged.jpg")]
    [InlineData("private/var/root/Library/Containers/com.apple.something/Data/foo")]
    public void Apple_bundle_id_namespace_containers_are_hard_excluded(string rawPath)
    {
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(rawPath));
    }

    // ============================================================================================
    // §(c)2 bucket C — the explicit never-touch list. None of these gets a rule of either kind in
    // this pass; this collector must never drop them at collection.
    // ============================================================================================

    [Theory]
    [InlineData("Users/test/Library/Application Support/Bitcoin/wallet.dat")]
    [InlineData("Users/test/Library/Application Support/Exodus/exodus.wallet")]
    [InlineData("Users/test/Library/Application Support/VeraCrypt/container.hc")]
    [InlineData("Users/test/Library/Application Support/Signal/db.sqlite")]
    [InlineData("Users/test/Library/Application Support/Telegram Desktop/session")]
    [InlineData("Users/test/Library/Application Support/TorBrowser-Data/Tor/torrc")]
    [InlineData("Users/test/Library/Application Support/qBittorrent/config")]
    [InlineData("Users/test/Dropbox/document.pdf")]
    [InlineData("Users/test/OneDrive/document.pdf")]
    [InlineData("Users/test/Library/Mobile Documents/com~apple~CloudDocs/photo.jpg")]
    // A third-party sandboxed container is NOT hard-excluded — only the com.apple.* namespace is.
    [InlineData("Users/test/Library/Containers/com.microsoft.Word/Data/Library/Autosave Information/doc.asd")]
    public void Never_touch_paths_are_never_hard_excluded(string rawPath)
    {
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));
    }

    // ============================================================================================
    // private/var/folders/ is CLASSIFY-AND-HIDE only (the existing mac-private-var-folders noise
    // rule), never hard-excluded — this collector must still emit a fact for it.
    // ============================================================================================

    [Fact]
    public void Private_var_folders_is_not_hard_excluded_here()
    {
        Assert.Null(FsEventsCollector.HardExcludeRuleId("private/var/folders/ab/cdefghijklmnop/T/somefile"));
    }

    // Regression, measured against 1,370,046 real FSEvents paths: these five rules were written as
    // volume-root prefixes ("Library/Biome/") and matched ZERO real events, because on a real Mac
    // they live under Users/<name>/. AddressBook alone was 357,088 events sailing straight through
    // a rule that looked correct and passed its own tests. Both shapes must match.
    [Theory]
    [InlineData("Users/priyanshu/Library/Application Support/AddressBook/ABInfo.abcdi")]
    [InlineData("Users/priyanshu/Library/Application Support/Knowledge/knowledgeC.db")]
    [InlineData("Users/priyanshu/Library/Application Support/CrashReporter/x.plist")]
    [InlineData("Users/priyanshu/Library/Logs/CrashReporter/x.ips")]
    [InlineData("Users/priyanshu/Library/Biome/streams/public/Siri.Remembers/local/123")]
    [InlineData("Library/Biome/streams/public/Siri.Remembers/local/123")]
    public void Home_relative_rules_match_under_a_user_home_and_at_the_volume_root(string path) =>
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(path));

    // The other half of the same trap: a path that merely CONTAINS the fragment deeper down is not
    // the Apple-managed directory, and a suspect's own folder called "Biome" is evidence.
    [Fact]
    public void Home_relative_rules_do_not_match_a_user_folder_of_the_same_name_elsewhere() =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId("Users/priyanshu/Desktop/Biome/notes.txt"));

    // An application bundle's interior is vendor-shipped: 99,286 of 160,920 rows on a real elevated
    // sweep, 88,417 of them one Ableton Live update staging a new bundle beside a ".app.Old" backup.
    [Theory]
    [InlineData("Applications/.Ableton Live 12 Standard_updated.app/Contents/MacOS/Live")]
    [InlineData("Applications/Ableton Live 12 Standard.app.Old/Contents/Resources/icon.icns")]
    [InlineData("Users/priyanshu/Downloads/Installer.app/Contents/Info.plist")]
    public void App_bundle_interiors_are_hard_excluded(string rawPath) =>
        Assert.Equal("app-bundle-interior", FsEventsCollector.HardExcludeRuleId(rawPath));

    // The bundle's OWN row survives — a suspect dropping an app on the machine is the evidence; only
    // the vendor's guts inside it are churn.
    [Theory]
    [InlineData("Applications/evil.app")]
    [InlineData("Users/priyanshu/Desktop/Payload.app")]
    public void The_app_bundle_row_itself_is_kept(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // Measured on the same sweep: zero bundle-interior matches under any user-content root.
    [Theory]
    [InlineData("Users/priyanshu/Documents/kyc-pack/invoice.pdf")]
    [InlineData("Users/priyanshu/Desktop/notes/plan.md")]
    [InlineData("Users/priyanshu/Library/Application Support/appdata/thing.db")]
    public void User_content_is_not_caught_by_the_bundle_rule(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // File Provider's own <UUID>/database + wharf/delete bookkeeping, 16,515 rows of opaque UUIDs.
    // CloudDocs — the actual iCloud Drive content — must stay visible.
    [Fact]
    public void FileProvider_bookkeeping_is_excluded_but_cloud_content_is_not()
    {
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(
            "Users/priyanshu/Library/Application Support/FileProvider/3F1DB0FD/wharf/wharf/delete/00E4140C"));
        // Both of these are sync-daemon bookkeeping, and round five excludes the second for the same
        // reason this rule excludes the first. The cloud CONTENT that must survive is the user's own
        // files under Mobile Documents, asserted in Round_five_never_touches_the_user_objects_....
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(
            "Users/priyanshu/Library/Application Support/CloudDocs/session/db/client.db"));
        Assert.Null(FsEventsCollector.HardExcludeRuleId(
            "Users/priyanshu/Library/Mobile Documents/com~apple~CloudDocs/case.docx"));
    }

    // Round three, all counts from the 2026-09-13 elevated sweep. ForenSight's own scratch was the
    // worst of them — 3,083 rows, and the GUIDs in those paths were 58% of the whole PII artifact.
    [Theory]
    [InlineData("private/tmp/forensight-content-scratch-97bfe9a4/page_9.jpg")]
    [InlineData("private/var/folders/bv/wjm77b055z1/T/forensight-test-sandbox/x")]
    public void ForenSights_own_scratch_directories_are_excluded(string rawPath) =>
        Assert.Equal("forensight-own-scratch", FsEventsCollector.HardExcludeRuleId(rawPath));

    [Theory]
    [InlineData("Users/priyanshu/Library/Metadata/CoreSpotlight/SpotlightKnowledgeEvents/index.V2/x")]
    [InlineData("Users/priyanshu/Library/Assistant/SiriVocabulary/x")]
    [InlineData("Users/priyanshu/Library/Daemon Containers/2EFE300B/Data")]
    [InlineData("Users/priyanshu/Library/Photos/Libraries/Syndication.photoslibrary/private/db")]
    [InlineData("Library/MediaAnalysis/mediaanalysisd.db")]
    public void Apple_daemon_state_and_the_corespotlight_store_are_excluded(string rawPath) =>
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(rawPath));

    [Fact]
    public void Browser_storage_trees_are_excluded_but_the_evidence_files_are_not()
    {
        Assert.NotNull(FsEventsCollector.HardExcludeRuleId(
            "Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/Sessions/Session_1"));
        foreach (var keep in new[] { "Cookies", "History", "Bookmarks", "Login Data" })
            Assert.Null(FsEventsCollector.HardExcludeRuleId(
                $"Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/{keep}"));
    }

    // The whole round-three set, checked against the user-content roots it must never reach. Measured
    // at zero matches on the real sweep; this keeps it that way.
    [Theory]
    [InlineData("Users/priyanshu/Pictures/holiday.jpg")]
    [InlineData("Users/priyanshu/Desktop/notes.md")]
    [InlineData("Users/priyanshu/Documents/kyc-pack/invoice.pdf")]
    [InlineData("Users/priyanshu/Downloads/wallet.dat")]
    [InlineData("Users/priyanshu/Movies/clip.mov")]
    [InlineData("Users/priyanshu/Music/track.m4a")]
    [InlineData("Users/priyanshu/.ssh/id_ed25519")]
    [InlineData("Users/priyanshu/Library/Mobile Documents/com~apple~CloudDocs/case.docx")]
    // NOTE: Application Support/CloudDocs/session/ is NOT here any more. Round five excludes it as
    // cloudd's staging area (§1a) - the user's actual iCloud files are in Mobile Documents, which is
    // asserted directly above and is the honest example of "cloud content survives".
    public void Round_three_rules_never_touch_user_content(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // macOS atomic-write scratch: 7,119 rows on the 2026-09-13 sweep, 16% of the artifact, and the
    // reason Brave looked like 6,505 rows of browser noise — 5,904 were these, scattered through the
    // profile rather than sitting in any one directory a path rule could reach.
    [Theory]
    [InlineData("Users/x/Library/Application Support/BraveSoftware/Brave-Browser/.com.brave.Browser.xO3RdG")]
    [InlineData("Users/x/Library/Preferences/.Q6L2SF6YDW.com.anthropic.claudefordesktop.Preferences.i1ykry")]
    [InlineData("Users/x/Library/.com.microsoft.VSCode.q7fezp")]
    [InlineData("Users/x/Pictures/Photos Library.photoslibrary/resources/.dat.nosyncEEC5.FhMZuR")]
    // The half-written scratch file a download passes through — never the download itself, whose own
    // event is recorded separately under its real name.
    [InlineData("Users/x/Downloads/.com.brave.Browser.BlGCH4")]
    public void Atomic_write_scratch_files_are_excluded(string rawPath) =>
        Assert.Equal("atomic-write-temp-file", FsEventsCollector.HardExcludeRuleId(rawPath));

    // The shape is specific: a real dotfile a person or a tool authored must survive it.
    [Theory]
    [InlineData("Users/x/.ssh/config")]
    [InlineData("Users/x/Documents/.hidden-notes.txt")]
    [InlineData("Users/x/Desktop/.env.production")]
    [InlineData("Users/x/Downloads/statement.2026.01.pdf")]
    public void Real_dotfiles_are_not_mistaken_for_atomic_scratch(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // Developer toolchain state goes; the assistant's CONVERSATION TRANSCRIPTS stay — they record
    // what a person asked a machine to do, which is user intent under CLAUDE.md §1.
    [Theory]
    [InlineData("Users/x/.vscode/extensions/ms-dotnettools.csdevkit-3.20.207/dist/main.js")]
    [InlineData("Users/x/.ServiceHub/logs/VsHubClient-1352.log")]
    [InlineData("Users/x/.claude/plugins/cache/thing/SKILL.md")]
    [InlineData("Users/x/Library/Application Support/Code/User/workspaceStorage/x/state.vscdb")]
    [InlineData("Users/x/Library/Application Support/Claude/Cache/Cache_Data/f_00001")]
    [InlineData("private/tmp/claude-501/-Users-x-proj/abc/tasks/x.output")]
    public void Developer_toolchain_working_state_is_excluded(string rawPath) =>
        Assert.Equal("developer-toolchain-state", FsEventsCollector.HardExcludeRuleId(rawPath));

    [Theory]
    [InlineData("Users/x/.claude/projects/-Users-x-proj/9679c503.jsonl")]
    [InlineData("Users/x/.claude/sessions/26831.json")]
    // A project's own .vscode holds settings a developer wrote; only ~/.vscode/extensions is reached.
    [InlineData("Users/x/Desktop/myproject/.vscode/launch.json")]
    public void Assistant_transcripts_and_authored_project_settings_survive(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // Round four — CLAUDE.md §1a. Every path here is inside a user-controlled directory and would
    // survive a path-only rule; each records a DAEMON acting on a person's data, not the person.
    [Theory]
    [InlineData("Users/x/Pictures/Photos Library.photoslibrary/private/com.apple.photoanalysisd/caches/graph/photosgraph.kgdb", "media-library-machinery")]
    [InlineData("Users/x/Pictures/Photos Library.photoslibrary/resources/cpl/cloudsync.noindex/storage/store.cloudphotodb", "media-library-machinery")]
    [InlineData("Users/x/Music/Music/Music Library.musiclibrary/database/x.db", "media-library-machinery")]
    [InlineData("Users/x/Library/Keychains/login.keychain-db.sb-8a3f21c0-Kd9Wq2", "sandbox-staging-copy")]
    [InlineData("Users/x/Documents/case.sqlite-wal", "database-sidecar")]
    [InlineData("private/var/log/CoreCapture/wifi-1.pcap", "driver-diagnostic-capture")]
    [InlineData("Users/x/Library/Logs/DiagnosticReports/Brave-2026-09-11.ips", "crash-diagnostic-report")]
    [InlineData("Users/x/.dropbox/logs/1-priyanshu.tmp.log", "client-debug-log")]
    [InlineData("Users/x/.docker/buildx/instances/default", "client-debug-log")]
    public void Daemon_activity_on_user_data_is_excluded(string rawPath, string expectedRule) =>
        Assert.Equal(expectedRule, FsEventsCollector.HardExcludeRuleId(rawPath));

    // The other half of §1a, and the half that matters: a person's own act inside the SAME directory
    // roots must survive. The operator's worked example is the first two rows.
    [Theory]
    [InlineData("Users/x/Downloads/Screenshot 2026-09-11 at 8.57.53 PM.png")]
    [InlineData("Users/x/Downloads/Unconfirmed 949094.crdownload")]
    // A media library's ITEMS are the person's photos and songs; only its databases are the daemon's.
    [InlineData("Users/x/Pictures/Photos Library.photoslibrary/originals/4/IMG_2231.HEIC")]
    [InlineData("Users/x/Pictures/Photos Library.photoslibrary/Masters/2026/09/IMG_0001.jpg")]
    // A keychain WRITE is credential evidence; only the sandbox's staged copy of one is churn.
    [InlineData("Users/x/Library/Keychains/login.keychain-db")]
    // The synced files themselves, as opposed to the sync client narrating itself.
    [InlineData("Users/x/Dropbox/case-files/statement.pdf")]
    [InlineData("Users/x/Library/Mobile Documents/com~apple~CloudDocs/notes.txt")]
    public void A_persons_own_act_in_the_same_directories_survives(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));

    // Round five. The cloud-sync case is the sharpest §1a example in the codebase: the staging area
    // NAMES user objects, so the exception had to be checked - and it holds, because every one of them
    // keeps its own row under its real name in Mobile Documents.
    [Theory]
    [InlineData("Users/x/Library/Application Support/CloudDocs/session/d/content-789-c-D0FC90DA.epub/item/OPS/ch1.xhtml", "cloud-sync-staging")]
    [InlineData("Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Safe Browsing/UrlSoceng.store", "browser-component-updater")]
    [InlineData("Users/x/Library/Application Support/Microsoft/ApplicationInsights/vstel2f2286.trn", "telemetry-analytics")]
    [InlineData("private/var/run/cloudd.pid", "os-daemon-runtime")]
    [InlineData("Users/x/Library/Application Support/Claude/DawnWebGPUCache/data_0", "gpu-shader-cache")]
    [InlineData("Users/x/Library/Application Support/Microsoft/Temp/~WRS{F82AD852-3E47-1A43-9CEA-84066799A0F7}", "office-autorecovery-temp")]
    [InlineData("Users/x/Documents/~$quarterly-report.docx", "office-autorecovery-temp")]
    public void Round_five_daemon_activity_is_excluded(string rawPath, string expectedRule) =>
        Assert.Equal(expectedRule, FsEventsCollector.HardExcludeRuleId(rawPath));

    // §1a's exception, asserted directly: the user's real iCloud files are NOT in the staging area the
    // rule above removes, and they must survive it.
    [Theory]
    [InlineData("Users/x/Library/Mobile Documents/com~apple~CloudDocs/case-notes.epub")]
    [InlineData("Users/x/Library/Mobile Documents/com~apple~CloudDocs/Documents/statement.pdf")]
    // The document Word was autorecovering keeps its own row.
    [InlineData("Users/x/Documents/quarterly-report.docx")]
    // Browser evidence files are never touched by the component-updater rule.
    [InlineData("Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/History")]
    [InlineData("Users/x/Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data")]
    public void Round_five_never_touches_the_user_objects_those_daemons_were_handling(string rawPath) =>
        Assert.Null(FsEventsCollector.HardExcludeRuleId(rawPath));
}
