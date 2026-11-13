using System.IO.Compression;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// FSEvents sub-collector for Gateway #15 phase-2b (docs/gateways/filesystem-system-artifacts.md
/// §1.2 row "FSEvents"): reads every per-volume <c>/.fseventsd/&lt;hex&gt;</c> gzip-compressed log
/// file and decodes it with <see cref="FsEventsParser"/> — a coarse filesystem-change timeline
/// that survives file deletion (the event says a path was removed; it doesn't need the path to
/// still exist).
///
/// Targeted enumeration only (§ "Prefer targeted enumeration... never sequential full-disk
/// crawls"): the root/boot volume's <c>/.fseventsd</c> plus every OTHER locally-mounted volume's
/// <c>.fseventsd</c> (boot volume's own Data split, plus <c>/Volumes/&lt;name&gt;</c> for other
/// mounted volumes) — never a filesystem walk.
///
/// BUG FIX (verified on real Apple Silicon/Sonoma-class+ hardware): since Catalina's System/Data
/// volume split, <c>/.fseventsd</c> DOES NOT EXIST on any current Mac — the real store lives on
/// the mounted Data volume (typically <c>/System/Volumes/Data/.fseventsd</c>, but never assumed —
/// resolved from the live mount table via <see cref="DriveInfo.GetDrives"/>, not a second hardcoded
/// constant). <c>DriveInfo</c> is pure managed stdlib (<c>getmntinfo</c> under the hood on macOS) —
/// no process spawn, keeping this module's existing "pure on-disk reader, never shells out"
/// posture (Planning.md §4's process-spawn discipline, enforced for every Gateway #15 module by
/// <c>OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process</c>). This also
/// naturally folds in the old separate <c>/Volumes</c> directory walk (every mounted volume,
/// including external ones, already appears in the same mount table) and dedups the boot-volume
/// alias that used to appear twice (once via <c>/</c>, once via its <c>/Volumes</c> alias).
///
/// No raw-volume-bypass route exists for macOS in this codebase yet (only Windows has
/// <see cref="WindowsRawVolumeReader"/> so far) — same disclosed-fallback-only posture every other
/// macOS Live/Lab collector in this suite already takes (e.g. <c>MacRecentItemsCollector</c>,
/// <c>MacInstallLogCollector</c>): a standard <see cref="FileStream"/> read, footprint-disclosed
/// as a potential atime touch, never a silent skip.
///
/// Two defensive caps beyond <see cref="FsEventsParser.MaxRecords"/>: (1) a per-file gzip
/// decompression cap (<see cref="MaxDecompressedBytesPerFile"/>) — an attacker-crafted small gzip
/// file must not be trusted to expand to an unbounded size (a "zip bomb"); truncating and
/// disclosing beats an unbounded allocation. (2) a per-directory file-count cap
/// (<see cref="MaxFilesPerDirectory"/>) — real <c>.fseventsd</c> directories hold at most a few
/// hundred retained log files before macOS itself rotates/deletes older ones.
///
/// NOISE REDUCTION (docs/PLAN-FIXES-2026-09-10.md Item 1, measured against a real 1.18 GB operator
/// report: 1,370,460 raw facts, 91% of that scan): every record is first aggregated to one Fact per
/// distinct <c>(volume, path)</c> — <see cref="Accumulator"/> — then a small set of hard-excluded
/// path buckets (root-owned OS state, Apple's own metadata databases already parsed properly by
/// <c>MacExecutionUsageCollector</c>'s "App Usage" sub-artifact, crash dumps, the Apple-bundle-id
/// namespace under sandboxed Containers) is dropped before a record ever reaches the accumulator.
/// <c>private/var/folders/</c> and every third-party Containers entry stay fully collected — they
/// are suspect-writable and only ever classify-and-hide via <c>noise-rules.json</c>, never
/// hard-excluded here (§2a).
///
/// THE TRAP, load-bearing: an FSEvents record's <see cref="FsEventsParser.FsEventRecord.Path"/> is
/// stored WITHOUT a leading slash ("private/var/db/...", "Users/x/Library/..." — a real, documented
/// property of the on-disk format, paths are relative to the volume root). Every hard-exclude prefix
/// below is written to match that shape directly (<c>"private/var/db/"</c>, never
/// <c>"/private/var/db/"</c>) — a leading-slash constant would compile, run, and silently match zero
/// rows, which is indistinguishable from "no noise here" per the Real-Host Verification Gate. The
/// existing <c>noise-rules.json</c>/<c>NoiseClassifier</c> glob mechanism is NOT affected by this —
/// its fast path is a <c>Contains</c> check, not an anchored prefix, so it already matches this
/// path shape correctly today.
/// </summary>
internal static class FsEventsCollector
{
    private const string Sub = "macOS FSEvents";

    // FSEvents log files are named as a 16-hex-digit starting event id. The directory also
    // commonly holds a plain-text "fseventsd-uuid" file (not gzip) and sometimes a lock file —
    // neither matches this pattern and both are silently skipped by construction, not "missed".
    private static readonly Regex LogFileName = new(@"^[0-9a-fA-F]{16}$", RegexOptions.Compiled);

    private const long MaxDecompressedBytesPerFile = 256L * 1024 * 1024; // 256MB per-file decompression ceiling
    private const int MaxFilesPerDirectory = 1_000; // defensive; real dirs run to low hundreds
    private const int MaxVolumes = 64; // defensive cap on the mounted-volumes enumeration

    /// <summary>
    /// Bucket A (docs/PLAN-FIXES-2026-09-10.md Item 1 §(c)2): high-volume, zero-intent OS
    /// bookkeeping a suspect could not have hidden anything inside — checked with ordinal
    /// <c>StartsWith</c> against the RAW, NO-LEADING-SLASH path (see class doc's "THE TRAP").
    /// Deliberately file-local, NOT added to <see cref="SystemPathExclusions"/>'s shared
    /// <c>MacPrefixes</c>: several of these (AddressBook, Knowledge, Biome, CrashReporter) are
    /// FSEvents-specific judgment calls that content-extraction/carving were never reviewed against.
    /// </summary>
    private static readonly string[] HardExcludedPathPrefixes =
    {
        "private/var/db/", // root-owned OS state databases
        "private/var/root/", // root's own home — not suspect-writable without root already
        "System/Library/", // Apple-managed OS resources
        "opt/homebrew/", // package-manager runtime state, mirrors SystemPathExclusions.DependencyCacheFragments' own reasoning
        "Library/Apple/", // F11: SIP-protected OS-update staging (InstallerSandboxes), the OS writing to itself
        "Library/Developer/CommandLineTools/SDKs/", // F12: SDK stubs never executed; usr/bin stays
        "private/var/containers/Data/ProtectedSystem/", // F13: SIP daemon containers
    };

    /// <summary>
    /// Machine-generated dependency-manager trees, wherever they sit under a home directory —
    /// checked with <c>Contains</c> (not anchored), which is why the no-leading-slash path shape is
    /// not a problem here unlike <see cref="HardExcludedPathPrefixes"/> above. The four that already
    /// exist in <see cref="SystemPathExclusions.DependencyCacheFragments"/> are pulled from there by
    /// reference rather than retyped, so the two lists cannot drift on those; <c>/.cache/</c> is
    /// net-new to this pass and is not added to that shared array because it is consumed by
    /// content-extraction/carving on every OS, a scope this pass never reviewed.
    /// </summary>
    private static readonly string[] DependencyCacheContainsFragments =
        SystemPathExclusions.DependencyCacheFragments
            .Where(f => f is "/.nuget/" or "/.dotnet/" or "/.npm/" or "/node_modules/")
            .Append("/.cache/")
            .Append("/.gradle/") // F19: build cache; the shared list holds it but the four-name filter above dropped it
            .ToArray();

    /// <summary>
    /// Apple's own bundle-id namespace under a sandboxed app container — dominated, on real
    /// sampling, by widget/daemon/Siri/battery/photo-pipeline containers (com.apple.geod,
    /// com.apple.photolibraryd, com.apple.corerecents.recentsd, dozens more). Scoped to the
    /// <c>com.apple.*</c> bundle-id namespace specifically, NOT the whole Containers/Group
    /// Containers tree — a third-party container (Word, Docker, Adobe) and even a genuine iCloud
    /// Drive staged file nested inside an Apple-namespaced Group Container stay fully visible,
    /// classify-and-hide only (§2a: a suspect CAN write into a third-party sandbox).
    /// </summary>
    private static readonly Regex AppleBundleContainerPath = new(
        @"^(?:Users/[^/]+/Library|private/var/root/Library)/(?:Containers|Group Containers)/(?:group\.)?(com\.apple\.[^/]+)/",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Bucket-A hard-exclude test for one raw (no-leading-slash) FSEvents path. Returns the
    /// matched rule id for footprint disclosure, or null when the path is not excluded — every
    /// caller must count a non-null return so a rule that removes zero rows on a real sweep is
    /// visible rather than silently absorbed (docs/PLAN-FIXES-2026-09-10.md Item 1 §(c)0).</summary>
    // internal (not private): FsEventsAggregationTests exercises this directly against synthetic
    // raw/leading-slash paths to prove the no-leading-slash trap is actually caught (see class doc).
    // These live under a user's home on a real machine (Users/<name>/Library/...) but also exist at
    // the volume root (/Library/...). Measured: written as root-relative prefixes alone they matched
    // ZERO of 1,370,046 real events — AddressBook's 357,093 and Biome's 62,980 sailed straight
    // through. Both shapes are tested, against the stripped home prefix.
    private static readonly string[] HomeRelativeExcludedPrefixes =
    {
        "Library/Application Support/AddressBook/", // Contacts DB's own bookkeeping (ABInfo.abcdi), not a contact's content
        "Library/Application Support/Knowledge/", // knowledgeC.db — the SAME file MacExecutionUsageCollector's App Usage already sessionizes
        "Library/Application Support/CrashReporter/", // crash dumps — CLAUDE.md names these explicitly
        "Library/Logs/CrashReporter/", // second location for the same crash-dump artifact
        "Library/Biome/", // Apple's on-device-intelligence internals; its CONTENT is a separate, uncollected artifact family (forward pointer only, not built here)
        // macOS's File Provider extension staging: an opaque <UUID>/database/db plus wharf/wharf/delete/<UUID>
        // bookkeeping, 16,515 rows on the measured host and not one of them carrying a file name a person
        // would recognise. The cloud content itself is NOT here — CloudDocs (iCloud Drive) and the vendors'
        // own trees stay fully visible. The provider database's own contents are a distinct, uncollected
        // artifact family (forward pointer only, same posture as Biome above).
        "Library/Application Support/FileProvider/",
        // Round three, measured on the 2026-09-13 elevated sweep (44,368 surviving rows). Every entry
        // below is a real count from that sweep, and the whole set false-positive-checked at ZERO
        // matches under Desktop, Documents, Downloads, Pictures, Movies, Music or .ssh.
        //
        // CoreSpotlight (5,881): the Spotlight index parsed properly as the "Spotlight Store"
        // sub-artifact — the knowledgeC.db precedent exactly. FSEvents rows about an index another
        // collector reads are redundant, not lost evidence.
        //
        // CORRECTED 2026-09-21 (M-FINDING-3). Until that date this comment said "THIS SAME MODULE
        // parses properly", and that was FALSE: MacSpotlightCollector only walked volume-level
        // '.Spotlight-V100/Store-V2', never '~/Library/Metadata/CoreSpotlight/<domain>/
        // index.spotlightV3'. Nothing in the codebase opened the per-user store, so this rule was
        // deleting 15,416 rows (M0 sweep) on a coverage claim nothing honoured. The claim is now
        // true — PerUserStoreDirs collects it — so the exclusion stands on the grounds it always
        // stated. Do not restore this rule's standing on a sibling's behaviour without checking that
        // the sibling actually does it: a justification is a load-bearing claim, not a note.
        "Library/Metadata/CoreSpotlight/",
        // Apple daemon and on-device-intelligence state (3,393 combined): Siri vocabulary, the Duet
        // expert center, media analysis, ad/media-services bookkeeping, identity services, translation
        // models, feature-trial namespaces, per-daemon sandboxes. The Biome precedent, applied to its
        // siblings — a person cannot hide anything in the OS's own behavioural machinery. Photos here
        // is Library/Photos (the syndication + mediaanalysisd databases), NOT ~/Pictures, which stays.
        "Library/Assistant/",
        "Library/DuetExpertCenter/",
        "Library/IntelligencePlatform/",
        "Library/MediaAnalysis/",
        "Library/AppleMediaServices/",
        "Library/com.apple.AppleMediaServices/",
        "Library/com.apple.aiml.instrumentation/",
        "Library/IdentityServices/",
        "Library/Translation/",
        "Library/Trial/",
        "Library/Catacomb/",
        "Library/Daemon Containers/",
        "Library/HomeKit/",
        "Library/HTTPStorages/",
        "Library/Photos/",
    };

    /// <summary>
    /// ForenSight's OWN scratch and sandbox directories — the tool reading itself back. 3,083 rows on
    /// the measured sweep, and they did more damage than their count: the PII engine matched 32-hex
    /// GUIDs inside these paths as Bitcoin addresses, which was 58% of the entire PII artifact.
    /// <see cref="SystemPathExclusions.IsOwnReportOutput"/> covers a previous run's OUTPUT folder;
    /// this covers the transient scratch, which has no facts.json to recognise it by. macOS puts a
    /// process's TMPDIR under private/var/folders/&lt;x&gt;/&lt;y&gt;/T, so both spellings are matched,
    /// plus THIS run's <c>.forensight-scratch</c> dirs via ServicingArtifactFilter.IsInOwnScratch (this run's GUID
    /// names only — a look-alike folder elsewhere is kept; a cancelled run has no facts.json for IsOwnReportOutputRow).
    /// </summary>
    private static readonly Regex OwnScratchPath = new(
        @"^private/(?:tmp|var/folders/[^/]+/[^/]+/T)/forensight-", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>
    /// Browser-internal storage the shared fragment list does not reach (1,469 rows measured). Session
    /// and cache trees a browser rewrites continuously; the same class as
    /// <c>SystemPathExclusions.BrowserInternalFragments</c>, kept here because these names are generic
    /// enough that content-extraction and carving were never reviewed against them. Cookies, History,
    /// Bookmarks and Login Data are deliberately absent — those stay fully visible.
    /// </summary>
    /// <summary>
    /// Developer-toolchain working state: editor extension installs, language-server and build-tool
    /// logs, Electron application caches, and an AI coding assistant's plugin/backup/session-scratch
    /// trees. 11,656 rows on the 2026-09-13 sweep — the largest remaining bucket after round three.
    ///
    /// Written as a CLASS, not as this host's quirk. Every entry names a tool whose directory layout
    /// is the same on any machine that has it (VS Code, Visual Studio's ServiceHub, Avalonia, .NET's
    /// csdevkit, Claude Code, Chromium-Electron cache conventions), so the rule is about what those
    /// tools generate, not about whose laptop produced the sample. The earlier pass declined this
    /// bucket outright as one machine's development environment; the operator's call on 2026-09-13
    /// was to exclude it, and scoping it per-tool is what makes that defensible rather than a
    /// host-shaped denylist.
    ///
    /// **Deliberately NOT excluded, and this is the important half:** an assistant's CONVERSATION
    /// TRANSCRIPTS (<c>.claude/projects/*.jsonl</c>, <c>.claude/sessions/</c>) are a record of what a
    /// person asked a machine to do — user intent by CLAUDE.md §1's own definition, and on a real
    /// target potentially the most direct statement of intent on the disk. Only the caches, plugin
    /// installs and machine-written bookkeeping around them are dropped. Nor is a project's own
    /// <c>.vscode/</c> touched — that holds settings a developer authored; the rule reaches only the
    /// home-level <c>~/.vscode/extensions</c> install tree.
    /// </summary>
    private static readonly Regex DeveloperToolchainState = new(
        @"^(?:Users/[^/]+/)(?:"
        + @"\.vscode/extensions/"                                  // editor extension installs
        + @"|\.ServiceHub/"                                        // Visual Studio service host logs
        + @"|\.claude/(?:plugins|backups|file-history|session-env)/" // assistant caches, NOT projects/sessions
        + @"|Library/Application Support/(?:Code|AvaloniaUI|csdevkit|Microsoft/registry)/"
        + @"|Library/Application Support/Claude/(?:Cache|Code Cache|Partitions|local-agent-mode-sessions)/"
        + @")"
        + @"|^private/tmp/claude-[0-9]+/",                          // assistant per-uid scratch root
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>
    /// macOS atomic-write scratch files. When any app saves a file "atomically" (NSData
    /// <c>writeToURL:atomically:</c>, <c>NSFileManager</c>, SQLite), the OS writes a sibling dotfile
    /// named <c>.&lt;bundle-id&gt;.&lt;6 random chars&gt;</c> and then RENAMES it onto the target — so
    /// the file this row names existed for milliseconds and never held a final byte a person would
    /// recognise. The real file's own event is recorded separately and is untouched by this rule.
    ///
    /// **6,185 rows on the 2026-09-13 sweep — 14% of the whole artifact, and the entire reason Brave
    /// looked like 6,505 rows of browser noise**: 5,904 were <c>.com.brave.Browser.xO3RdG</c>-shaped
    /// temp files scattered across the profile, not a browser directory that could be excluded by
    /// path. Also seen: <c>.Q6L2SF6YDW.com.anthropic.claudefordesktop.Preferences.XXXXXX</c>,
    /// <c>.com.microsoft.VSCode.XXXXXX</c>, <c>.org.chromium.Chromium.XXXXXX</c>.
    ///
    /// The shape — a leading dot, a reverse-DNS bundle id of three or more labels, then exactly six
    /// alphanumerics — is the OS's own convention, not a vendor list (§2b), so it covers every app on
    /// any Mac including ones this codebase has never seen. It deliberately matches under user
    /// directories too: <c>Downloads/.com.brave.Browser.BlGCH4</c> is the half-written scratch file a
    /// download passes through, never the download itself.
    /// </summary>
    private static readonly Regex AtomicWriteTempFile = new(
        @"(?:^|/)\.[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*){2,}\.[A-Za-z0-9]{6}$",
        RegexOptions.Compiled);

    /// <summary>F10: the same staging shape whose target name holds spaces (<c>.com.brave.Browser.Local State.Xy3QzA</c>). The random suffix must
    /// carry a digit or mixed case, as every measured one does, so a hidden user file like <c>.a.b.c.Plans for June.pdf.hidden</c> is kept.</summary>
    private static readonly Regex AtomicWriteTempFileNamed = new(
        @"(?:^|/)\.[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*){2,}\.[^/]+\.(?=[A-Za-z0-9]{6}$)(?:(?=[^/]*\d)|(?=[^/]*[a-z])(?=[^/]*[A-Z]))[A-Za-z0-9]{6}$",
        RegexOptions.Compiled);

    /// <summary>F18: <c>name.tmp.&lt;pid&gt;.&lt;hex&gt;</c> staging copy; the target file keeps its own row.</summary>
    private static readonly Regex PidTempStagingFile = new(@"\.tmp\.\d+\.[0-9a-f]{8,}$", RegexOptions.Compiled);

    private const string PreviousSystemPrefix = "Previous System/"; // F20: the pre-upgrade system copy, same OS-state rules apply beneath it


    /// <summary>The sibling convention for SQLite/NSFileManager staging on APFS — <c>.dat.nosync</c>
    /// plus a hex inode and a six-character suffix (985 rows measured). Same act, different
    /// writer.</summary>
    private static readonly Regex NoSyncStagingFile = new(
        @"(?:^|/)\.dat\.nosync[0-9A-Fa-f]+\.[A-Za-z0-9]{6}$", RegexOptions.Compiled);

    /// <summary>
    /// Round four — CLAUDE.md §1a, "if the person had been asleep, would this row still exist?".
    /// Everything here sits in a user-controlled path and would survive a path-only rule, which is
    /// exactly why §1a exists: these record a DAEMON acting on a person's data, not the person.
    /// All counts measured on the 2026-09-13 elevated sweep, against the post-round-three residual.
    ///
    ///  - **Media-library bundle machinery (230).** A <c>.photoslibrary</c>/<c>.musiclibrary</c>/
    ///    <c>.tvlibrary</c> is a bundle whose <c>database/</c>, <c>private/</c>, <c>resources/</c> and
    ///    <c>scopes/</c> subtrees belong to photoanalysisd, mediaanalysisd and cloudphotod. The
    ///    person's actual photos and songs are the bundle's ITEMS (<c>originals/</c>, <c>Masters/</c>,
    ///    <c>Modified/</c>), which this deliberately does not name and which produced ZERO events on
    ///    the measured host — so nothing a person imported or edited is at risk. This is the operator's
    ///    own worked example: cloud-sync churn under <c>~/Pictures</c> is noise, a screenshot saved to
    ///    <c>~/Downloads</c> is not, and only §1a separates them.
    ///  - **Sandbox staging copies (758).** <c>.sb-&lt;hex&gt;-&lt;random&gt;</c> — the private copy
    ///    macOS hands a sandboxed app when it reads a protected item. 99% of the Keychains bucket. The
    ///    real keychain writes are NOT matched and stay: a keychain write is credential evidence.
    ///  - **Database sidecars (312).** <c>-wal</c>/<c>-shm</c>/<c>-journal</c>/<c>.tmp</c> — the write,
    ///    never the document. Named in §1a's own list. The base database keeps its own row.
    ///  - **Driver/Wi-Fi diagnostic captures (217)** and **crash reports (190)** — CLAUDE.md §2's
    ///    EXCLUDE list names generic system crash dumps explicitly.
    ///  - **Sync/build client debug logs (210).** Dropbox's and Docker buildx's own trace output. The
    ///    SYNCED FILES are untouched — <c>.dropbox/logs</c> is the client narrating itself.
    ///
    /// **§1a's exception was checked on all of these:** none is the only surviving record of a user
    /// object. Every sidecar's base file, and every staged copy's original, carries its own separate
    /// row in the same scan.
    /// </summary>
    private static readonly (string Rule, Regex Pattern)[] DaemonActivityOnUserData =
    {
        ("media-library-machinery",
            new Regex(@"\.(?:photos|music|tv|photo|ap)library/(?:database|private|resources|caches|scopes|external)/",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("sandbox-staging-copy",
            new Regex(@"\.sb-[0-9a-f]+-[A-Za-z0-9]+$", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("database-sidecar",
            new Regex(@"-(?:wal|shm|journal)$|\.tmp$", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("driver-diagnostic-capture",
            new Regex(@"^private/var/log/CoreCapture/", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("crash-diagnostic-report",
            new Regex(@"Library/Logs/DiagnosticReports/", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("client-debug-log",
            new Regex(@"^Users/[^/]+/\.(?:dropbox/logs|docker/buildx)/", RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // Round five, same §1a test, measured on the 2026-09-13 sweep's own residual (12,048 rows).
        //
        // iCloud Drive's SYNC STAGING AREA (4,498 rows, 37% of that residual) — the largest single
        // bucket left, and the clearest §1a case in the whole programme. `Application Support/CloudDocs/
        // session/d/content-789-c-<GUID>.epub/item/OPS/...` is cloudd's own staging copy under a
        // machine-assigned name. The USER'S iCloud files live somewhere else entirely — `Library/Mobile
        // Documents/com~apple~CloudDocs/` — and those 919 rows are untouched, which is what satisfies
        // §1a's exception: every user object named in the staging area still has its own row under its
        // real name. Nothing here is the last record of anything.
        ("cloud-sync-staging",
            new Regex(@"^(?:Users/[^/]+/)?Library/Application Support/CloudDocs/session/",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // Chromium's component/extension updater (354) — Safe Browsing lists, CRX caches, certificate
        // revocation, origin trials. Vendor data the browser downloads for itself on a timer; the
        // person never asked for any of it. Cookies/History/Bookmarks/Login Data are not named and
        // stay fully visible, as everywhere else in this file.
        ("browser-component-updater",
            new Regex(@"/(?:Safe Browsing|component_crx_cache|extensions_crx_cache|Crowd Deny|CertificateRevocation|PKIMetadata|OriginTrials|Subresource Filter|TpcdMetadata|WidevineCdm|MediaFoundationWidevineCdm|ZxcvbnData|FileTypePolicies|SSLErrorAssistant|TrustTokenKeyCommitments|OptimizationHints|AutofillStates|PrivacySandboxAttestationsPreloaded)/",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // Crash/usage telemetry an application phones home with (295) — Microsoft ApplicationInsights,
        // Sentry, Apple's sfanalytics. CLAUDE.md §2 names telemetry caches in its EXCLUDE list.
        ("telemetry-analytics",
            new Regex(@"/(?:ApplicationInsights|sentry|DiagnosticsAgent|Analytics|Telemetry|sfanalytics)/",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // OS daemon runtime state (92): pid/socket files, the legacy ASL log store, protected daemon
        // state, and the software-update staging directory.
        ("os-daemon-runtime",
            new Regex(@"^private/(?:var/run/|var/log/asl/|var/protected/|var/tmp/SoftwareUpdateCore)",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // Compiled GPU shader caches (20) — rebuilt from scratch by the driver, hold no authored content.
        ("gpu-shader-cache",
            new Regex(@"/(?:DawnWebGPUCache|DawnGraphiteCache|ShaderCache|GrShaderCache|GraphiteDawnCache)/",
                RegexOptions.Compiled | RegexOptions.IgnoreCase)),

        // Office autorecovery and lock scratch (84) — `~WRS{GUID}` and `~$name`. The DOCUMENT keeps its
        // own row; this is Word's crash-safety bookkeeping around it.
        ("office-autorecovery-temp",
            new Regex(@"/~WRS\{[0-9A-Fa-f-]+\}|/~\$[^/]+$", RegexOptions.Compiled)),
    };

    private static readonly string[] BrowserStorageFragments =
    {
        "/Sessions/", "/Local Storage/", "/Session Storage/", "/Shared Dictionary/",
        "/adblock_cache/", "/Code Cache/", "/GPUCache/", "/DawnCache/", "/blob_storage/", "/Crashpad/",
    };

    /// <summary>
    /// The interior of a macOS application bundle. A bundle's contents are vendor-shipped, and the one
    /// act that matters — the app being installed, updated or dropped onto the machine — is already ONE
    /// row in <c>crossplatform.osmetrics :: Installed Applications</c> (CLAUDE.md §2c). Measured on a real
    /// elevated sweep: 99,286 of 160,920 FSEvents rows (62%) were bundle interiors, 88,417 of them a single
    /// Ableton Live update staging its new bundle beside a <c>.app.Old</c> backup of the previous one.
    /// The <c>.app</c> suffix is the OS's own bundle convention (§2b: prefer a native signal), and the
    /// <c>.app.&lt;suffix&gt;</c> variant catches an installer's backup/staging copy of a bundle.
    /// **The bundle's OWN row is kept** — the match requires a further path segment — so a suspect
    /// dropping <c>Applications/evil.app</c> still surfaces; only its vendor-shipped guts are dropped.
    /// False-positive-checked against the measured sweep: ZERO matches under Desktop, Documents,
    /// Downloads, Pictures, Movies or Music. Known over-match, accepted as harmless: a directory that
    /// merely contains ".App." mid-name (`Microsoft.NETCore.App.Ref`, 6 rows — a .NET reference pack,
    /// vendor SDK content either way).
    /// </summary>
    private static readonly Regex AppBundleInterior = new(
        @"(?:^|/)[^/]+\.app(?:\.[^/]+)?/", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Strips a leading <c>Users/&lt;name&gt;/</c> so a home-relative rule matches both a
    /// user's copy and the volume-root copy of the same Apple-managed directory.</summary>
    private static readonly Regex UserHomePrefix = new(@"^Users/[^/]+/", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    internal static string? HardExcludeRuleId(string rawPath, IReadOnlyDictionary<string, byte>? runScratchNames = null)
    {
        if (rawPath.StartsWith(PreviousSystemPrefix, StringComparison.Ordinal))
            return HardExcludeRuleId(rawPath[PreviousSystemPrefix.Length..], runScratchNames) is { } inner ? "previous-system:" + inner : null;

        foreach (var prefix in HardExcludedPathPrefixes)
            if (rawPath.StartsWith(prefix, StringComparison.Ordinal))
                return "prefix:" + prefix;

        var homeRelative = UserHomePrefix.Match(rawPath) is { Success: true } m
            ? rawPath[m.Length..]
            : rawPath;
        foreach (var prefix in HomeRelativeExcludedPrefixes)
            if (homeRelative.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return "home-prefix:" + prefix;

        foreach (var fragment in DependencyCacheContainsFragments)
            if (rawPath.Contains(fragment, StringComparison.OrdinalIgnoreCase))
                return "dependency-cache:" + fragment;

        if (AppBundleInterior.IsMatch(rawPath))
            return "app-bundle-interior";

        if (OwnScratchPath.IsMatch(rawPath) || ServicingArtifactFilter.IsInOwnScratch(rawPath, runScratchNames))
            return "forensight-own-scratch";

        if (DeveloperToolchainState.IsMatch(rawPath))
            return "developer-toolchain-state";

        if (AtomicWriteTempFile.IsMatch(rawPath) || NoSyncStagingFile.IsMatch(rawPath))
            return "atomic-write-temp-file";

        if (AtomicWriteTempFileNamed.IsMatch(rawPath))
            return "atomic-write-temp-file-named";

        if (PidTempStagingFile.IsMatch(rawPath))
            return "pid-temp-staging-file";

        foreach (var (rule, pattern) in DaemonActivityOnUserData)
            if (pattern.IsMatch(rawPath))
                return rule;

        // ORDINAL, not OrdinalIgnoreCase: every name here is a fixed Chromium directory with fixed
        // casing, and the case-insensitive form matched ".claude/sessions/" — 14 assistant transcript
        // rows, exactly the user-intent evidence the toolchain rule above deliberately preserves.
        foreach (var fragment in BrowserStorageFragments)
            if (rawPath.Contains(fragment, StringComparison.Ordinal))
                return "browser-storage:" + fragment;

        return AppleBundleContainerPath.IsMatch(rawPath) ? "apple-bundle-container" : null;
    }

    public static Task<IReadOnlyList<Fact>> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // §2c aggregation: one accumulator per distinct (volume, path), built across every file
        // before a single Fact is emitted — never one Fact per raw record (that was the 1,370,460
        // baseline). Hard-exclude (bucket A) runs BEFORE a record ever reaches this dictionary.
        var accumulators = new Dictionary<(string Volume, string Path), Accumulator>();
        var hardExcludeCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        int totalSkipped = 0;
        bool capHit = false;
        int retainedRecords = 0; // B1: the cap counts RETAINED records only, so excluded noise cannot spend the budget
        int unreadFiles = 0;

        foreach (var fseventsDir in CandidateDirectories(moduleId, context))
        {
            if (capHit)
            {
                unreadFiles += CountLogFiles(fseventsDir);
                continue;
            }

            var volume = Path.GetDirectoryName(fseventsDir) ?? fseventsDir;

            IReadOnlyList<string> files;
            try
            {
                if (!Directory.Exists(fseventsDir))
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: '{fseventsDir}' not present — skipped.");
                    continue;
                }
                // Targeted: ONE known directory, top-level only — never a recursive/full-disk crawl.
                files = NewestFirst(Directory.EnumerateFiles(fseventsDir)).Take(MaxFilesPerDirectory).ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: listing '{fseventsDir}' failed ({ex.GetType().Name}) — likely needs Full Disk " +
                    "Access (TCC) or elevation. Skipped, other volumes unaffected.");
                continue;
            }

            for (var fi = 0; fi < files.Count; fi++)
            {
                var file = files[fi];
                if (retainedRecords >= FsEventsParser.MaxRecords)
                {
                    capHit = true;
                    unreadFiles += files.Count - fi;
                    break;
                }

                try
                {
                    using var fileStream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: reading '{file}' via the standard file API (no macOS raw-volume-bypass " +
                        "route exists in this codebase yet — disclosed fallback, may touch this file's atime).");

                    var (buffer, gzipTruncated) = ReadGzipCapped(fileStream, MaxDecompressedBytesPerFile);
                    if (gzipTruncated)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"{Sub}: '{file}' decompressed past the {MaxDecompressedBytesPerFile / (1024 * 1024):N0}MB " +
                            "per-file cap — only the data up to the cap was parsed (zip-bomb defense).");

                    var records = FsEventsParser.Parse(buffer, out int skipped, out bool parseTruncated);
                    totalSkipped += skipped;
                    if (parseTruncated)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"{Sub}: '{file}' stopped early — an unrecognized page signature or an impossible " +
                            "declared page size was hit. Records parsed before that point are kept.");

                    foreach (var r in records)
                    {
                        if (retainedRecords >= FsEventsParser.MaxRecords)
                        {
                            capHit = true;
                            unreadFiles += files.Count - fi - 1;
                            break;
                        }

                        var excludeRuleId = HardExcludeRuleId(r.Path, context.ScratchNamesCreated);
                        if (excludeRuleId is not null)
                        {
                            hardExcludeCounts[excludeRuleId] = hardExcludeCounts.GetValueOrDefault(excludeRuleId) + 1;
                            continue;
                        }

                        retainedRecords++;
                        var key = (volume, r.Path);
                        if (!accumulators.TryGetValue(key, out var acc))
                        {
                            acc = new Accumulator();
                            accumulators[key] = acc;
                        }
                        acc.Add(r, file);
                    }
                    if (capHit) break;   // the cap fell mid-file: the files after it are already counted unread
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    // InvalidDataException also covers a GZipStream that isn't actually valid gzip
                    // (a corrupt/truncated/hostile file) — isolate this ONE file, siblings unaffected.
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{Sub}: '{file}' failed to read/decompress ({ex.GetType().Name}) — skipped, other files unaffected.");
                }
            }
        }

        if (totalSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {totalSkipped:N0} page(s) across all files were ABANDONED PART-WAY THROUGH — a " +
                "record ran past the page boundary with no path terminator, or the space left could not " +
                "hold a full trailer. Read this as a page count, not a record count, and note what is lost: " +
                "records already parsed from that page are kept, but the REMAINDER OF THAT PAGE IS NOT " +
                "PARSED — the walk resumes at the next page boundary, so any intact records sitting after " +
                "the fault within the same page are not recovered. Records in every other page, before and " +
                "after, are unaffected. An FSEvents page holds many records, so N here is a floor on what " +
                "was skipped and never a total. Expected causes are a truncated trailing page and a gzip " +
                "member that ended mid-record, neither of which is corruption of the records already read.");
        if (capHit)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: hit the {FsEventsParser.MaxRecords:N0}-record cap for this run — the timeline is TRUNCATED " +
                $"(cap counts retained records only; logs read newest-first; {unreadFiles:N0} oldest log file(s) not read, " +
                "plus the unread tail of the file the cap fell in).");

        context.Footprint.Record(FootprintKind.Other, moduleId, DescribeHardExcludes(hardExcludeCounts));

        var sweepRoots = ResolveSweepRoots(moduleId, context);
        var loggedOutputDirs = OutputDirectoriesNamedByTheLog(accumulators.Keys);
        var facts = new List<Fact>(accumulators.Count);
        var ownOutputRows = 0;
        var ownOutputRecords = 0;
        var fromLogOnly = 0;
        foreach (var (key, acc) in accumulators)
        {
            var onDisk = IsOwnReportOutputRow(key.Volume, key.Path);
            var inLog = !onDisk && IsUnderLoggedOutputDir(key.Volume, key.Path, loggedOutputDirs);
            if (onDisk || inLog)
            {
                ownOutputRows++;
                ownOutputRecords += acc.RecordCount;
                if (inLog) fromLogOnly++;
                continue;
            }
            facts.Add(ToAggregatedFact(moduleId, key.Volume, key.Path, acc, sweepRoots));
        }

        if (ownOutputRows > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {ownOutputRows:N0} aggregated row(s) covering {ownOutputRecords:N0} raw record(s) were " +
                "excluded as THIS TOOL'S OWN REPORT OUTPUT — a directory holding both 'facts.json' and " +
                "'report.html', i.e. a folder a previous ForenSight run wrote. A previous run's output is not " +
                $"evidence about the target. Of those, {fromLogOnly:N0} were identified from THE LOG ITSELF " +
                $"({loggedOutputDirs.Count:N0} directory/directories in which FSEvents recorded both marker " +
                "files) rather than from the live filesystem — that is what reaches an output folder which has " +
                "since been DELETED, and on the 2026-09-22 verification sweep it was the difference between " +
                "1,805 and 5,298 rows removed. REMAINING LIMIT, and it fails toward KEEPING a row: a marker " +
                "file whose creation fell outside the surviving log window and whose directory is now gone " +
                "cannot be recognised by either route, so its rows are still reported.");

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    /// <summary>B1: log files newest first by mtime (a stat), filename breaking ties, so a record cap cuts the OLDEST history.
    /// Not by name alone: the hex event id restarts after a store reset, so a post-reset log can sort below older ones.</summary>
    internal static IEnumerable<string> NewestFirst(IEnumerable<string> files) =>
        files.Where(f => LogFileName.IsMatch(Path.GetFileName(f)))
            .OrderByDescending(f => { try { return File.GetLastWriteTimeUtc(f); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return DateTime.MinValue; } })
            .ThenByDescending(f => Path.GetFileName(f), StringComparer.OrdinalIgnoreCase);

    /// <summary>Log files in one .fseventsd directory that a read would reach (capped like the read), for the cap disclosure; 0 when unreadable.</summary>
    internal static int CountLogFiles(string dir)
    {
        try { return Math.Min(MaxFilesPerDirectory, Directory.EnumerateFiles(dir).Count(f => LogFileName.IsMatch(Path.GetFileName(f)))); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return 0; }
    }

    /// <summary>Every static hard-exclude rule id, so a rule that removed nothing is printed at zero (§2a), never silently absent.</summary>
    internal static IEnumerable<string> StaticHardExcludeRuleIds() =>
        HardExcludedPathPrefixes.Select(p => "prefix:" + p)
            .Concat(HomeRelativeExcludedPrefixes.Select(p => "home-prefix:" + p))
            .Concat(DependencyCacheContainsFragments.Select(f => "dependency-cache:" + f))
            .Concat(new[] { "app-bundle-interior", "forensight-own-scratch", "developer-toolchain-state", "atomic-write-temp-file", "atomic-write-temp-file-named", "pid-temp-staging-file" })
            .Concat(DaemonActivityOnUserData.Select(d => d.Rule))
            .Concat(BrowserStorageFragments.Select(f => "browser-storage:" + f))
            .Append("apple-bundle-container")
            .Distinct(StringComparer.Ordinal);

    /// <summary>The per-rule hard-exclude disclosure: matched rules by count, then every static rule that matched nothing as id=0, the Previous System total apart.</summary>
    internal static string DescribeHardExcludes(IReadOnlyDictionary<string, int> counts)
    {
        var previous = counts.Where(kv => kv.Key.StartsWith("previous-system:", StringComparison.Ordinal)).Sum(kv => kv.Value);
        var matched = counts.Where(kv => !kv.Key.StartsWith("previous-system:", StringComparison.Ordinal)).OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal).ToList();
        var zero = StaticHardExcludeRuleIds().Where(id => !counts.ContainsKey(id)).ToList();
        var perRule = (matched.Count == 0 ? "none matched" : string.Join("; ", matched.Select(kv => $"{kv.Key}={kv.Value}")))
            + (zero.Count == 0 ? "" : "; zero-match: " + string.Join(", ", zero.Select(id => $"{id}=0")));
        return $"{Sub}: {counts.Values.Sum():N0} raw record(s) were hard-excluded at collection (never aggregated, never " +
            "in facts.json) — root-owned OS state, Apple's own metadata bookkeeping already parsed properly by " +
            "another module, crash dumps, and the com.apple.* bundle-id namespace under sandboxed Containers. " +
            $"Per-rule counts: {perRule}. Previous System (the pre-upgrade system copy, same rules beneath it): {previous:N0} record(s) in total, " +
            "listed above under their 'previous-system:' ids. A rule at zero on a real host is worth checking: that is what a leading-slash prefix bug looks like.";
    }

    /// <summary>
    /// True when an aggregated <c>(volume, path)</c> row describes a file inside a folder a previous
    /// ForenSight run wrote its report into — <see cref="SystemPathExclusions.IsOwnReportOutput"/>'s
    /// 'facts.json' + 'report.html' marker pair. The tool reading its own output back is not evidence
    /// about the target, and that reasoning is already this codebase's (the shared helper's own
    /// comment records a 5.2 GB carve output contributing 743 files on an earlier host).
    ///
    /// WHY THIS IS HERE AND NOT SIMPLY REUSED. The shared helper takes an ABSOLUTE path and asks the
    /// filesystem. An FSEvents path is stored VOLUME-RELATIVE ('Users/x/…', no leading slash — a
    /// property of the on-disk format), so handing it over unchanged resolves against the process
    /// working directory rather than the volume, and the check silently never fires. That is exactly
    /// how this went unnoticed: the helper had been WRITTEN, this collector even names it in a
    /// comment, and it had never been called here. Measured on the whole-disk sweep of 2026-09-22 it
    /// was worth 5,312 rows — 34.6% of the entire FSEvents artifact.
    ///
    /// CEILING, disclosed rather than hidden: FSEvents is a HISTORICAL log and File.Exists answers
    /// about the filesystem as it is NOW, so an output folder that has since been deleted is not
    /// recognised and its rows are kept. That direction is the safe one — the failure mode is
    /// reporting too much, never silently dropping evidence.
    ///
    /// The composed path is checked per DISTINCT (volume, path) rather than per raw record, so a
    /// run with 267,722 records makes at most one test per aggregated row, and the shared helper
    /// memoises per directory on top of that.
    /// </summary>
    internal static bool IsOwnReportOutputRow(string volume, string relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
            return false;
        try
        {
            return SystemPathExclusions.IsOwnReportOutput(Path.Combine(volume, relativePath));
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return false; // an unusable path is kept, never dropped on an error
        }
    }

    /// <summary>
    /// Directories in which THE LOG ITSELF records both <c>facts.json</c> and <c>report.html</c> —
    /// a previous ForenSight output folder, identified from the evidence rather than from the disk.
    ///
    /// WHY THIS EXISTS. <see cref="IsOwnReportOutputRow"/> asks the live filesystem, so it cannot see
    /// an output folder that has since been DELETED — a real and disclosed ceiling. Measured on the
    /// M6 verification sweep it was the dominant case: of 5,298 own-output rows, the filesystem route
    /// reached 1,805 and <b>3,493 belonged to seven deleted output directories</b> that FSEvents had
    /// faithfully recorded being written. The artifact knows what the disk has forgotten, which is
    /// the whole reason an FSEvents store is worth reading.
    ///
    /// Same marker pair and therefore the same false-positive profile as the filesystem route: both
    /// names must appear, in the same directory, on the same volume.
    /// </summary>
    private static HashSet<(string Volume, string Dir)> OutputDirectoriesNamedByTheLog(
        IEnumerable<(string Volume, string Path)> keys)
    {
        var seen = new Dictionary<(string, string), (bool Facts, bool Report)>();
        foreach (var (volume, path) in keys)
        {
            var name = PosixFileName(path);
            var isFacts = string.Equals(name, "facts.json", StringComparison.Ordinal);
            var isReport = string.Equals(name, "report.html", StringComparison.Ordinal);
            if (!isFacts && !isReport)
                continue;
            var key = (volume, PosixDirectory(path));
            var cur = seen.GetValueOrDefault(key);
            seen[key] = (cur.Facts || isFacts, cur.Report || isReport);
        }
        return seen.Where(kv => kv.Value.Facts && kv.Value.Report).Select(kv => kv.Key).ToHashSet();
    }

    /// <summary>True when <paramref name="path"/> sits at or below one of the log-identified output
    /// directories. Walks the same bounded ancestor chain the filesystem route uses, because carved
    /// output and per-case subfolders sit a level or two below the folder carrying the markers.</summary>
    private static bool IsUnderLoggedOutputDir(
        string volume, string path, HashSet<(string Volume, string Dir)> outputDirs)
    {
        if (outputDirs.Count == 0)
            return false;
        var dir = PosixDirectory(path);
        for (var depth = 0; depth < 6 && dir.Length > 0; depth++)
        {
            if (outputDirs.Contains((volume, dir)))
                return true;
            var next = PosixDirectory(dir);
            if (next == dir)
                break;
            dir = next;
        }
        return false;
    }

    /// <summary>FSEvents paths are stored volume-relative with '/' separators whatever the host, so
    /// they are split explicitly rather than through Path.*, which would follow the platform.</summary>
    private static string PosixDirectory(string path)
    {
        var i = path.LastIndexOf('/');
        return i <= 0 ? string.Empty : path[..i];
    }

    private static string PosixFileName(string path)
    {
        var i = path.LastIndexOf('/');
        return i < 0 ? path : path[(i + 1)..];
    }

    /// <summary>The current user's (or, elevated, every resolved user's) high-value document roots
    /// — Desktop, Downloads, Pictures, iCloud Drive, etc. — reused as-is via
    /// <see cref="BrowserHomes.ResolveHomeDirectories"/> + <see cref="DocumentRoots.Resolve"/> rather
    /// than a second path-labelling helper. Used only to flag an aggregated FSEvents row that sits
    /// under a known user-content root when it is not already flagged created-then-deleted/deleted
    /// (see <see cref="ToAggregatedFact"/>'s risk_indicator ordering).</summary>
    private static IReadOnlyList<string> ResolveSweepRoots(string moduleId, CollectionContext context)
    {
        var roots = new List<string>();
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
            roots.AddRange(DocumentRoots.Resolve(home));
        return roots;
    }

    /// <summary>Every locally-mounted volume's <c>.fseventsd</c>: <c>/.fseventsd</c> first (kept —
    /// correct pre-Catalina and on a non-split single-volume layout, cheap to check), then each
    /// <see cref="DriveInfo"/>-reported <see cref="DriveType.Fixed"/> mount (covers the boot
    /// volume's real Data split — typically <c>/System/Volumes/Data</c>, discovered from the live
    /// mount table, never assumed — plus external volumes under <c>/Volumes</c>). Bounded (defensive
    /// cap below), targeted, never a filesystem walk, never a process spawn.</summary>
    // internal (not private): the forensic-integrity test that would have caught the
    // hardcoded-"/.fseventsd"-only bug calls this directly on a real macOS host and asserts the
    // resolved list actually reaches a real directory — a synthetic-only test proved nothing here.
    internal static IReadOnlyList<string> CandidateDirectories(string moduleId, CollectionContext context)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var dirs = new List<string>();
        void AddCandidate(string dir) { if (seen.Add(dir)) dirs.Add(dir); }

        // Pre-Catalina / non-split hosts.
        AddCandidate("/.fseventsd");
        // Catalina+ System/Data split: the boot store lives on the Data volume and is NOT firmlinked
        // to /. Named explicitly because DriveInfo.GetDrives() does not surface this mount on macOS
        // (verified on a real host: it omits /System/Volumes/Data and reports an unmounted
        // /Volumes/Macintosh HD instead). A fixed OS location, not a user path.
        AddCandidate("/System/Volumes/Data/.fseventsd");

        DriveInfo[] drives;
        try
        {
            drives = DriveInfo.GetDrives();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: enumerating mounted volumes failed ({ex.GetType().Name}) — only '/.fseventsd' was checked.");
            return dirs;
        }

        // Fixed only: excludes the Ram-backed /dev, Network auto-mounts (e.g. NFS home directories),
        // and transient AppTranslocation mounts DriveInfo also reports on macOS — none of those are
        // a real APFS volume that could hold an FSEvents store.
        // Exempt from the volume boundary (operator, 2026-11-13): a fixed-path, OS-kept record of acts made while a drive was attached; never a tree walk. Disclosed below.
        var mountedFixed = drives.Where(d => d.DriveType == DriveType.Fixed).Take(MaxVolumes).Select(d => d.Name).ToList();
        foreach (var root in mountedFixed)
            AddCandidate(Path.Combine(root, ".fseventsd"));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: read the fixed-path '.fseventsd' of {mountedFixed.Count:N0} mounted volume(s) ({string.Join(", ", mountedFixed)}) — an OS-maintained record of what was done while each was attached, not a scan of the drive; no other path on those volumes was opened.");

        return dirs;
    }

    /// <summary>Decompress a gzip stream up to <paramref name="capBytes"/>, TRUNCATING (not
    /// throwing) if the decompressed data would exceed it — the same truncate-and-disclose
    /// tradeoff <c>UsnJrnlCollector.ReadCapped</c> already applies, but here the cap guards
    /// against attacker-controlled decompression EXPANSION (a zip bomb), not just a large file.
    /// </summary>
    private static (byte[] Buffer, bool Truncated) ReadGzipCapped(Stream compressed, long capBytes)
    {
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress, leaveOpen: true);
        using var mem = new MemoryStream();
        var chunk = new byte[81920];
        long total = 0;
        bool truncated = false;
        int n;
        while ((n = gzip.Read(chunk, 0, chunk.Length)) > 0)
        {
            long room = capBytes - total;
            if (room <= 0)
            {
                truncated = true;
                break;
            }
            int toWrite = n > room ? (int)room : n;
            mem.Write(chunk, 0, toWrite);
            total += toWrite;
            if (toWrite < n)
            {
                truncated = true;
                break;
            }
        }
        return (mem.ToArray(), truncated);
    }

    /// <summary>Per-<c>(volume, path)</c> running aggregate (docs/PLAN-FIXES-2026-09-10.md Item 1
    /// §(c)1). Nothing invented, nothing lost below the path level: <see cref="RecordCount"/>, the
    /// OR-accumulated flag union, and the event-id span are exact aggregates over the complete
    /// stream — per-event rows are not kept separately, mirroring the auditd/sudo §2c precedent
    /// (decode sub-records into the merged row, don't also keep them as rows).</summary>
    // internal (not private): FsEventsAggregationTests builds one directly to exercise the merge
    // logic without needing a real .fseventsd directory on disk.
    internal sealed class Accumulator
    {
        public uint FlagsUnion;
        public ulong FirstEventId;
        public ulong LastEventId;
        public int RecordCount;
        public bool LastIsDirectory;
        public bool CreatedSeen;
        public bool RemovedSeen;
        public FsEventsParser.DlsVersion LastDlsVersion;
        public readonly HashSet<string> SourceFiles = new(StringComparer.Ordinal);

        private ulong _highestEventIdSeen;
        private bool _hasHighest;

        public void Add(FsEventsParser.FsEventRecord r, string sourceFile)
        {
            FlagsUnion |= r.EventFlags;
            if (RecordCount == 0)
            {
                FirstEventId = r.EventId;
                LastEventId = r.EventId;
            }
            else
            {
                if (r.EventId < FirstEventId) FirstEventId = r.EventId;
                if (r.EventId > LastEventId) LastEventId = r.EventId;
            }
            RecordCount++;

            if ((r.EventFlags & (uint)FsEventsParser.FsEventFlag.Created) != 0) CreatedSeen = true;
            if ((r.EventFlags & (uint)FsEventsParser.FsEventFlag.Removed) != 0) RemovedSeen = true;
            SourceFiles.Add(sourceFile);

            // item_type/dls_version reflect the record with the HIGHEST event id — the most recent
            // state, per the plan's spec — not merely the last one processed (file iteration order
            // is not guaranteed to be event-id order across multiple log files).
            if (!_hasHighest || r.EventId >= _highestEventIdSeen)
            {
                _hasHighest = true;
                _highestEventIdSeen = r.EventId;
                LastIsDirectory = (r.EventFlags & (uint)FsEventsParser.FsEventFlag.IsDirectory) != 0;
                LastDlsVersion = r.Version;
            }
        }
    }

    private const int MaxSourceFilesListed = 5; // disclosed via a "(+N more)" suffix when exceeded, never silently truncated

    // internal (not private): FsEventsAggregationTests calls this directly with a hand-built
    // Accumulator to assert the emitted fact's fields without a real .fseventsd directory on disk.
    internal static Fact ToAggregatedFact(string moduleId, string volume, string path, Accumulator acc, IReadOnlyList<string> sweepRoots)
    {
        var sourceFilesOrdered = acc.SourceFiles.OrderBy(f => f, StringComparer.Ordinal).ToList();
        var sourceFilesField = sourceFilesOrdered.Count <= MaxSourceFilesListed
            ? string.Join("; ", sourceFilesOrdered)
            : string.Join("; ", sourceFilesOrdered.Take(MaxSourceFilesListed)) + $" (+{sourceFilesOrdered.Count - MaxSourceFilesListed} more)";

        // risk_indicator ordered lookup (§(c)1): created-then-deleted -> deleted -> known
        // user-content root -> null. FSEvents paths carry no leading slash (see class doc's "THE
        // TRAP"), so a leading "/" is added back before matching against DocumentRoots.Resolve's
        // absolute roots — correct for the boot volume, and harmlessly non-matching (null) for any
        // other mounted volume's own paths.
        string? riskIndicator;
        if (acc.CreatedSeen && acc.RemovedSeen)
            riskIndicator = "Created then deleted";
        else if (acc.RemovedSeen)
            riskIndicator = "Deleted";
        else
        {
            var label = DocumentRoots.LabelFor("/" + path, sweepRoots);
            riskIndicator = label == "(other)" ? null : label;
        }

        var fields = new Dictionary<string, string?>
        {
            ["path"] = path,
            ["item_type"] = acc.LastIsDirectory ? "Directory" : "File",
            ["event_flags_raw"] = "0x" + acc.FlagsUnion.ToString("x8"),
            ["event_flags_decoded"] = FsEventsParser.DecodeFlags(acc.FlagsUnion),
            ["record_count"] = acc.RecordCount.ToString(),
            ["first_event_id"] = acc.FirstEventId.ToString(),
            ["last_event_id"] = acc.LastEventId.ToString(),
            ["source_log_files"] = sourceFilesField,
            ["volume"] = volume,
            ["dls_version"] = acc.LastDlsVersion switch
            {
                FsEventsParser.DlsVersion.V3 => "DLS3",
                FsEventsParser.DlsVersion.V2 => "DLS2",
                _ => "DLS1",
            },
            ["risk_indicator"] = riskIndicator,
        };
        // Never "No" (§(c)1) — the field is present only when both were actually seen.
        if (acc.CreatedSeen && acc.RemovedSeen)
            fields["created_then_deleted"] = "Yes";

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, fields);
    }
}
