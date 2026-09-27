using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Stock operating-system directories that a file scanner, content extractor, YARA sweep or carving
/// routine skips by default (CLAUDE.md, Forensic Relevance Standard §2/§3.1). Shared rather than
/// re-listed per module so one definition governs every walk.
///
/// WHY, measured on a real Ubuntu 26.04 host (2026-09-03): a Lab content-extraction pass over `/`
/// produced 4,825 facts, of which **208 — 4.3% — were in user space**. The rest was Ubuntu's icon
/// theme, MIME database, /usr/share/doc, the software catalogue and snap images. Worse, 1,348 of
/// those files were sent through OCR, the single most expensive operation this tool performs, and
/// only 8 of those OCR runs were on a file under /home. The scan spent most of its time reading the
/// distribution back to itself.
///
/// TWO RULES KEEP THIS HONEST:
///
/// 1. **An explicitly targeted path is never excluded.** `--target /usr/share/icons` walks it; the
///    exclusions only apply to subtrees the operator did not ask for by name. An investigator who
///    suspects a stock directory can always reach it, with no flag to discover.
/// 2. **Every skip is counted and disclosed** in the footprint log, naming the prefixes applied, so
///    an empty result is never mistaken for a finding about the target.
///
/// Deliberately NOT excluded, though they sit under system roots: `/usr/local` and `/opt` (where
/// locally-installed software lives — user intent), `/usr/bin` and `/usr/sbin` (a tampered stock
/// binary is exactly what an IOC sweep is looking for), and every user home.
/// </summary>
public static class SystemPathExclusions
{
    private static readonly string[] LinuxPrefixes =
    {
        "/usr/share/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libexec/", "/usr/src/",
        "/usr/include/", "/lib/", "/lib32/", "/lib64/", "/boot/",
        "/snap/", "/var/lib/snapd/", "/var/lib/swcatalog/", "/var/lib/dpkg/", "/var/lib/apt/",
        "/var/cache/", "/proc/", "/sys/", "/run/",
    };

    private static readonly string[] WindowsFragments =
    {
        @"\windows\winsxs\", @"\windows\system32\", @"\windows\syswow64\", @"\windows\installer\",
        @"\windows\assembly\", @"\windows\softwaredistribution\", @"\windows\servicing\",
        @"\windows\fonts\", @"\programdata\package cache\", @"\$recycle.bin\$",
        // Stock trees this list was simply missing, each named by the Standard's own exclude
        // categories (default OS binaries and libraries; OS install caches; system caches). Found by
        // filtering Prefetch's referenced-file lists on the real Windows 11 ARM64 host, where they
        // were the whole remainder once System32 was excluded: XtaCache 287 references, Globalization
        // 210, Microsoft.NET 197, SyChpe32 145, UUS 111, AppPatch 108, SystemApps 105.
        @"\windows\globalization\",   // locale/sorting tables every process loads
        @"\windows\microsoft.net\",   // .NET Framework install
        @"\windows\apppatch\",        // application-compatibility shim databases
        @"\windows\systemapps\",      // inbox UWP shell components
        @"\windows\uus\",             // Windows Update update-stack packages
        @"\windows\xtacache\",        // ARM64 x86-emulation translation cache
        @"\windows\sychpe32\",        // ARM64 x86-compatible syscall thunks
        @"\windows\syschpe32\",
        @"\program files\windowsapps\", // MSIX/APPX vendor payload — the tree NtfsCollectionScope narrows
        // W-INSTALLROOT round two: TCG measured-boot logs (BINARY/ENCRYPTED_BLOB by content, 607 rows
        // on the real host) — admin-only OS boot-attestation state, no neighbour of it was ever kept
        // either (winsxs/system32/servicing above are the same class of tree).
        @"\windows\logs\",
        // NOT excluded, deliberately: \windows\inf (setupapi.dev.log is USB first-insert evidence),
        // \windows\prefetch, \windows\tasks, \windows\temp. NtfsCollectionScope keeps the same
        // subtrees for the same reason — they record an actor's actions, not the vendor's.
    };

    private static readonly string[] MacPrefixes =
    {
        "/System/", "/usr/share/", "/usr/lib/", "/usr/libexec/", "/Library/Caches/",
        "/private/var/db/", "/private/var/folders/", "/Library/Application Support/Apple/",
    };

    /// <summary>
    /// Machine-generated dependency trees, wherever they live — including under a user's home, which
    /// is why these are path FRAGMENTS rather than prefixes. The Standard names package-manager
    /// caches in its exclude list explicitly: nobody authored these files, a package manager
    /// downloaded them, and on the measured host they were the whole remainder after the stock-OS
    /// prefixes were applied (.nuget 114, .dotnet 136, /usr/local/dotnet 371).
    /// </summary>
    internal static readonly string[] DependencyCacheFragments =
    {
        "/.nuget/", "/.dotnet/", "/.npm/", "/.yarn/", "/.pnpm-store/", "/.cargo/registry/",
        "/.rustup/", "/.gradle/", "/.m2/repository/", "/.ivy2/", "/.gem/", "/.pub-cache/",
        "/.cpan/", "/.stack/", "/.cabal/", "/.opam/", "/.conda/", "/.pyenv/",
        "/node_modules/", "/__pycache__/", "/site-packages/", "/dist-packages/", "/vendor/bundle/",
        "/usr/local/dotnet/", "/usr/local/share/dotnet/", "/usr/local/lib/node_modules/",
        // Compiler output. The source beside it is the author's work; this is the toolchain's.
        "/obj/Debug/", "/obj/Release/", "/bin/Debug/", "/bin/Release/", "/target/debug/", "/target/release/",
    };

    /// <summary>
    /// A browser's own component and preference plumbing — WidevineCdm manifests, FileTypePolicies,
    /// SSLErrorAssistant, TrustTokenKeyCommitments, pkcs11.txt, xulstore.json. These sit under a
    /// user's home, so no prefix rule reaches them, and they are the browser's installation state
    /// rather than anything the person browsing did.
    ///
    /// The browsing itself — history, cookies, downloads, logins, sessions — belongs to the
    /// `crossplatform.browser` module, which reads those databases properly. A generic text sweep
    /// over a browser profile only ever finds this plumbing.
    /// </summary>
    private static readonly string[] BrowserInternalFragments =
    {
        "/widevinecdm/", "/filetypepolicies/", "/sslerrorassistant/", "/trusttokenkeycommitments/",
        "/originTrials/", "/optimizationhints/", "/pkiMetadata/", "/certificaterevocation/",
        "/safebrowsing/", "/component_crx_cache/", "/scoped_dir", "/extensions/temp/",
        "/crashpad/", "/grshadercache/", "/shadercache/", "/gpucache/",
        "/features/", "/datareporting/", "/shield-preference-experiments",
        // docs/PLAN-FIXES-2026-09-10.md Item 1 bucket B: sampled directly under a real Brave/Chrome
        // profile — the same class of browser-internal plumbing as the fragments above, extended
        // here so macOS FSEvents' new noise-rules.json entries (mac-fsevents-*) reuse this one list
        // instead of a second, parallel one. Two are files, not directories, so no trailing slash.
        "/service worker/", "/indexeddb/", "/webstorage/", "/network persistent state",
        "/local state", "/ads_service/", "/local extension settings/",
        "-journal", // e.g. "Cookies-journal" — a SQLite rollback journal, not a directory fragment
    };

    /// <summary>Files that mark a directory as one of THIS TOOL's own report outputs. A previous
    /// run's output folder is not evidence about the target — on the measured host a 5.2 GB carve
    /// output under the operator's home contributed 743 files, the tool reading itself back.</summary>
    private static readonly string[] OutputDirectoryMarkers = { "facts.json", "report.html" };

    /// <summary>Directories already tested for the output-folder signature. A content walk revisits
    /// the same parent thousands of times and each test is two File.Exists calls.</summary>
    private static readonly Dictionary<string, bool> OutputDirCache = new(StringComparer.Ordinal);

    /// <summary>True when <paramref name="path"/> is THIS run's --output folder or lies below it — a sibling
    /// module may be writing a RAM image, carved/ files or a snapshot mount there concurrently.</summary>
    public static bool IsInsideOutputDirectory(string path, string? outputDirectory)
    {
        if (string.IsNullOrEmpty(outputDirectory))
            return false;
        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));
            return full.Equals(root, StringComparison.OrdinalIgnoreCase)
                || full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>True when <paramref name="path"/> sits inside a directory this tool previously wrote
    /// a report into. Walks the ancestor chain, because the carved files sit a level or two below
    /// the folder carrying the markers.</summary>
    public static bool IsOwnReportOutput(string path)
    {
        var dir = Path.GetDirectoryName(path);
        for (var depth = 0; dir is not null && depth < 6; depth++, dir = Path.GetDirectoryName(dir))
        {
            lock (OutputDirCache)
            {
                if (OutputDirCache.TryGetValue(dir, out var cached))
                {
                    if (cached) return true;
                    continue;
                }
            }

            bool isOutput;
            try
            {
                isOutput = OutputDirectoryMarkers.All(m => File.Exists(Path.Combine(dir, m)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                isOutput = false;
            }

            lock (OutputDirCache) { OutputDirCache[dir] = isOutput; }
            if (isOutput) return true;
        }
        return false;
    }

    /// <summary>True when <paramref name="path"/> contains one of <see cref="BrowserInternalFragments"/>
    /// — a browser's own component/preference plumbing directory or write-sidecar naming. Exposed
    /// standalone (rather than only via <see cref="IsStockSystemPath"/>) for W-BROWSERINT
    /// (docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.4/§2.1/§2.2): a rule scoped to INSIDE a specific resolved
    /// Firefox profile root needs just the fragment test, not the OS-prefix/dependency-cache/own-
    /// output checks that come with the full stock-system-path decision.</summary>
    public static bool ContainsBrowserInternalFragment(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        var normalized = path.Replace('\\', '/');
        return BrowserInternalFragments.Any(f => normalized.Contains(f, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// True when <paramref name="path"/> lies in a stock OS directory AND the operator did not
    /// explicitly target that directory.
    /// </summary>
    /// <param name="targetPath">The scan's `--target`. A path at or below it that the operator named
    /// directly is always walked — see rule 1 in the type comment.</param>
    /// <summary>
    /// M-FINDING-1. On macOS the read-only System volume is ALSO mounted at <c>/Volumes/Macintosh HD</c>
    /// — the ordinary state of a Mac, not a quirk. So a walk of <c>/</c> reaches every system file by a
    /// SECOND path, and two things go wrong at once:
    ///
    /// 1. <c>/Volumes/Macintosh HD/System/Library/...</c> does not start with <c>/System/</c>, so none
    ///    of the exclusions fire on the second copy and the whole stock OS tree is walked in full.
    /// 2. <see cref="IsUserSpace"/> counts anything under <c>/Volumes/</c> as USER DATA — correct for an
    ///    examiner's external evidence drive, and exactly wrong for the machine's own system volume
    ///    appearing there. The re-walked OS tree is then promoted to evidence of user activity.
    ///
    /// For a NOISE BASELINE that does not merely inflate the measurement, it inverts it. M0 sidestepped
    /// it by targeting the home directory; this closes it.
    ///
    /// NOT a <c>/Volumes/</c> denylist — external evidence drives legitimately mount there and must stay
    /// user data. The volume is identified by a marker only a macOS system volume carries, and the check
    /// is a plain <c>File.Exists</c> stat: no child process (Gateway #15 modules are barred from
    /// spawning one), no write, no timestamp touched. Memoised per volume root because the content walk
    /// asks this per candidate.
    ///
    /// A bootable macOS clone on an external drive answers YES here, and that is correct: its
    /// <c>System/</c> tree is a stock OS tree wherever it is plugged in, while its <c>Users/</c> stays
    /// user data because only the SYSTEM subtrees are matched below.
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> MacSystemVolumeCache = new(StringComparer.Ordinal);

    private const string MacSystemVolumeMarker = "System/Library/CoreServices/SystemVersion.plist";

    /// <summary>The <c>/Volumes/&lt;name&gt;</c> root holding <paramref name="path"/>, if that volume is a
    /// macOS SYSTEM volume; null otherwise (including for every ordinary evidence drive).</summary>
    internal static string? MacSystemVolumeRootOf(string path)
    {
        const string volumes = "/Volumes/";
        if (string.IsNullOrEmpty(path) || !path.StartsWith(volumes, StringComparison.Ordinal))
            return null;

        var rest = path.AsSpan(volumes.Length);
        var slash = rest.IndexOf('/');
        if (slash <= 0)
            return null;

        var root = string.Concat(volumes, rest[..slash]);
        var isSystem = MacSystemVolumeCache.GetOrAdd(root,
            static r =>
            {
                try { return File.Exists(Path.Combine(r, MacSystemVolumeMarker)); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
            });
        return isSystem ? root : null;
    }

    /// <summary>The path as the OS would name it on its own volume — <c>/Volumes/Macintosh HD/System/x</c>
    /// becomes <c>/System/x</c> — so the ordinary prefix rules apply to the second mount unchanged.</summary>
    private static string MacCanonical(string path) =>
        MacSystemVolumeRootOf(path) is { } root ? path[root.Length..] : path;

    public static bool IsStockSystemPath(string path, string targetPath, HostOs os)
    {
        if (string.IsNullOrEmpty(path))
            return false;

        // The operator asked for this subtree by name. Their explicit scope beats the default.
        if (!string.IsNullOrEmpty(targetPath) && IsExplicitlyTargeted(targetPath, os))
            return false;

        // Dependency caches are checked on every OS: a node_modules or .nuget tree looks the same
        // wherever it was unpacked.
        var normalized = os == HostOs.Windows ? path.Replace('\\', '/') : path;
        if (DependencyCacheFragments.Any(f => normalized.Contains(f, StringComparison.OrdinalIgnoreCase))
            || BrowserInternalFragments.Any(f => normalized.Contains(f, StringComparison.OrdinalIgnoreCase)))
            return true;

        if (IsOwnReportOutput(path))
            return true;

        return os switch
        {
            HostOs.Linux => LinuxPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
            // M-FINDING-1: match the SECOND mount of the system volume too, by canonicalising it back
            // to the path the OS uses for the same inode.
            HostOs.MacOS => MacPrefixes.Any(p => MacCanonical(path).StartsWith(p, StringComparison.Ordinal)),
            HostOs.Windows => WindowsFragments.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase)),
            _ => false,
        };
    }

    /// <summary>A target that is itself inside (or is) an excluded tree — "scan exactly this stock
    /// directory" — which turns the exclusions off for that run. A whole-volume target (`/`, `C:\`)
    /// is NOT explicit: it means "everywhere", which is precisely when the defaults should apply.</summary>
    private static bool IsExplicitlyTargeted(string targetPath, HostOs os)
    {
        var trimmed = targetPath.TrimEnd('/', '\\');
        // "/" trims to "", and "C:" is a whole volume — neither names a directory.
        if (trimmed.Length == 0 || trimmed.EndsWith(':'))
            return false;

        return os switch
        {
            HostOs.Linux => LinuxPrefixes.Any(p => (targetPath + "/").StartsWith(p, StringComparison.Ordinal)),
            HostOs.MacOS => MacPrefixes.Any(p => (targetPath + "/").StartsWith(p, StringComparison.Ordinal)),
            HostOs.Windows => WindowsFragments.Any(f => (targetPath + "\\").Contains(f, StringComparison.OrdinalIgnoreCase)),
            _ => false,
        };
    }

    /// <summary>
    /// System configuration and state trees that a generic TEXT SWEEP should not walk, because
    /// dedicated collectors already parse them properly: Persistence reads cron and systemd units,
    /// Accounts reads passwd/group, the log collectors read /var/log, Containers reads
    /// /var/lib/docker and /var/lib/containers. Reading them again as undifferentiated text produces
    /// rows an examiner cannot act on — measured on a real host, 276 /etc files and 53 /var files
    /// with no entity, PII or keyword hit between them.
    ///
    /// <summary>
    /// The OS's own APPLICATION-PAYLOAD tree, per OS — the files an installer laid down, as opposed to
    /// anything a person authored. Applied by the CONTENT WALK ONLY.
    ///
    /// DELIBERATELY NOT part of <see cref="IsStockSystemPath"/>, and that separation is the point.
    /// That predicate is shared with <c>PrefetchCollector</c>, which filters a program's
    /// REFERENCED-FILE list — and there a Program Files reference is real signal, because it says
    /// which application files a process actually loaded. The same path means different things to the
    /// two consumers, so it gets two predicates. (M-FINDING-2 is the cost of getting this wrong: one
    /// helper asked to mean two things, and the looser meaning won silently.)
    ///
    /// WHY THIS COSTS NO RECALL ON WINDOWS, which is what makes it safe rather than merely fast:
    /// every Document Content row under these roots is already stamped by W-VENDORROOT and dropped
    /// NON-RESCUABLY (D-RESCUE-VENDOR). The walk was reading, OCR-ing and hashing files whose rows are
    /// then deleted. Skipping them changes the output by nothing and the runtime by a lot.
    ///
    /// MEASURED on the W11 real-host sweep: 7,586 tesseract spawns produced 91 surviving image rows.
    /// 6,158 of those spawns (81.2%) were outside the user's own folders — Program Files 843,
    /// Program Files (x86) 759, Windows 626, ProgramData 20, OEM 51 — and the full-volume sweep was
    /// projecting ELEVEN HOURS, almost entirely in OCR that gets thrown away.
    ///
    /// A file the operator names directly with --target is still walked: IsExplicitlyTargeted wins,
    /// exactly as it does for the stock-path rule.
    /// </summary>
    private static readonly string[] WindowsVendorPayloadFragments =
    {
        "/program files/", "/program files (x86)/", "/programdata/",
    };

    /// <summary>macOS application payload. An app BUNDLE's interior is machinery by §1a — nobody
    /// authored the PNGs inside <c>Safari.app/Contents/Resources</c> — and this repo already treats it
    /// that way elsewhere: FsEventsCollector hard-excludes <c>app-bundle-interior</c> for the same
    /// reason. /Applications is the direct equivalent of Program Files and was missing from the macOS
    /// list, which is why M0 only looked scoped: the operator targeted their home directory rather
    /// than /, and the code would not have saved a --target / run.</summary>
    private static readonly string[] MacVendorPayloadPrefixes =
    {
        "/Applications/", "/System/Applications/", "/Library/Application Support/",
        "/private/var/db/", "/opt/homebrew/Cellar/", "/opt/homebrew/Caskroom/",
    };

    /// <summary>Linux application payload beyond the stock prefixes already listed. /usr/local and
    /// /opt stay OUT of this list, deliberately and for the reason already recorded against the stock
    /// list: locally installed software is where a tampered or planted binary blends in.</summary>
    private static readonly string[] LinuxVendorPayloadPrefixes =
    {
        "/var/lib/flatpak/", "/var/lib/snapd/", "/usr/share/doc/", "/usr/share/man/",
        "/usr/share/locale/", "/usr/share/icons/", "/usr/share/themes/",
    };

    /// <summary>Is this the OS's application-payload tree? CONTENT WALK ONLY — see the remarks on
    /// <see cref="WindowsVendorPayloadFragments"/> for why this is not folded into
    /// <see cref="IsStockSystemPath"/>.</summary>
    public static bool IsVendorPayloadTree(string path, string targetPath, HostOs os)
    {
        if (string.IsNullOrEmpty(path))
            return false;

        // The operator asked for this subtree by name. Their explicit scope beats the default — and it
        // has to be checked against THESE lists, not the stock ones: IsExplicitlyTargeted only knows
        // the stock trees, so `--target 'C:\Program Files\Git'` would not have registered as a
        // deliberate choice and the walk would have returned nothing for a directory the operator
        // pointed at by hand. (That is not hypothetical — it is how the W15 verification run was
        // scoped.)
        if (!string.IsNullOrEmpty(targetPath)
            && (IsExplicitlyTargeted(targetPath, os) || IsExplicitlyTargetedVendorTree(targetPath, os)))
            return false;

        var normalized = os == HostOs.Windows ? path.Replace('\\', '/') : path;
        return os switch
        {
            HostOs.Windows => WindowsVendorPayloadFragments.Any(
                f => normalized.Contains(f, StringComparison.OrdinalIgnoreCase)),
            HostOs.MacOS => MacVendorPayloadPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
            HostOs.Linux => LinuxVendorPayloadPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
            _ => false,
        };
    }

    /// <summary>Did the operator point --target INTO an application-payload tree? Mirrors
    /// <see cref="IsExplicitlyTargeted"/> against the vendor lists, so naming one by hand turns the
    /// skip off for that run exactly as naming a stock tree does.</summary>
    private static bool IsExplicitlyTargetedVendorTree(string targetPath, HostOs os)
    {
        var trimmed = targetPath.TrimEnd('/', '\\');
        if (trimmed.Length == 0 || trimmed.EndsWith(':'))
            return false;

        return os switch
        {
            HostOs.Linux => LinuxVendorPayloadPrefixes.Any(p => (targetPath + "/").StartsWith(p, StringComparison.Ordinal)),
            HostOs.MacOS => MacVendorPayloadPrefixes.Any(p => (targetPath + "/").StartsWith(p, StringComparison.Ordinal)),
            HostOs.Windows => WindowsVendorPayloadFragments.Any(
                f => (targetPath.Replace('\\', '/') + "/").Contains(f, StringComparison.OrdinalIgnoreCase)),
            _ => false,
        };
    }

    /// Separate from <see cref="IsStockSystemPath"/> and NOT applied by it: a modified /etc file IS
    /// evidence, and a hash sweep or IOC scan must still reach one. Only the text sweep opts in.
    /// </summary>
    private static readonly string[] DelegatedConfigPrefixes =
    {
        "/etc/", "/var/lib/", "/var/log/", "/var/spool/", "/var/backups/",
    };

    /// <summary>True when a generic text sweep should skip <paramref name="path"/> because another
    /// collector owns that artifact. Callers pass their own target so an explicitly targeted config
    /// tree is still walked, exactly as with the stock-OS rule.</summary>
    public static bool IsDelegatedConfigTree(string path, string targetPath, HostOs os)
    {
        if (os != HostOs.Linux && os != HostOs.MacOS)
            return false;
        if (!string.IsNullOrEmpty(targetPath) && DelegatedConfigPrefixes.Any(p => (targetPath + "/").StartsWith(p, StringComparison.Ordinal)))
            return false;
        return DelegatedConfigPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal));
    }

    /// <summary>
    /// True when a path is somewhere a PERSON keeps their own files, as opposed to somewhere the
    /// system keeps its configuration. Used to decide whether "this document contained nothing of
    /// interest" means "drop it" or "a user wrote this and it simply has no PII in it".
    ///
    /// The distinction is not academic: a seeded evidence file at /root/fsrecov/alpha/beta/gamma/
    /// carries no entity, PII or keyword hit at all, and a rule keyed on hits rather than location
    /// would have deleted it.
    /// </summary>
    public static bool IsUserSpace(string path, HostOs os) => os switch
    {
        HostOs.Linux => path.StartsWith("/home/", StringComparison.Ordinal)
                        || path.StartsWith("/root/", StringComparison.Ordinal)
                        || path.StartsWith("/media/", StringComparison.Ordinal)
                        || path.StartsWith("/mnt/", StringComparison.Ordinal)
                        || path.StartsWith("/srv/", StringComparison.Ordinal),
        // M-FINDING-1: /Volumes is user space for an examiner's evidence drive, but NOT for the
        // machine's own System volume, which macOS also mounts there. Canonicalise first, so the
        // second mount is judged as the system tree it is — while /Volumes/<drive>/Users stays user
        // space, since only the system subtrees are excluded.
        HostOs.MacOS => MacCanonical(path) is var mac
                        && (mac.StartsWith("/Users/", StringComparison.Ordinal)
                            || (path.StartsWith("/Volumes/", StringComparison.Ordinal)
                                && !MacPrefixes.Any(p => mac.StartsWith(p, StringComparison.Ordinal)))),
        HostOs.Windows => path.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase),
        _ => false,
    };

    /// <summary>Kernel pseudo-filesystem roots — synthetic, process-generated on every read, contain
    /// no user documents by construction (noise-rules.json "linux-proc-sys"). A caller that recurses
    /// an operator-supplied target (e.g. `/`) must prune these BEFORE descending, not merely filter
    /// their entries after the fact: enumerating a live PID's transient files (e.g. /proc/&lt;pid&gt;/net)
    /// races the kernel and can throw IOException mid-walk, and walking them at all is pure cost with
    /// zero forensic yield.</summary>
    private static readonly string[] LinuxPseudoFsRoots = { "/proc", "/sys", "/dev", "/run" };

    /// <summary>True when <paramref name="dir"/> IS one of the pseudo-filesystem roots (not merely
    /// somewhere under one — the caller should never even list what's inside). Only applies on Linux
    /// (CLAUDE.md: runtime OS gating) and never fires against a path the operator explicitly targeted
    /// (rule 1 above) — `dir == targetPath` means the operator named it, so honour that.</summary>
    public static bool IsPseudoFilesystemRoot(string dir, string targetPath, HostOs os) =>
        os == HostOs.Linux
        && !string.Equals(dir.TrimEnd('/'), targetPath.TrimEnd('/'), StringComparison.Ordinal)
        && LinuxPseudoFsRoots.Contains(dir.TrimEnd('/'), StringComparer.Ordinal);

    /// <summary>The disclosure a caller records once it knows how many paths it skipped. Never
    /// silent: an operator reading a thin result must be able to see the scope that produced it.</summary>
    public static string DisclosureFor(string subArtifact, int skipped, string targetPath, HostOs os)
    {
        var prefixes = os switch
        {
            HostOs.Linux => LinuxPrefixes,
            HostOs.MacOS => MacPrefixes,
            HostOs.Windows => WindowsFragments,
            _ => Array.Empty<string>(),
        };

        return $"{subArtifact}: {skipped:N0} file(s) under stock operating-system directories were NOT read. " +
               "These hold the distribution's own icon themes, MIME database, documentation, software catalogue " +
               "and package images — the OS reading itself back, with no record of anything a person did. " +
               $"Prefixes skipped: {string.Join(", ", prefixes)}. NOT skipped, deliberately: /usr/local and /opt " +
               "(locally installed software), /usr/bin and /usr/sbin (a tampered stock binary is exactly what an " +
               "IOC sweep looks for), and every user home. To read one of these trees anyway, point --target " +
               $"straight at it (e.g. --target /usr/share/icons) — naming a directory explicitly turns this off " +
               $"for that run. Current target: '{targetPath}'. Also skipped on every OS, wherever they " +
               "live: machine-generated dependency trees (" + string.Join(", ", DependencyCacheFragments.Take(8)) +
               ", and others) — a package manager downloaded these, nobody authored them — and any directory " +
               "holding a previous ForenSight report (facts.json beside report.html), which is this tool's own " +
               "output rather than evidence about the target.";
    }
}
