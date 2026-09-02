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
    private static readonly string[] DependencyCacheFragments =
    {
        "/.nuget/", "/.dotnet/", "/.npm/", "/.yarn/", "/.pnpm-store/", "/.cargo/registry/",
        "/.rustup/", "/.gradle/", "/.m2/repository/", "/.ivy2/", "/.gem/", "/.pub-cache/",
        "/.cpan/", "/.stack/", "/.cabal/", "/.opam/", "/.conda/", "/.pyenv/",
        "/node_modules/", "/__pycache__/", "/site-packages/", "/dist-packages/", "/vendor/bundle/",
        "/usr/local/dotnet/", "/usr/local/share/dotnet/", "/usr/local/lib/node_modules/",
    };

    /// <summary>Files that mark a directory as one of THIS TOOL's own report outputs. A previous
    /// run's output folder is not evidence about the target — on the measured host a 5.2 GB carve
    /// output under the operator's home contributed 743 files, the tool reading itself back.</summary>
    private static readonly string[] OutputDirectoryMarkers = { "facts.json", "report.html" };

    /// <summary>Directories already tested for the output-folder signature. A content walk revisits
    /// the same parent thousands of times and each test is two File.Exists calls.</summary>
    private static readonly Dictionary<string, bool> OutputDirCache = new(StringComparer.Ordinal);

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

    /// <summary>
    /// True when <paramref name="path"/> lies in a stock OS directory AND the operator did not
    /// explicitly target that directory.
    /// </summary>
    /// <param name="targetPath">The scan's `--target`. A path at or below it that the operator named
    /// directly is always walked — see rule 1 in the type comment.</param>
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
        if (DependencyCacheFragments.Any(f => normalized.Contains(f, StringComparison.OrdinalIgnoreCase)))
            return true;

        if (IsOwnReportOutput(path))
            return true;

        return os switch
        {
            HostOs.Linux => LinuxPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
            HostOs.MacOS => MacPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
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
