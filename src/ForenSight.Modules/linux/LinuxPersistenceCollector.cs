using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Persistence sub-collector for Gateway #15 phase-3a
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "Persistence"): systemd unit files
/// (<c>/etc/systemd/system</c>, <c>~/.config/systemd/user</c>, <c>/lib/systemd/system</c> or
/// <c>/usr/lib/systemd/system</c> — distro-family path variance, all candidates are tried),
/// <c>cron</c>/<c>crontab</c> (<c>/var/spool/cron/crontabs/*</c> or <c>/var/spool/cron/*</c> plus
/// <c>/etc/cron.d/*</c> and <c>/etc/crontab</c>), the legacy <c>/etc/rc.local</c> vector, and XDG
/// autostart <c>~/.config/autostart/*.desktop</c> entries.
///
/// This is a Live "what's ON DISK" enumeration (unit ExecStart=/WantedBy=, not enabled/active
/// runtime state — that distinction is explicitly out of scope per the task brief). INI-format
/// files (units + desktop entries) go through the shared <see cref="LinuxIniParser"/>; every file
/// here is attacker-controlled seized-device data (§4.3) — a malformed file is isolated per-file,
/// never aborts the directory walk.
/// </summary>
internal static class LinuxPersistenceCollector
{
    private const string SubSystemd = "Persistence (systemd units)";
    private const string SubCron = "Persistence (cron)";
    private const string SubRcLocal = "Persistence (rc.local)";
    private const string SubAutostart = "Persistence (XDG autostart)";
    private const int MaxFilesPerDir = 20_000; // defensive; a real tree runs to low thousands

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // dpkg's own record of which package owns each unit file and what checksum it shipped. Built
        // once for the whole systemd scan and narrowed to unit files during the read — see
        // DpkgFileOwnership for why this signal is §1b-legal and for the two traps it handles.
        var dpkg = DpkgFileOwnership.Build(
            static path => path.EndsWith(".service", StringComparison.Ordinal) && path.Contains("/systemd/", StringComparison.Ordinal),
            context, moduleId, SubSystemd);
        var excluded = new Dictionary<string, int>(StringComparer.Ordinal);

        // /lib is a symlink to usr/lib on every usr-merged distro, so these last two are the SAME
        // directory — deduped by canonical path (see LinuxPaths), exactly as the cron scan already did.
        var seenUnitDirs = new HashSet<string>(StringComparer.Ordinal);
        facts.AddRange(ScanSystemdDir(moduleId, context, "system", "/etc/systemd/system", seenUnitDirs, dpkg, excluded));
        facts.AddRange(ScanSystemdDir(moduleId, context, "vendor", "/lib/systemd/system", seenUnitDirs, dpkg, excluded));
        facts.AddRange(ScanSystemdDir(moduleId, context, "vendor", "/usr/lib/systemd/system", seenUnitDirs, dpkg, excluded));

        facts.AddRange(ScanCron(moduleId, context));
        facts.AddRange(ScanRcLocal(moduleId, context));

        // Per-user systemd units and XDG autostart entries are the two persistence mechanisms a
        // NON-root attacker can plant, so scanning only the current home is exactly backwards: under
        // sudo (this tool's only supported mode) that home is /root, which owns neither. Measured on
        // the real Ubuntu 26.04 host — two identical seeded autostart backdoors, one per user home,
        // and only whichever home HOME happened to point at was ever reported.
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            facts.AddRange(ScanSystemdDir(moduleId, context, "user", Path.Combine(home, ".config", "systemd", "user"), seenUnitDirs, dpkg, excluded));
            facts.AddRange(ScanAutostart(moduleId, context, Path.Combine(home, ".config", "autostart")));
        }

        DiscloseSystemdExclusions(moduleId, context, facts.Count(f => f.SubArtifact == SubSystemd), excluded);
        return facts;
    }

    /// <summary>Per-sub-artifact, counted disclosure of what package ownership removed (CLAUDE.md §2a).
    /// A rule that removed nothing has to be visible as such, so this reports even a zero.</summary>
    private static void DiscloseSystemdExclusions(
        string moduleId, CollectionContext context, int kept, IReadOnlyDictionary<string, int> excluded)
    {
        var dropped = excluded.Values.Sum();
        if (dropped == 0)
            return;
        var breakdown = string.Join("; ", excluded.OrderByDescending(e => e.Value).Select(e => $"{e.Key}={e.Value}"));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubSystemd}: {dropped:N0} distribution-shipped unit file(s) were HARD-EXCLUDED at collection and " +
            $"are NOT in facts.json; {kept:N0} unit(s) reported. The test is dpkg's OWN on-disk record, read " +
            "directly from /var/lib/dpkg/info: the unit is owned by an installed package " +
            "('<pkg>.list') AND its content still matches the checksum that package shipped " +
            "('<pkg>.md5sums'). That is a unit nobody has touched since the distribution wrote it — it " +
            "records no act by any person. A unit that NO package owns is kept (somebody put it there), " +
            "and so is one that is package-owned but MODIFIED (somebody edited it), one that is MASKED " +
            "(an administrator disabled it), one whose package recorded no checksum, and every per-user " +
            "unit under ~/.config/systemd/user — those are never package-owned. Each surviving row carries " +
            $"'provenance' naming which of those it is. Breakdown: {breakdown}.");
    }

    // ---- systemd unit files (INI) ---------------------------------------------------------------

    private static IReadOnlyList<Fact> ScanSystemdDir(
        string moduleId, CollectionContext context, string scope, string dir, HashSet<string> seenDirs,
        DpkgIndex dpkg, Dictionary<string, int> excluded)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                return Array.Empty<Fact>();
            if (!seenDirs.Add(LinuxPaths.Canonicalize(dir)))
                return Array.Empty<Fact>(); // already scanned via another candidate path to the same real directory
            // Targeted enumeration of ONE known artifact directory (top-level only — systemd nests
            // .wants/ symlink subdirectories that are runtime-enablement state, not on-disk unit
            // definitions, so out of scope here), not a sequential full-disk crawl.
            files = Directory.EnumerateFiles(dir, "*.service", SearchOption.TopDirectoryOnly).Take(MaxFilesPerDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{SubSystemd}: listing '{dir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            try
            {
                // CLAUDE.md §1a/§2a: an untouched distribution unit records nothing a person did, so it
                // never becomes a fact. Everything else survives and says why in 'provenance'.
                var verdict = dpkg.Classify(file);
                if (verdict == DpkgVerdict.PackagedUnmodified)
                {
                    var pkg = dpkg.OwningPackage(file) ?? "(unknown)";
                    excluded[pkg] = excluded.GetValueOrDefault(pkg) + 1;
                    continue;
                }

                var sections = LinuxIniParser.Parse(File.ReadLines(file));
                sections.TryGetValue("Unit", out var unit);
                sections.TryGetValue("Service", out var service);
                sections.TryGetValue("Install", out var install);

                facts.Add(new Fact(moduleId, SubSystemd, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["scope"] = scope,
                        ["unit_name"] = Path.GetFileName(file),
                        ["description"] = unit?.GetValueOrDefault("Description"),
                        ["exec_start"] = service?.GetValueOrDefault("ExecStart"),
                        ["exec_stop"] = service?.GetValueOrDefault("ExecStop"),
                        ["type"] = service?.GetValueOrDefault("Type"),
                        ["wanted_by"] = install?.GetValueOrDefault("WantedBy"),
                        // §4B derived intelligence, not a score: WHY this unit survived the
                        // distribution-plumbing filter, which is the first thing an examiner asks of a
                        // persistence row. Severity stays the analyzer layer's job.
                        ["provenance"] = Provenance(verdict, dpkg.OwningPackage(file)),
                        ["source_file"] = file,
                    }));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubSystemd}: '{file}' failed to read ({ex.GetType().Name}) — skipped, other units unaffected.");
            }
        }
        return facts;
    }

    /// <summary>Plain-language reason this unit is in the report (CLAUDE.md §4A — no raw enum names).</summary>
    private static string Provenance(DpkgVerdict verdict, string? package) => verdict switch
    {
        DpkgVerdict.Unowned => "Not shipped by any installed package",
        DpkgVerdict.PackagedModified => $"Shipped by package '{package}' but MODIFIED since install",
        DpkgVerdict.Masked => "Masked (symlinked to /dev/null by an administrator)",
        DpkgVerdict.PackagedNoChecksum => $"Shipped by package '{package}'; package recorded no checksum, so it could not be verified unmodified",
        DpkgVerdict.Unreadable => $"Shipped by package '{package}'; content unreadable, so it could not be verified unmodified",
        DpkgVerdict.NoPackageDatabase => "Not a dpkg-based distribution — package ownership could not be tested",
        _ => "Shipped by an installed package and unmodified",
    };

    // ---- cron ----------------------------------------------------------------------------------

    private static IReadOnlyList<Fact> ScanCron(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        // Dedupe by resolved real path: on Debian, /var/spool/cron is commonly a symlink to
        // .../crontabs, and scanning both candidates unconditionally would double-count every entry.
        var seenDirs = new HashSet<string>(StringComparer.Ordinal);

        // Per-user crontabs: Debian-family uses .../crontabs/<user>, some other distros use the bare
        // .../cron/<user> layout directly — both candidates are tried, whichever exists (first wins).
        facts.AddRange(ScanCronDir(moduleId, context, "/var/spool/cron/crontabs", "user_crontab", hasUserField: false, seenDirs));
        facts.AddRange(ScanCronDir(moduleId, context, "/var/spool/cron", "user_crontab", hasUserField: false, seenDirs));
        facts.AddRange(ScanCronDir(moduleId, context, "/etc/cron.d", "cron_d", hasUserField: true, seenDirs));
        facts.AddRange(ScanCronFile(moduleId, context, "/etc/crontab", "etc_crontab", hasUserField: true));

        return facts;
    }

    private static IReadOnlyList<Fact> ScanCronDir(
        string moduleId, CollectionContext context, string dir, string sourceKind, bool hasUserField, HashSet<string> seenDirs)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                return Array.Empty<Fact>();
            if (!seenDirs.Add(LinuxPaths.Canonicalize(dir)))
                return Array.Empty<Fact>(); // already scanned via another candidate path to the same real directory
            files = Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly).Take(MaxFilesPerDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{SubCron}: '{dir}' unreadable ({ex.GetType().Name}, likely unprivileged) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
            facts.AddRange(ScanCronFile(moduleId, context, file, sourceKind, hasUserField, ownerFromFileName: !hasUserField ? Path.GetFileName(file) : null));
        return facts;
    }

    private static IReadOnlyList<Fact> ScanCronFile(
        string moduleId, CollectionContext context, string file, string sourceKind, bool hasUserField, string? ownerFromFileName = null)
    {
        List<string> lines;
        try { lines = File.ReadAllLines(file).ToList(); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or FileNotFoundException) { return Array.Empty<Fact>(); }

        return ParseCronLines(moduleId, lines, file, sourceKind, hasUserField, ownerFromFileName);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic crontab text
    /// (comments/blank lines skipped, one Fact per real entry).</summary>
    internal static IReadOnlyList<Fact> ParseCronLines(
        string moduleId, IEnumerable<string> lines, string file, string sourceKind, bool hasUserField, string? ownerFromFileName = null)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;
            facts.Add(new Fact(moduleId, SubCron, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source_kind"] = sourceKind,
                    ["owner"] = ownerFromFileName,
                    ["has_embedded_user_field"] = hasUserField.ToString(),
                    ["entry"] = line,
                    ["source_file"] = file,
                }));
        }
        return facts;
    }

    // ---- rc.local --------------------------------------------------------------------------------

    private static IReadOnlyList<Fact> ScanRcLocal(string moduleId, CollectionContext context)
    {
        const string path = "/etc/rc.local";
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        List<string> lines;
        try { lines = File.ReadAllLines(path).ToList(); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{SubRcLocal}: '{path}' unreadable ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;
            facts.Add(new Fact(moduleId, SubRcLocal, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["entry"] = line,
                    ["source_file"] = path,
                    ["note"] = "rc.local is a legacy (largely superseded by systemd) but still-documented persistence vector.",
                }));
        }
        return facts;
    }

    // ---- XDG autostart (*.desktop, INI) -----------------------------------------------------------

    private static IReadOnlyList<Fact> ScanAutostart(string moduleId, CollectionContext context, string dir)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                return Array.Empty<Fact>();
            files = Directory.EnumerateFiles(dir, "*.desktop", SearchOption.TopDirectoryOnly).Take(MaxFilesPerDir).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubAutostart}: listing '{dir}' failed ({ex.GetType().Name}) — skipped.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            try
            {
                var sections = LinuxIniParser.Parse(File.ReadLines(file));
                sections.TryGetValue("Desktop Entry", out var entry);
                facts.Add(new Fact(moduleId, SubAutostart, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["name"] = entry?.GetValueOrDefault("Name") ?? Path.GetFileNameWithoutExtension(file),
                        ["exec"] = entry?.GetValueOrDefault("Exec"),
                        ["hidden"] = entry?.GetValueOrDefault("Hidden"),
                        ["autostart_enabled"] = entry?.GetValueOrDefault("X-GNOME-Autostart-enabled"),
                        ["source_file"] = file,
                    }));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubAutostart}: '{file}' failed to read ({ex.GetType().Name}) — skipped, other entries unaffected.");
            }
        }
        return facts;
    }
}
