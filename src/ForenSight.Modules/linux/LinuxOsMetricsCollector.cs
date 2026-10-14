using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux sub-collector for the OS Artifacts / Operating System Metrics module (Gateway #1,
/// docs/gateways/os-artifacts-metrics.md §4 Option C + §5). Everything here is a DIRECT config/sysfs
/// file read — no `dpkg`/`nmcli`/`lsusb` shell-out at all, which is strictly below the footprint
/// budget Option A's Unix path allowed (UAC's shell-to-native-tools idiom): no child PID, no process
/// accounting entry, nothing for the target's own audit log to record beyond an open().
///
/// Deliberately NOT collected here, because another module already collects them and a second copy
/// would double-count in the report: user accounts + logon history (linux.artifacts reads
/// passwd/group, wtmp/btmp/utmp and lastlog), RPM-family installed packages and dpkg/apt/dnf install
/// history (linux.artifacts), active network connections + external IP (crossplatform.liveioc).
/// <see cref="DiscloseDelegatedSubArtifacts"/> says so in the footprint log so an empty row here is
/// never read as a finding about the target.
/// </summary>
internal static class LinuxOsMetricsCollector
{
    private const int MaxPackages = 100_000;   // a full desktop install is ~2-4k; this is defensive
    private const int MaxUsbDevices = 500;
    private const int MaxWifiProfiles = 500;

    private static readonly string[] NetworkFsTypes =
    {
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "sshfs", "fuse.sshfs", "ceph", "glusterfs", "afs", "davfs", "9p",
    };

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Linux-only code path off-host, never throws.
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // Elevation gates the DMI serials and every NetworkManager connection file — record the
        // privilege once, up front, whether or not those reads are then reached.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Process privilege at scan start = {(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")}.");

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Installed Applications",
            () => Task.FromResult(CollectInstalledPackages(moduleId, context, ct)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "OS Install Info",
            () => Task.FromResult(CollectOsInstallInfo(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Hardware Footprint",
            () => Task.FromResult(CollectHardwareFootprint(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Mapped Network Drives",
            () => Task.FromResult(CollectMappedDrives(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "USB Device History",
            () => Task.FromResult(CollectUsbDevices(moduleId, context, ct)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Saved Wi-Fi Networks",
            () => Task.FromResult(CollectSavedWifi(moduleId, context, ct)), ct);

        DiscloseDelegatedSubArtifacts(moduleId, context);
        return facts;
    }

    // ---- Installed packages (dpkg status database) --------------------------------------------

    /// <summary>
    /// apt's own record of which packages it pulled in as a DEPENDENCY rather than because a person
    /// asked for them: an RFC822 file of <c>Package/Architecture/Auto-Installed</c> stanzas, and the
    /// exact thing <c>apt-mark showmanual</c> reads. Absent (or a package missing from it) means
    /// manually installed.
    ///
    /// Preferred over any hand-built list of distro package names: this is maintained by the OS, is
    /// correct on every apt distribution, and cannot rot.
    /// </summary>
    internal static HashSet<string> ReadAutoInstalledPackages(IEnumerable<string> lines)
    {
        var auto = new HashSet<string>(StringComparer.Ordinal);
        string? package = null;
        var isAuto = false;

        void Flush()
        {
            if (package is not null && isAuto) auto.Add(package);
            package = null;
            isAuto = false;
        }

        foreach (var line in lines)
        {
            if (line.Length == 0) { Flush(); continue; }
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var key = line[..colon];
            var value = line[(colon + 1)..].Trim();
            if (key.Equals("Package", StringComparison.OrdinalIgnoreCase)) package = value;
            else if (key.Equals("Auto-Installed", StringComparison.OrdinalIgnoreCase)) isAuto = value == "1";
        }
        Flush();
        return auto;
    }

    /// <summary>
    /// Package names that ship a freedesktop desktop entry — i.e. something a human can actually
    /// launch. dpkg records every file each package owns in <c>/var/lib/dpkg/info/&lt;pkg&gt;.list</c>,
    /// so this is a directory listing plus a cheap line scan, with no package-manager invocation.
    ///
    /// This is what keeps a PRE-INSTALLED application in scope: Firefox ships with Ubuntu and is
    /// therefore auto-installed, but a suspect browsing in it is evidence. A library or icon theme
    /// ships no desktop entry and is dropped.
    /// </summary>
    private static HashSet<string> ReadPackagesWithDesktopEntries(CollectionContext context, string moduleId, CancellationToken ct)
    {
        const string infoDir = "/var/lib/dpkg/info";
        var withApps = new HashSet<string>(StringComparer.Ordinal);
        if (!Directory.Exists(infoDir))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Installed Applications: '{infoDir}' does not exist, so the desktop-entry test could not run. " +
                "Pre-installed applications cannot be distinguished from OS plumbing on this host, so NO package " +
                "is excluded on that basis — the list is broader than it would otherwise be, never narrower.");
            return withApps;
        }

        foreach (var listFile in Directory.EnumerateFiles(infoDir, "*.list"))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                foreach (var owned in File.ReadLines(listFile))
                {
                    // Only the shared application directories count. A .desktop file under a user's
                    // autostart dir is persistence, not an installed application, and belongs to the
                    // Persistence sub-artifact rather than here.
                    if (!owned.EndsWith(".desktop", StringComparison.Ordinal)) continue;
                    if (!owned.StartsWith("/usr/share/applications/", StringComparison.Ordinal)
                        && !owned.StartsWith("/usr/local/share/applications/", StringComparison.Ordinal)) continue;

                    // "<pkg>.list" or "<pkg>:<arch>.list" — the architecture qualifier is not part of
                    // the Package field the status database reports.
                    var name = Path.GetFileNameWithoutExtension(listFile);
                    var arch = name.IndexOf(':');
                    withApps.Add(arch > 0 ? name[..arch] : name);
                    break;
                }
            }
            catch (IOException) { /* one unreadable .list must not lose the rest */ }
            catch (UnauthorizedAccessException) { }
        }
        return withApps;
    }

    /// <summary>
    /// The relevance test for this artifact (CLAUDE.md §2b). An investigator wants what the SUSPECT
    /// put on the machine, plus what the suspect could actually have USED — never the distribution's
    /// own plumbing.
    /// </summary>
    internal static bool IsInvestigatorRelevantPackage(
        string? name, bool isBaseSystem, IReadOnlySet<string> autoInstalled, IReadOnlySet<string> withDesktopEntry)
    {
        if (string.IsNullOrEmpty(name)) return false;
        // Launchable wins outright: a stock browser or calculator the suspect could have used is
        // evidence however it arrived on the machine.
        if (withDesktopEntry.Contains(name)) return true;
        // Debian's base system is NOT recorded in extended_states -- these packages are nothing's
        // dependency, they ARE the substrate -- so "absent from extended_states" reads them as
        // hand-picked. Measured on the real host: grep, dash, init, util-linux, ubuntu-minimal and
        // six more surfaced as "User-installed" until this test was added. Nobody installs grep.
        if (isBaseSystem) return false;
        return !autoInstalled.Contains(name);                // a person actually asked for it
    }

    /// <summary>Debian's own marking for the packages that constitute the base system:
    /// <c>Essential: yes</c>, or <c>Priority: required</c>/<c>important</c>. Another signal the OS
    /// already maintains, read from the same stanza rather than guessed from package names.</summary>
    private static bool IsBaseSystemStanza(IReadOnlyDictionary<string, string> fields) =>
        string.Equals(fields.GetValueOrDefault("Essential"), "yes", StringComparison.OrdinalIgnoreCase)
        || fields.GetValueOrDefault("Priority") is "required" or "important";

    /// <summary>
    /// Package -> the date it was first installed, from dpkg's own action log. dpkg's status
    /// database records no timestamp at all, so without this the artifact cannot answer "when did
    /// this arrive on the machine" — the single most useful question about a user-installed package.
    ///
    /// Format is fixed and positional: <c>YYYY-MM-DD HH:MM:SS install &lt;pkg&gt;:&lt;arch&gt; &lt;old&gt; &lt;new&gt;</c>.
    /// Only the <c>install</c> action is read; <c>upgrade</c>/<c>status</c> lines describe a package
    /// that was already present. The EARLIEST install line wins — a package removed and reinstalled
    /// keeps its first arrival, which is the fact being reported.
    /// </summary>
    internal static Dictionary<string, string> ReadFirstInstallDates(IEnumerable<string> lines)
    {
        var dates = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || !parts[2].Equals("install", StringComparison.Ordinal)) continue;

            var pkg = parts[3];
            var arch = pkg.IndexOf(':');
            if (arch > 0) pkg = pkg[..arch];

            var date = parts[0];
            // Earliest wins, and dpkg.log dates are ISO so an ordinal compare is a date compare.
            if (!dates.TryGetValue(pkg, out var existing) || string.CompareOrdinal(date, existing) < 0)
                dates[pkg] = date;
        }
        return dates;
    }

    private static Dictionary<string, string> CollectInstallDates(CollectionContext context, string moduleId)
    {
        // dpkg.log rotates; .1 is plain text, older ones are gzipped. Reading the two plain files
        // covers the recent window that matters for triage without pulling in a decompressor.
        var dates = new Dictionary<string, string>(StringComparer.Ordinal);
        var rotatedGz = 0;
        try
        {
            if (Directory.Exists("/var/log"))
                rotatedGz = Directory.EnumerateFiles("/var/log", "dpkg.log.*.gz").Count();
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }

        foreach (var path in new[] { "/var/log/dpkg.log", "/var/log/dpkg.log.1" })
        {
            try
            {
                if (!File.Exists(path)) continue;
                foreach (var (pkg, date) in ReadFirstInstallDates(File.ReadLines(path)))
                    if (!dates.TryGetValue(pkg, out var existing) || string.CompareOrdinal(date, existing) < 0)
                        dates[pkg] = date;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed Applications: install dates for {dates.Count} package(s) recovered from " +
            "'/var/log/dpkg.log' and '/var/log/dpkg.log.1' (read-only). " +
            (rotatedGz > 0
                ? $"{rotatedGz} older ROTATED, GZIPPED dpkg log(s) were NOT read this build, so a package installed " +
                  "before the current log window shows a blank install date — blank means 'not in the retained log', " +
                  "never 'not installed'."
                : "No gzipped rotated dpkg logs were present. A blank install date means the package predates the " +
                  "retained log, never that it is not installed."));
        return dates;
    }

    private static IReadOnlyList<Fact> CollectInstalledPackages(string moduleId, CollectionContext context, CancellationToken ct)
    {
        const string statusPath = "/var/lib/dpkg/status";
        if (!File.Exists(statusPath))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Installed Applications: '/var/lib/dpkg/status' does not exist — this is not a dpkg-based " +
                "distribution. On an RPM-family host the installed-package list comes from the 'Package " +
                "History (RPM database)' sub-artifact of the Linux Artifacts module instead; on anything " +
                "else (Arch/pacman, Alpine/apk, NixOS) NO package list is collected by this build at all.");
            return Array.Empty<Fact>();
        }

        var autoInstalled = ReadAutoInstalledPackages(ReadLinesOrEmpty("/var/lib/apt/extended_states"));
        var withDesktopEntry = ReadPackagesWithDesktopEntries(context, moduleId, ct);
        var installDates = CollectInstallDates(context, moduleId);

        var facts = ParseDpkgStatus(File.ReadLines(statusPath), moduleId, statusPath,
            autoInstalled, withDesktopEntry, installDates, out var skippedNotInstalled, out var skippedPlumbing, ct);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed Applications: {facts.Count} package(s) reported from the dpkg status database " +
            $"('{statusPath}', read-only); {skippedNotInstalled} record(s) in a non-installed state " +
            "(removed-but-configured, half-installed, deinstall-pending) were excluded from the count but " +
            "DO exist in the database — a removed package still leaving a record there can itself be " +
            "evidentially interesting. Snap/Flatpak/AppImage applications are NOT in this database and are " +
            "not collected by this build.");

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed Applications: {skippedPlumbing} distribution-plumbing package(s) were HARD-EXCLUDED at " +
            "collection and are NOT in facts.json. The test: apt's own '/var/lib/apt/extended_states' marks the " +
            "package 'Auto-Installed: 1' (pulled in as a dependency, not requested by a person) AND the package " +
            "owns no desktop entry under /usr/share/applications or /usr/local/share/applications (nothing a " +
            "person can launch) — libraries, fonts, icon themes, kernel modules. Debian's OWN base system is " +
            "excluded on the same terms: a stanza marked 'Essential: yes' or 'Priority: required/important' is " +
            "the substrate the machine is built from, and it is absent from extended_states only because it is " +
            "nothing's dependency — without this test grep, dash, init and util-linux read as hand-picked. A " +
            "package a person installed is always kept, and so is ANY package that ships a desktop entry, " +
            "because a stock browser the suspect actually used is evidence. If extended_states is absent, " +
            "nothing is excluded on the auto-installed basis. Read /var/lib/dpkg/status directly for the full " +
            "package list.");
        return facts;
    }

    private static IEnumerable<string> ReadLinesOrEmpty(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadLines(path) : Array.Empty<string>();
        }
        catch (IOException) { return Array.Empty<string>(); }
        catch (UnauthorizedAccessException) { return Array.Empty<string>(); }
    }

    /// <summary>Parses dpkg's RFC822-style status database: stanzas separated by blank lines,
    /// continuation lines indented. Split out from the file read so it is directly testable against
    /// synthetic stanzas on any host.</summary>
    internal static List<Fact> ParseDpkgStatus(
        IEnumerable<string> lines, string moduleId, string source,
        IReadOnlySet<string> autoInstalled, IReadOnlySet<string> withDesktopEntry,
        IReadOnlyDictionary<string, string> installDates,
        out int skippedNotInstalled, out int skippedPlumbing, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var skipped = 0;
        var plumbing = 0;

        void Flush()
        {
            if (fields.Count == 0)
                return;

            // dpkg's Status is three fields: "<want> <error-flag> <state>". Only want=install AND
            // state=installed means the package is genuinely present. The state must be compared
            // WHOLE — "half-installed" and "not-installed" both contain "installed" as a substring,
            // so a Contains() test reports removed and broken packages as installed.
            var status = fields.GetValueOrDefault("Status") ?? "";
            var statusFields = status.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (statusFields.Length != 3
                || !statusFields[0].Equals("install", StringComparison.OrdinalIgnoreCase)
                || !statusFields[2].Equals("installed", StringComparison.OrdinalIgnoreCase))
            {
                skipped++;
                fields.Clear();
                return;
            }

            var package = Clean(fields.GetValueOrDefault("Package"));
            var isBaseSystem = IsBaseSystemStanza(fields);

            // CLAUDE.md §2b: distribution plumbing never reaches facts.json. Dropped here rather
            // than classified, because no suspect can hide anything in apt's dependency closure.
            if (!IsInvestigatorRelevantPackage(package, isBaseSystem, autoInstalled, withDesktopEntry))
            {
                plumbing++;
                fields.Clear();
                return;
            }

            facts.Add(new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["application"] = package,
                    ["version"] = Clean(fields.GetValueOrDefault("Version")),
                    // The triage question this artifact exists to answer: did a person choose to put
                    // this here, or did it ship with the machine and get used?
                    ["install_type"] = autoInstalled.Contains(package!) || isBaseSystem
                        ? "Pre-installed (launchable)"
                        : "User-installed",
                    ["installed_on"] = installDates.GetValueOrDefault(package!),
                    ["publisher"] = Clean(fields.GetValueOrDefault("Maintainer")),
                    ["architecture"] = Clean(fields.GetValueOrDefault("Architecture")),
                    ["section"] = Clean(fields.GetValueOrDefault("Section")),
                    ["installed_size_kb"] = Clean(fields.GetValueOrDefault("Installed-Size")),
                    // `status` and `source` are gone: every surviving row carried the identical
                    // "install ok installed" and the identical status-database path, so neither
                    // column separated anything (CLAUDE.md §4C). The path is in the footprint log,
                    // which is where provenance belongs; the status is implied by being here at all.
                }));
            fields.Clear();
        }

        foreach (var line in lines)
        {
            ct.ThrowIfCancellationRequested();
            if (facts.Count >= MaxPackages)
                break;

            if (line.Length == 0)
            {
                Flush();
                continue;
            }
            if (line[0] == ' ' || line[0] == '\t')
                continue; // continuation of the previous field (long Description) — not needed

            var colon = line.IndexOf(':');
            if (colon > 0)
                fields[line[..colon]] = line[(colon + 1)..].Trim();
        }
        Flush();

        skippedNotInstalled = skipped;
        skippedPlumbing = plumbing;
        return facts;
    }

    // ---- OS install info (os-release, machine-id, time zone) ----------------------------------
    private static IReadOnlyList<Fact> CollectOsInstallInfo(string moduleId, CollectionContext context)
    {
        var os = ReadKeyValueFile("/etc/os-release") ?? ReadKeyValueFile("/usr/lib/os-release");
        var machineId = ReadFirstLine("/etc/machine-id");
        var hostname = ReadFirstLine("/etc/hostname");
        if (os is null && machineId is null && hostname is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: none of /etc/os-release, /etc/machine-id or /etc/hostname could be read — " +
                "unexpected on any systemd-era Linux. Empty is a read failure here, not a finding.");
            return Array.Empty<Fact>();
        }

        // /etc/machine-id is written ONCE at first boot after install and never rewritten, so its
        // mtime is the standard install-date proxy. A metadata-only stat: never opens the file.
        string? installDateUtc = null;
        try
        {
            if (File.Exists("/etc/machine-id"))
                installDateUtc = File.GetLastWriteTimeUtc("/etc/machine-id").ToString("o");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* left null */ }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Install Info: read from /etc/os-release, /etc/machine-id and /etc/hostname. " +
            "'install_date_utc' is the mtime of /etc/machine-id — a PROXY (that file is written once at " +
            "first boot after install), not a recorded install timestamp, and it is wrong for a cloned or " +
            "imaged system whose machine-id was regenerated later.");

        return new List<Fact>
        {
            new(moduleId, "OS Install Info", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_version"] = Clean(os?.GetValueOrDefault("PRETTY_NAME") ?? os?.GetValueOrDefault("NAME")),
                    ["distribution_id"] = Clean(os?.GetValueOrDefault("ID")),
                    ["version_id"] = Clean(os?.GetValueOrDefault("VERSION_ID")),
                    ["build_id"] = Clean(os?.GetValueOrDefault("BUILD_ID")),
                    ["kernel"] = Clean(Environment.OSVersion.VersionString),
                    ["computer_name"] = Clean(hostname),
                    ["machine_id"] = Clean(machineId),
                    ["time_zone"] = TimeZoneInfo.Local.Id,
                    ["install_date_utc"] = installDateUtc,
                    ["install_date_source"] = installDateUtc is null ? null : "/etc/machine-id mtime (proxy)",
                }),
        };
    }

    // ---- Hardware footprint (DMI/SMBIOS via sysfs) ---------------------------------------------
    private static IReadOnlyList<Fact> CollectHardwareFootprint(string moduleId, CollectionContext context)
    {
        const string dmi = "/sys/class/dmi/id";
        var uuid = ReadFirstLine($"{dmi}/product_uuid");     // 0400 root-only
        var serial = ReadFirstLine($"{dmi}/product_serial"); // 0400 root-only
        var vendor = ReadFirstLine($"{dmi}/sys_vendor");

        if (!Environment.IsPrivilegedProcess && (uuid is null || serial is null))
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Hardware Footprint: the DMI system UUID and chassis serial (/sys/class/dmi/id/product_uuid, " +
                "product_serial) are mode 0400 root-only and were NOT readable in this unprivileged run — " +
                "they are blank because of the privilege level, not because the firmware lacks them.");

        var cpu = ReadKeyValueFile("/proc/cpuinfo", ':');
        if (vendor is null && uuid is null && cpu is null)
            return Array.Empty<Fact>();

        if (cpu is not null && cpu.GetValueOrDefault("model name") is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Hardware Footprint: /proc/cpuinfo on this host exposes NO 'model name' field — that field is " +
                "x86-specific, and aarch64/arm, ppc64 and riscv each name the CPU differently (or, on ARM64, not " +
                "at all: only numeric 'CPU implementer'/'CPU part' IDs). 'cpu_type' was resolved from this host's " +
                "own architecture-appropriate fields instead. On ARM64 the reported value decodes the implementer " +
                "vendor and quotes the raw part ID verbatim — this build carries no per-vendor part-number table, " +
                "so the specific core name (e.g. 'Cortex-A72') is NOT resolved and the hex part ID must be looked " +
                "up externally.");

        return new List<Fact>
        {
            new(moduleId, "Hardware Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["platform_uuid"] = Clean(uuid),
                    ["serial_number"] = Clean(serial),
                    ["system_manufacturer"] = Clean(vendor),
                    ["model_name"] = Clean(ReadFirstLine($"{dmi}/product_name")),
                    ["model_identifier"] = Clean(ReadFirstLine($"{dmi}/product_version")),
                    ["board_vendor"] = Clean(ReadFirstLine($"{dmi}/board_vendor")),
                    ["bios_vendor"] = Clean(ReadFirstLine($"{dmi}/bios_vendor")),
                    ["bios_version"] = Clean(ReadFirstLine($"{dmi}/bios_version")),
                    ["bios_release_date"] = Clean(ReadFirstLine($"{dmi}/bios_date")),
                    ["cpu_type"] = Clean(DescribeCpu(cpu)),
                    // Normalized cross-OS value, not /proc/meminfo's raw "8039312 kB" — macOS and
                    // Windows fill the same column from the same probe and formatter.
                    ["physical_memory"] = HardwareText.DescribeMemory(RamCapacityCheck.ProbePhysicalRam().Bytes),
                    ["ceiling"] = "DMI values are what the FIRMWARE reports — a virtual machine reports its " +
                                  "hypervisor's synthetic values here, not physical hardware.",
                }),
        };
    }

    // ---- Mapped network drives (mounted network filesystems) -----------------------------------
    private static IReadOnlyList<Fact> CollectMappedDrives(string moduleId, CollectionContext context)
    {
        const string mounts = "/proc/mounts";
        if (!File.Exists(mounts))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in File.ReadLines(mounts))
        {
            // "source mountpoint fstype options dump pass"
            var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 3 || !NetworkFsTypes.Contains(tokens[2], StringComparer.OrdinalIgnoreCase))
                continue;

            facts.Add(new Fact(moduleId, "Mapped Network Drives", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    // /proc/mounts octal-escapes spaces and tabs in paths (\040, \011).
                    ["source"] = Clean(UnescapeMountPath(tokens[0])),
                    ["mount_point"] = Clean(UnescapeMountPath(tokens[1])),
                    ["fs_type"] = Clean(tokens[2]),
                    ["options"] = Clean(tokens.Length > 3 ? tokens[3] : null),
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Mapped Network Drives: network filesystems MOUNTED RIGHT NOW, read from /proc/mounts. A share " +
            "configured but not currently mounted does not appear here — the persistent configuration is a " +
            "separate artifact ('Mount Config (fstab)' in the Linux Artifacts module). A user-session GVFS/" +
            "KIO mount (GNOME/KDE file-manager network browsing) is a FUSE mount in that user's namespace " +
            "and is not listed in this process's /proc/mounts view.");
        return facts;
    }

    // ---- USB device history: kernel/udisks log carve + sysfs snapshot join (docs/PLAN-USB-DEVICE-HISTORY.md 4.3) ----
    private const string UsbSub = "USB Device History";

    private sealed record SysfsUsb(string Vid, string Pid, string? Serial, string? Product, string? Mfr, string Kind, string Node);

    private static IReadOnlyList<Fact> CollectUsbDevices(string moduleId, CollectionContext context, CancellationToken ct)
    {
        const string usbRoot = "/sys/bus/usb/devices";
        var passwd = LinuxAuthCollector.TryReadPasswdUidMap("/etc/passwd", m => context.Footprint.Record(FootprintKind.Other, moduleId, "USB Device History: " + m));
        string? Name(int uid) => passwd.TryGetValue(uid, out var n) ? n : null;

        // 1. sysfs snapshot (what is plugged in now), positively-classified non-media suppressed and counted.
        bool sysfsOk = Directory.Exists(usbRoot);
        var snapshot = new List<SysfsUsb>();
        var suppressed = new List<string>();
        if (sysfsOk)
            foreach (var dev in Directory.EnumerateDirectories(usbRoot).Take(MaxUsbDevices))
            {
                ct.ThrowIfCancellationRequested();
                var vendorId = ReadFirstLine(Path.Combine(dev, "idVendor"));
                if (vendorId is null)
                    continue; // interface node (e.g. "1-1:1.0"), not a device node
                var kind = ClassifyUsbDevice(dev);
                // Fail-open: only a POSITIVE non-storage class suppresses; an unreadable class keeps the device.
                if (kind is "hub" or "hid" or "video" or "wireless" or "printer" or "audio")
                {
                    suppressed.Add(kind);
                    continue;
                }
                snapshot.Add(new SysfsUsb(vendorId.Trim().ToLowerInvariant(),
                    (ReadFirstLine(Path.Combine(dev, "idProduct")) ?? "").Trim().ToLowerInvariant(),
                    Clean(ReadFirstLine(Path.Combine(dev, "serial"))), Clean(ReadFirstLine(Path.Combine(dev, "product"))),
                    Clean(ReadFirstLine(Path.Combine(dev, "manufacturer"))), kind, Path.GetFileName(dev)));
            }

        // 2. history carve from the kernel/udisks log.
        const string sub = UsbSub;
        var (lines, journalLines, textLines, earliest) = LinuxUsbHistory.ReadLogs(moduleId, context, sub, ct);
        var (devices, excluded, unattributed, excludedKeys, ambiguousUas) = LinuxUsbHistory.Build(lines);
        ct.ThrowIfCancellationRequested();

        // 3. emit one row per device, join the snapshot on (VID, PID, serial or product).
        var facts = new List<Fact>();
        var links = new List<LinuxUsbHistory.LinkRow>();
        var snapKeys = snapshot.Select(s => LinuxUsbHistory.KeyOf(s.Vid, s.Pid, s.Serial, s.Product)).ToHashSet(StringComparer.Ordinal); // two identical no-serial units share a key
        var matched = new HashSet<string>();
        foreach (var d in devices.Take(MaxUsbDevices))
        {
            bool? attached = sysfsOk ? snapKeys.Contains(d.Key) : null;
            if (attached == true) matched.Add(d.Key);
            var fields = LinuxUsbHistory.ToFields(d, attached, Name);
            links.Add(new(d.Vid, d.Pid, d.Serial, d.Product, d.Manufacturer, d.CapacityBytes, fields));
            facts.Add(new Fact(moduleId, UsbSub, FactClassification.SystemContextMetric, fields));
        }
        int snapshotOnly = 0;
        foreach (var s in snapshot.Where(s => LinuxUsbHistory.KeyOf(s.Vid, s.Pid, s.Serial, s.Product) is var k && !matched.Contains(k) && !excludedKeys.Contains(k)))
        {
            snapshotOnly++;
            var f = new Dictionary<string, string?>();
            void Put(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) f[k] = v; }
            Put("device_name", s.Product); Put("vendor", s.Mfr); Put("product", s.Product);
            Put("vendor_id", LinuxUsbHistory.Hex(s.Vid)); Put("product_id", LinuxUsbHistory.Hex(s.Pid)); Put("serial_number", s.Serial);
            if (string.IsNullOrEmpty(s.Serial)) f["serial_is_unique"] = "no";
            f["attached_now"] = "yes";
            links.Add(new(s.Vid, s.Pid, s.Serial, s.Product, s.Mfr, 0, f));
            facts.Add(new Fact(moduleId, UsbSub, FactClassification.SystemContextMetric, f));
        }

        var (proven, leadRows) = LinuxUsbHistory.Link(links);

        // 4. disclosure.
        var persistent = Directory.Exists("/var/log/journal");
        var kinds = suppressed.Count == 0 ? "none" : string.Join(", ", suppressed.GroupBy(k => k).Select(g => $"{g.Count()}x {g.Key}"));
        var exc = excluded.Count == 0 ? "none" : string.Join(", ", excluded.Select(kv => $"{kv.Value}x {kv.Key}"));
        var span = lines.Count == 0 ? "no USB log records were found" : $"records span {lines.Min(l => l.Time).UtcDateTime:yyyy-MM-dd HH:mm} to {lines.Max(l => l.Time).UtcDateTime:yyyy-MM-dd HH:mm} UTC";
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "USB Device History: Linux keeps no USBSTOR-equivalent registry, so history is CARVED from the kernel's own USB lines " +
            $"(journald read natively, no child process, only system*.journal files — kernel and udisksd records never live in per-user user-*.journal files, which are skipped unread; {journalLines:N0} line(s); rotated kern.log*/syslog*/messages* text and .gz read ONLY for time ranges " +
            $"before the earliest journald entry, {textLines:N0} line(s); duplicate copies of one line across kern.log and syslog are merged) plus udisks " +
            $"'Mounted ... on behalf of uid' lines for mount point and user. One row per (vendor id, product id, serial) — a device with no serial is keyed on " +
            $"(vendor id, product id, product name), flagged serial_is_unique=no, and different units of it are indistinguishable. {devices.Count} device row(s) from the log, " +
            $"{snapshotOnly} sysfs-only row(s) (attached now, no log record); attached_now comes from a sysfs join. Hard-excluded from the log history (counted, " +
            $"devices not lines): {exc}; unclassified devices are KEPT. Non-media devices suppressed from the sysfs snapshot: {kinds} (positive class match only). " +
            $"{unattributed} udisks mount line(s) could not be tied to a USB disk in the same boot and were dropped. Retention is the ceiling of this artifact: " +
            (persistent
                ? "journald is persistent (/var/log/journal) but size-capped (default 10% of the filesystem, max 4 GB), so old attachments age out; "
                : "journald is VOLATILE on this host (no /var/log/journal) — journal history is SINCE BOOT ONLY; anything older exists only in rotated text logs, if rsyslog wrote them; ") +
            $"journal reads are bounded to {LinuxUsbHistory.JournalByteBudget / (1024 * 1024 * 1024)} GB / {LinuxUsbHistory.JournalTimeBudget.TotalSeconds:N0} s newest-first and text logs to " +
            $"{LinuxUsbHistory.TextByteBudget / (1024 * 1024):N0} MB; Debian/Ubuntu kern.log rotates weekly x 4. This scan: {span}. " +
            $"Device links: {proven} row(s) carry physical_device (PROVEN: the kernel logged a real SerialNumber for the USB device, which persists in the log so detached devices qualify; mounts joined by the sdX/udisks/filesystem-uuid state machine inherit it); " +
            $"{leadRows} row(s) carry possibly_same_device, a LEAD only (no-serial device with another row of the same vendor id, product id and capacity within 1%, ). " +
            $"{unattributed} udisks mount record(s) matched no USB disk and are not shown on any row, so no lead can be attached to them. A lead is never promoted to physical_device. " +
            $"A UAS (USB 3 SSD) disk logs no port: its storage (capacity, filesystem, mount) is joined to a USB device only when exactly one non-hub, non-HID device connected in that boot within 30 s before the SCSI host line; {ambiguousUas} UAS storage host(s) were ambiguous, so their storage fields and any mounts are NOT attached to any device row (the USB device rows keep physical_device, which comes from the kernel serial, with no lead). " +
            "Traditional (non-ISO) syslog stamps carry no year or zone: the year comes from the file's LOCAL modification time and the zone is this host's; each 'Linux version' boot banner in text logs starts a new boot, so a port is never joined across a reboot. " +
            "Times are kernel/udisks record times, not filesystem timestamps. udisksd lines also appear as raw Lab-tier journal rows; this row is the synthesised device view, a different artifact. " +
            (sysfsOk ? "" : "/sys/bus/usb is absent (container or restricted host), so attached_now is not reported. ") +
            "An empty result means no retained log held a USB attachment, NOT that none ever occurred.");
        return facts.Select(f => f with { Fields = UsbColumns.Ordered(f.Fields) }).ToList();
    }

    /// <summary>USB class of a sysfs device node, from its own bDeviceClass or — for the usual
    /// per-interface case where bDeviceClass is 00 — its first interface's bInterfaceClass.
    /// Returns "unknown" when nothing is readable, which the caller treats as "report it".</summary>
    private static string ClassifyUsbDevice(string dev)
    {
        var deviceClass = ReadFirstLine(Path.Combine(dev, "bDeviceClass"))?.Trim();
        if (deviceClass is not null && deviceClass is not ("00" or "ef")) // 00/ef = class lives on the interfaces
            return UsbClassName(deviceClass);

        try
        {
            foreach (var iface in Directory.EnumerateDirectories(dev, $"{Path.GetFileName(dev)}:*"))
            {
                var ifaceClass = ReadFirstLine(Path.Combine(iface, "bInterfaceClass"))?.Trim();
                if (ifaceClass is not null)
                    return UsbClassName(ifaceClass);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
        }
        return "unknown";
    }

    // USB-IF base class codes (usb.org "Defined Class Codes").
    private static string UsbClassName(string hex) => hex.ToLowerInvariant() switch
    {
        "08" => "mass-storage",
        "09" => "hub",
        "03" => "hid",
        "0e" => "video",
        "e0" => "wireless",
        "07" => "printer",
        "01" => "audio",
        _ => "unknown",
    };

    // ---- Saved Wi-Fi networks + elevation-gated PSKs ---------------------------------------------
    private static IReadOnlyList<Fact> CollectSavedWifi(string moduleId, CollectionContext context, CancellationToken ct)
    {
        const string nmDir = "/etc/NetworkManager/system-connections";
        if (!Directory.Exists(nmDir))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Saved Wi-Fi Networks: '{nmDir}' does not exist — this host does not use NetworkManager " +
                "(systemd-networkd, netplan-with-networkd, iwd or ConnMan store saved networks elsewhere, " +
                "and none of those is read by this build). Not a finding of 'no saved networks'.");
            return Array.Empty<Fact>();
        }

        // The whole directory is mode 0700 and each file 0600 (they hold PSKs) — an unprivileged run
        // cannot even list it, which is a privilege outcome and must never look like an empty result.
        var elevated = Environment.IsPrivilegedProcess;
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi Networks/Passwords: privilege at time of attempt = {(elevated ? "elevated (root)" : "unprivileged")}. " +
            "NetworkManager connection files are root-only (0700 dir / 0600 files) because they contain " +
            "cleartext PSKs.");

        List<string> files;
        try
        {
            files = Directory.EnumerateFiles(nmDir).Take(MaxWifiProfiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Saved Wi-Fi Networks: listing '{nmDir}' failed ({ex.GetType().Name}) — running unprivileged " +
                "is the usual cause. This says NOTHING about whether saved networks exist on this host.");
            return Array.Empty<Fact>();
        }

        // Listed fine and held nothing. Distinct from "unreadable" and from "no NetworkManager", both
        // disclosed above — without this line an empty directory is indistinguishable from a surface
        // that was never reached.
        if (files.Count == 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Saved Wi-Fi Networks: '{nmDir}' was listed successfully and contains 0 connection " +
                "profile(s) — a real 'no NetworkManager-saved networks' result on this host, not a " +
                "permission or missing-path outcome.");

        var facts = new List<Fact>();
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            Dictionary<string, Dictionary<string, string>> sections;
            try
            {
                sections = LinuxIniParser.Parse(File.ReadLines(file));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"Saved Wi-Fi Networks: '{Path.GetFileName(file)}' unreadable ({ex.GetType().Name}) — skipped.");
                continue;
            }

            var connection = sections.GetValueOrDefault("connection");
            var wifi = sections.GetValueOrDefault("wifi") ?? sections.GetValueOrDefault("802-11-wireless");
            var security = sections.GetValueOrDefault("wifi-security") ?? sections.GetValueOrDefault("802-11-wireless-security");
            var connectionType = connection?.GetValueOrDefault("type");

            // NetworkManager stores wired/VPN/mobile connections in the same directory; keep them,
            // typed, rather than pretending every profile is Wi-Fi.
            var ssid = wifi?.GetValueOrDefault("ssid") ?? connection?.GetValueOrDefault("id");
            // ONE Wi-Fi table, same shape as macOS/Windows: the PSK is a column on the network it
            // belongs to rather than a second sub-artifact to join by hand.
            facts.Add(new Fact(moduleId, "Saved Wi-Fi Networks", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ssid"] = Clean(ssid),
                    ["password"] = Clean(security?.GetValueOrDefault("psk")),
                    ["network_type"] = Clean(connectionType),
                    ["key_management"] = Clean(security?.GetValueOrDefault("key-mgmt")),
                    // Normalized cross-OS Wi-Fi timestamps (one schema on Windows/macOS/Linux).
                    // NetworkManager records only 'timestamp' (last activation), so last_connected_utc
                    // is populated and first_seen_utc is null — the OS's own store has no first-seen /
                    // record-creation time, not a collection gap. The report drops the empty column in
                    // the Linux view; the key stays so all three OSes share one Wi-Fi schema.
                    ["first_seen_utc"] = null,
                    ["last_connected_utc"] = UnixSecondsToUtc(connection?.GetValueOrDefault("timestamp")),
                    ["profile_uuid"] = Clean(connection?.GetValueOrDefault("uuid")),
                    ["interface"] = Clean(connection?.GetValueOrDefault("interface-name")),
                    ["source"] = Clean(file),
                }));
        }

        if (facts.Count > 0)
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Saved Wi-Fi Networks: the 'password' column is the cleartext PSK read directly out of the " +
                "NetworkManager connection file using root privilege. A profile whose 'psk-flags' tell " +
                "NetworkManager to keep the secret in the user's login keyring stores NO psk in this file, so " +
                "an absent password does not mean the network is open. NetworkManager records only " +
                "'timestamp' — the LAST activation — so 'first_seen_utc' " +
                "(the normalized cross-OS column) is empty on Linux: that is an absence in the OS's own " +
                "store, not a gap in collection.");
        return facts;
    }

    /// <summary>Names the sub-artifacts in this module's §7 scope that are collected by a DIFFERENT
    /// module on Linux, so an investigator never reads their absence here as absence on the host.</summary>
    private static void DiscloseDelegatedSubArtifacts(string moduleId, CollectionContext context) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Artifacts (Linux): several sub-artifacts in this module's scope are deliberately NOT " +
            "collected here because another module already collects them, and a second copy would " +
            "double-count in the report — user accounts (passwd/group), logon history (wtmp/btmp/utmp, " +
            "lastlog), RPM-family installed packages, dpkg/apt/dnf install history and the fstab mount " +
            "configuration all come from 'Linux Artifacts'; active network connections, external IP, " +
            "firewall and visible Wi-Fi come from 'Live System Artifacts & IoC Radar'. Scheduled tasks / " +
            "services are Windows-only in this module's §7 scope (Linux cron/systemd persistence is " +
            "collected by 'Linux Artifacts'). Their absence from this section is a routing decision, not " +
            "a finding about the target.");

    // ---- Shared helpers ---------------------------------------------------------------------------

    /// <summary>Reads a small single-value file (sysfs attribute, /etc/hostname, /etc/machine-id).
    /// Missing/permission-denied/binary-sysfs-quirk all return null — every caller treats null as
    /// "not available" and the enclosing sub-artifact discloses why.</summary>
    private static string? ReadFirstLine(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;
            foreach (var line in File.ReadLines(path))
                return line.Trim() is { Length: > 0 } v ? v : null;
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Reads a KEY=VALUE (os-release) or "key : value" (/proc/cpuinfo, /proc/meminfo) file
    /// into a dictionary, keeping the FIRST occurrence of each key — /proc/cpuinfo repeats every
    /// field once per core, and the first core's values are the ones to report.</summary>
    private static Dictionary<string, string>? ReadKeyValueFile(string path, char separator = '=')
    {
        try
        {
            if (!File.Exists(path))
                return null;

            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in File.ReadLines(path))
            {
                var idx = line.IndexOf(separator);
                if (idx <= 0)
                    continue;
                var key = line[..idx].Trim();
                var value = line[(idx + 1)..].Trim().Trim('"');
                if (key.Length > 0 && !result.ContainsKey(key))
                    result[key] = value;
            }
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>/proc/mounts octal-escapes space, tab, newline and backslash in paths.</summary>
    internal static string UnescapeMountPath(string raw)
    {
        if (!raw.Contains('\\'))
            return raw;

        var sb = new System.Text.StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            // Octal digits are validated BEFORE decoding — a lone backslash or a "\xyz" passes
            // through untouched rather than throwing on a hostile mount name.
            if (raw[i] == '\\' && i + 3 < raw.Length
                && IsOctal(raw[i + 1]) && IsOctal(raw[i + 2]) && IsOctal(raw[i + 3]))
            {
                sb.Append((char)((raw[i + 1] - '0') * 64 + (raw[i + 2] - '0') * 8 + (raw[i + 3] - '0')));
                i += 3;
            }
            else
            {
                sb.Append(raw[i]);
            }
        }
        return sb.ToString();

        static bool IsOctal(char c) => c is >= '0' and <= '7';
    }

    /// <summary>ARM64 <c>CPU implementer</c> codes, from the kernel's own list
    /// (arch/arm64/kernel/cpuinfo.c). Implementer alone is short, stable and universal; the per-vendor
    /// <c>CPU part</c> tables are large, vendor-specific and constantly growing, so the part ID is
    /// reported raw instead (ponytail: add a part table if a case ever turns on the exact core name).</summary>
    private static readonly Dictionary<string, string> ArmImplementers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0x41"] = "ARM Ltd.", ["0x42"] = "Broadcom", ["0x43"] = "Cavium/Marvell", ["0x44"] = "DEC",
        ["0x46"] = "Fujitsu", ["0x48"] = "HiSilicon", ["0x49"] = "Infineon", ["0x4d"] = "Motorola/Freescale",
        ["0x4e"] = "NVIDIA", ["0x50"] = "Applied Micro/Ampere", ["0x51"] = "Qualcomm", ["0x53"] = "Samsung",
        ["0x56"] = "Marvell", ["0x61"] = "Apple", ["0x66"] = "Faraday", ["0x69"] = "Intel",
        ["0x6d"] = "Microsoft", ["0x70"] = "Phytium", ["0xc0"] = "Ampere",
    };

    /// <summary>
    /// Resolves the CPU name from /proc/cpuinfo across architectures. <c>model name</c> is an
    /// <b>x86-only</b> field: aarch64 emits no CPU-name field whatsoever (only numeric
    /// <c>CPU implementer</c>/<c>CPU part</c>), ppc64 uses <c>cpu</c>, riscv uses <c>uarch</c>. Reading
    /// <c>model name</c> alone therefore left <c>cpu_type</c> blank on every ARM64 host — Raspberry Pi,
    /// AWS Graviton, Ampere, Apple-Silicon VMs — and a blank field in an evidence report is
    /// indistinguishable from an unreadable /proc/cpuinfo. Verified on a real aarch64 Ubuntu 26.04 host
    /// whose cpuinfo carries implementer 0x61 and no name field at all.
    /// </summary>
    internal static string? DescribeCpu(Dictionary<string, string>? cpu)
    {
        if (cpu is null)
            return null;

        // Architecture-specific CPU-NAME fields, most-specific first. Deliberately excludes ARM's
        // "Model"/"Hardware" — those name the BOARD/SoC, not the CPU, and belong in model_name.
        foreach (var key in new[] { "model name", "cpu model", "cpu", "uarch" })
            if (cpu.GetValueOrDefault(key) is { Length: > 0 } named)
                return named;

        var implementer = cpu.GetValueOrDefault("CPU implementer");
        if (implementer is null)
            return null;

        var part = cpu.GetValueOrDefault("CPU part");
        var vendor = ArmImplementers.GetValueOrDefault(implementer);
        return $"{vendor ?? "unknown vendor"} (ARM implementer {implementer}" +
               (part is null ? ")" : $", part {part})");
    }

    // D3: value is long.TryParse'd off a config/sysfs file read on a seized device, unbounded by any
    // fixed-width type — an out-of-range value degrades to null rather than throwing.
    private static string? UnixSecondsToUtc(string? value) =>
        long.TryParse(value, out var seconds) ? EpochTime.FromUnixSeconds(seconds)?.UtcDateTime.ToString("o") : null;

    /// <summary>Null-preserving control-character scrub — every value here comes off a seized device.</summary>
    private static string? Clean(string? value) => value is null ? null : EncryptionScan.Sanitize(value);
}
