using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux sub-collector for Live System Artifacts &amp; IoC Radar (docs/gateways/live-ioc.md,
/// Gateway #6, Option C). §6 Q6/Q7 LOCKED: pure `/proc` reads — no P/Invoke, no CLI shell-out for
/// the core surfaces (the socket→PID join is a metadata read: /proc/net/{tcp,tcp6,udp,udp6}'s
/// inode column matched against every /proc/&lt;pid&gt;/fd/* symlink target). "Fixture-tested real
/// code behind runtime OS gates" (§6) — the dev host is macOS; see
/// <c>tests/ForenSight.Tests/Functional/LinuxLiveIocParsersTests.cs</c> for the text-format
/// coverage against RECORDED real `/proc` output shapes. Never claim a real-Linux run happened.
///
/// KNOWN v1 CEILING (disclosed): process start time assumes <c>USER_HZ</c> (clock ticks/sec) is
/// 100 — the near-universal default on Linux x86/x86_64/arm64 — rather than querying
/// <c>sysconf(_SC_CLK_TCK)</c> via a P/Invoke this collector otherwise has no reason to need;
/// footprint-disclosed once per run so a non-standard kernel build doesn't silently mislead a
/// timeline. Screenshot capture is inert on Linux in v1 (§6 Q5 only specifies the macOS
/// `screencapture` path — no display-server-agnostic (X11/Wayland) capture mechanism is bundled).
/// </summary>
internal static class LinuxLiveIocCollector
{
    // ponytail: USER_HZ=100 is the standard default on every mainstream Linux distro/kernel this
    // tool targets; a real sysconf(_SC_CLK_TCK) P/Invoke is the upgrade path if a triage ever hits
    // a kernel built with a non-default value (disclosed in the footprint either way).
    private const double AssumedClockTicksPerSecond = 100.0;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never blindly runs off-host.

        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Process Snapshot",
            () => Task.FromResult(CollectProcessSnapshot(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Network Connections",
            () => Task.FromResult(CollectNetworkConnections(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Connected Devices (ARP)",
            () => Task.FromResult(CollectArp(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "External IP",
            () => CollectExternalIpAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Persistence",
            () => Task.FromResult(CollectPersistence(moduleId, context)), ct);

        if (context.ActiveNetworkSweepOptIn)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Live/IoC: --active-network-sweep flag accepted but active subnet discovery is NOT " +
                "implemented in v1 — passive ARP-cache read only ran (§6 Q2).");

        var integrityCandidates = facts
            .Where(f => f.SubArtifact is "Process Snapshot" or "Persistence")
            .Select(f => f.Fields.GetValueOrDefault("image") ?? f.Fields.GetValueOrDefault("target"))
            .Where(p => !string.IsNullOrWhiteSpace(p) && p!.StartsWith('/'))
            .Select(p => p!)
            .ToList();
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Binary Integrity",
            () => Task.FromResult(BinaryIntegrityScan.Scan(moduleId, integrityCandidates, context)), ct);

        if (context.ScreenshotOptIn)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Live/IoC: --screenshot flag accepted but Linux desktop-capture is NOT implemented " +
                "in v1 (§6 Q5 specifies the macOS `screencapture` path only; X11/Wayland capture is " +
                "display-server-specific and not bundled) — no image written.");

        return facts;
    }

    // ---- Process Snapshot (/proc/<pid>/{stat,status,cmdline,exe}) ---------------------------

    private static IReadOnlyList<Fact> CollectProcessSnapshot(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var bootTimeUtc = TryGetBootTimeUtc();
        var passwd = TryLoadPasswd();

        foreach (var pidDir in SafeEnumerateProcPidDirs())
        {
            var pidStr = System.IO.Path.GetFileName(pidDir);

            string? statContent = TryReadSmallFile(System.IO.Path.Combine(pidDir, "stat"));
            if (statContent is null)
                continue; // process exited between enumeration and read, or unreadable — skip
            var stat = LinuxLiveIocParsers.ParseStat(statContent);
            if (stat is not { } s)
                continue;

            var statusContent = TryReadSmallFile(System.IO.Path.Combine(pidDir, "status"));
            var uid = statusContent is not null ? LinuxLiveIocParsers.ParseStatusUid(statusContent) : null;
            var user = uid is not null ? passwd.GetValueOrDefault(uid) : null;

            var cmdlineBytes = TryReadSmallFileBytes(System.IO.Path.Combine(pidDir, "cmdline"));
            var cmdline = cmdlineBytes is not null ? LinuxLiveIocParsers.ParseCmdline(cmdlineBytes) : null;

            var exePath = TryReadLinkTarget(System.IO.Path.Combine(pidDir, "exe"));

            string? startUtc = null;
            if (bootTimeUtc is { } boot)
                startUtc = boot.AddSeconds(s.StartTimeTicks / AssumedClockTicksPerSecond).ToString("O");

            facts.Add(new Fact(moduleId, "Process Snapshot", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["pid"] = pidStr,
                    ["ppid"] = s.Ppid.ToString(),
                    ["image"] = exePath,
                    ["cmdline"] = cmdline is null ? null : EncryptionScan.Sanitize(cmdline),
                    ["user"] = user is null ? uid : EncryptionScan.Sanitize(user),
                    ["start_time_utc"] = startUtc,
                    ["start_time_source"] = startUtc is null ? null : $"assumes USER_HZ={AssumedClockTicksPerSecond:0} — see class doc",
                }));
        }

        if (bootTimeUtc is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Live/IoC: could not read boot time from /proc/stat — process start_time_utc omitted for all processes.");

        return facts;
    }

    private static DateTimeOffset? TryGetBootTimeUtc()
    {
        try
        {
            foreach (var line in File.ReadLines("/proc/stat"))
                if (line.StartsWith("btime ", StringComparison.Ordinal) &&
                    long.TryParse(line.AsSpan(6).Trim(), out var epochSeconds))
                    return DateTimeOffset.FromUnixTimeSeconds(epochSeconds);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return null;
    }

    private static IReadOnlyDictionary<string, string> TryLoadPasswd()
    {
        try
        {
            return LinuxLiveIocParsers.ParsePasswd(File.ReadLines("/etc/passwd"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Dictionary<string, string>();
        }
    }

    private static IEnumerable<string> SafeEnumerateProcPidDirs()
    {
        try
        {
            return Directory.EnumerateDirectories("/proc")
                .Where(d => int.TryParse(System.IO.Path.GetFileName(d), out _));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Enumerable.Empty<string>();
        }
    }

    // ---- Network Connections (/proc/net/{tcp,tcp6,udp,udp6} + inode→PID via /proc/*/fd) ------

    private static IReadOnlyList<Fact> CollectNetworkConnections(string moduleId, CollectionContext context)
    {
        var inodeToPid = BuildInodeToPidMap();
        var facts = new List<Fact>();

        foreach (var (file, proto, hasState) in new[]
                 {
                     ("/proc/net/tcp", "TCP", true), ("/proc/net/tcp6", "TCP", true),
                     ("/proc/net/udp", "UDP", false), ("/proc/net/udp6", "UDP", false),
                 })
        {
            var content = TryReadSmallFile(file);
            if (content is null)
                continue;

            foreach (var line in content.Split('\n'))
            {
                var row = LinuxLiveIocParsers.ParseProcNetLine(line, hasState);
                if (row is not { } r)
                    continue;

                int? pid = inodeToPid.TryGetValue(r.Inode, out var resolvedPid) ? resolvedPid : null;
                facts.Add(new Fact(moduleId, "Network Connections", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["proto"] = proto,
                        ["local_address"] = r.LocalAddress,
                        ["remote_address"] = r.RemoteAddress,
                        ["state"] = r.State,
                        ["pid"] = pid?.ToString(),
                        ["owner_status"] = pid is not null ? "resolved" : "degraded/unknown",
                        ["socket_inode"] = r.Inode.ToString(),
                    }));
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Live/IoC: socket→PID join via /proc/net/{tcp,udp}* inode column matched against every " +
            "readable /proc/<pid>/fd/* symlink — sockets owned by another user are 'degraded/unknown' " +
            "when unprivileged (that PID's /proc/<pid>/fd is not readable), same osquery-documented " +
            "degradation this tool already discloses on macOS/Windows, never silently \"no owner\".");

        return facts;
    }

    /// <summary>Walks every readable /proc/&lt;pid&gt;/fd/* symlink looking for "socket:[N]"
    /// targets. A PID whose fd directory can't be enumerated (owned by another user, unprivileged)
    /// simply contributes nothing — its sockets stay unresolved/degraded, never crashes the walk.</summary>
    private static IReadOnlyDictionary<long, int> BuildInodeToPidMap()
    {
        var map = new Dictionary<long, int>();
        foreach (var pidDir in SafeEnumerateProcPidDirs())
        {
            if (!int.TryParse(System.IO.Path.GetFileName(pidDir), out var pid))
                continue;

            IEnumerable<string> fds;
            try { fds = Directory.EnumerateFiles(System.IO.Path.Combine(pidDir, "fd")); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            foreach (var fd in fds)
            {
                var target = TryReadLinkTarget(fd);
                if (target is null || !target.StartsWith("socket:[", StringComparison.Ordinal))
                    continue;
                var close = target.IndexOf(']');
                if (close > 8 && long.TryParse(target[8..close], out var inode))
                    map[inode] = pid; // last-writer-wins is fine — an inode belongs to exactly one process's fd table in practice
            }
        }
        return map;
    }

    // ---- Connected Devices (ARP) — passive read only (§6 Q2) --------------------------------

    private static IReadOnlyList<Fact> CollectArp(string moduleId, CollectionContext context)
    {
        var content = TryReadSmallFile("/proc/net/arp");
        if (content is null)
            return Array.Empty<Fact>();

        var oui = OuiLookup.Load(moduleId, context);
        var facts = new List<Fact>();
        foreach (var line in content.Split('\n'))
        {
            var row = LinuxLiveIocParsers.ParseArpLine(line);
            if (row is not { } r || r.Mac is null)
                continue;

            facts.Add(new Fact(moduleId, "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ip"] = r.Ip,
                    ["mac"] = r.Mac,
                    ["interface"] = r.Device,
                    ["manufacturer"] = OuiLookup.Resolve(oui, r.Mac),
                }));
        }
        return facts;
    }

    private static async Task<IReadOnlyList<Fact>> CollectExternalIpAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var ip = await ExternalIpProbe.TryGetAsync(moduleId, "External IP", context, ct);
        if (ip is null)
            return Array.Empty<Fact>();
        return new List<Fact>
        {
            new(moduleId, "External IP", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["external_ip"] = ip }),
        };
    }

    // ---- Persistence (§6 Q1: systemd units, cron, rc.local, .desktop autostart, shell profiles) ---

    private static IReadOnlyList<Fact> CollectPersistence(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        foreach (var dir in new[] { "/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system" })
            facts.AddRange(ScanUnitLikeFiles(moduleId, context, dir, "*.service", "Systemd Unit", "ExecStart="));
        if (!string.IsNullOrEmpty(home))
            facts.AddRange(ScanUnitLikeFiles(moduleId, context,
                System.IO.Path.Combine(home, ".config", "systemd", "user"), "*.service", "Systemd Unit (user)", "ExecStart="));

        foreach (var dir in new[] { "/etc/xdg/autostart" })
            facts.AddRange(ScanUnitLikeFiles(moduleId, context, dir, "*.desktop", "Autostart .desktop", "Exec="));
        if (!string.IsNullOrEmpty(home))
            facts.AddRange(ScanUnitLikeFiles(moduleId, context,
                System.IO.Path.Combine(home, ".config", "autostart"), "*.desktop", "Autostart .desktop", "Exec="));

        facts.AddRange(ScanCronFile(moduleId, context, "/etc/crontab"));
        facts.AddRange(ScanCronDir(moduleId, context, "/etc/cron.d"));
        foreach (var dir in new[] { "/var/spool/cron/crontabs", "/var/spool/cron" })
            facts.AddRange(ScanCronDir(moduleId, context, dir));
        facts.AddRange(ScanCronFile(moduleId, context, "/etc/rc.local"));

        if (!string.IsNullOrEmpty(home))
            foreach (var name in new[] { ".bashrc", ".bash_profile", ".profile", ".zshrc" })
                facts.AddRange(ScanShellProfile(moduleId, context, System.IO.Path.Combine(home, name), home));

        return facts;
    }

    private static IEnumerable<Fact> ScanUnitLikeFiles(string moduleId, CollectionContext context, string dir, string pattern, string type, string execPrefix)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                yield break;
            files = Directory.GetFiles(dir, pattern);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: '{EncryptionScan.Sanitize(dir)}' unreadable ({ex.GetType().Name}) — skipped.");
            yield break;
        }

        foreach (var file in files)
        {
            var content = TryReadSmallFile(file);
            if (content is null)
                continue;
            var execLine = content.Split('\n').Select(l => l.Trim())
                .FirstOrDefault(l => l.StartsWith(execPrefix, StringComparison.Ordinal));
            var target = execLine is not null ? execLine[execPrefix.Length..].Trim() : null;

            yield return new Fact(moduleId, "Persistence", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["type"] = type,
                    ["name"] = System.IO.Path.GetFileName(file),
                    ["target"] = target is null ? null : EncryptionScan.Sanitize(target),
                    ["launch_dir"] = dir,
                    ["source_file"] = file,
                    ["reconcile_with"] = "OS Artifacts: none — no systemd/autostart enumeration exists there.",
                });
        }
    }

    private static IEnumerable<Fact> ScanCronDir(string moduleId, CollectionContext context, string dir)
    {
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                yield break;
            files = Directory.GetFiles(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: '{EncryptionScan.Sanitize(dir)}' unreadable ({ex.GetType().Name}, likely unprivileged) — skipped.");
            yield break;
        }

        foreach (var file in files)
            foreach (var fact in ScanCronFile(moduleId, context, file))
                yield return fact;
    }

    private static IEnumerable<Fact> ScanCronFile(string moduleId, CollectionContext context, string path)
    {
        var content = TryReadSmallFile(path);
        if (content is null)
            yield break;

        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
                continue;
            yield return new Fact(moduleId, "Persistence", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["type"] = "Cron",
                    ["name"] = System.IO.Path.GetFileName(path),
                    ["target"] = EncryptionScan.Sanitize(line),
                    ["launch_dir"] = System.IO.Path.GetDirectoryName(path),
                    ["reconcile_with"] = "OS Artifacts: none — no cron enumeration exists there.",
                });
        }
    }

    private static IEnumerable<Fact> ScanShellProfile(string moduleId, CollectionContext context, string path, string home)
    {
        string? snippet;
        try
        {
            if (!File.Exists(path))
                yield break;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[Math.Min(stream.Length, 4096)];
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            snippet = EncryptionScan.Sanitize(System.Text.Encoding.UTF8.GetString(buffer, 0, read));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: shell profile '{EncryptionScan.Sanitize(path)}' unreadable ({ex.GetType().Name}) — skipped.");
            yield break;
        }

        yield return new Fact(moduleId, "Persistence", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["type"] = "Shell Profile Hook",
                ["name"] = System.IO.Path.GetFileName(path),
                ["target"] = path,
                ["launch_dir"] = home,
                ["hook_snippet_first_4kb"] = snippet,
                ["reconcile_with"] = "OS Artifacts: none — no shell-profile enumeration exists there.",
            });
    }

    // ---- small bounded /proc reads — never throw, never atime-sensitive (procfs is synthetic) ---

    private static string? TryReadSmallFile(string path)
    {
        var bytes = TryReadSmallFileBytes(path);
        return bytes is null ? null : System.Text.Encoding.UTF8.GetString(bytes);
    }

    private static byte[]? TryReadSmallFileBytes(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return BoundedFileReader.ReadAllBytesCapped(stream);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null; // vanished/permission-denied/oversized — skip, never throw (§4)
        }
    }

    /// <summary>Raw, UNRESOLVED readlink() target — deliberately `FileSystemInfo.LinkTarget`
    /// (not <c>File.ResolveLinkTarget</c>, which normalizes a relative target against the link's
    /// own directory). procfs symlinks like /proc/&lt;pid&gt;/fd/N point at pseudo-targets such as
    /// "socket:[12345]" that are NOT real filesystem paths — resolving them would corrupt the
    /// exact string this collector matches against (<see cref="BuildInodeToPidMap"/>).
    /// /proc/&lt;pid&gt;/exe legitimately IS a real absolute path (optionally suffixed
    /// " (deleted)" by the kernel if the on-disk binary was removed post-exec — left as-is, that
    /// suffix is itself a forensically relevant signal, not a bug to strip).</summary>
    private static string? TryReadLinkTarget(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }
}
