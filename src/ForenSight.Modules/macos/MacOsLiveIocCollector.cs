using System.Xml;
using System.Xml.Linq;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS sub-collector for Live System Artifacts &amp; IoC Radar (docs/gateways/live-ioc.md,
/// Gateway #6, Option C — USER-APPROVED 2026-07-19). §6 Q6 LOCKED: native-first (libproc) where
/// feasible, arg-array `lsof -i -n -P`/`netstat -anv`/`ps`/`arp` CLI as the DISCLOSED fallback —
/// this build ships the CLI path only (libproc's `proc_pidinfo`/`proc_pidfdinfo` struct layouts are
/// version-sensitive native memory reads; getting a field offset wrong on a forensic tool would
/// silently corrupt evidence rather than degrade cleanly, so v1 takes the gateway's own named
/// fallback instead of a hand-verified P/Invoke surface — ponytail: upgrade to libproc if/when the
/// struct layouts get an authoritative source to validate against). This is the ONLY hardware-
/// verified OS in this module (§6 Q7) — every parser in <see cref="MacOsLiveIocParsers"/> is
/// validated against output actually captured on this dev Mac.
///
/// Every sub-artifact runs independently via <see cref="SubArtifactRunner"/> (shared with Browser
/// Artifacts/OS Metrics) so a TCC denial, missing binary, or malformed output degrades that ONE
/// sub-artifact, never the whole module (§4).
/// </summary>
internal static class MacOsLiveIocCollector
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan ScreenshotTimeout = TimeSpan.FromSeconds(15);

    // H1 (Gateway #5 precedent): every spawn uses an absolute, OS-canonical path — never a bare
    // name subject to PATH/CWD search, which a target-planted binary could hijack.
    private const string PsPath = "/bin/ps";
    private const string LsofPath = "/usr/sbin/lsof";
    private const string NetstatPath = "/usr/sbin/netstat";
    private const string ArpPath = "/usr/sbin/arp";
    private const string ScreenCapturePath = "/usr/sbin/screencapture";
    private const string SocketFilterFwPath = "/usr/libexec/ApplicationFirewall/socketfilterfw";

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never blindly runs off-host.

        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Process Snapshot",
            () => CollectProcessSnapshotAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Network Connections",
            () => CollectNetworkConnectionsAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Connected Devices (ARP)",
            () => ActiveNetworkSweep.CollectConnectedDevicesAsync(
                context, moduleId, () => CollectArpAsync(moduleId, context, ct), ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "External IP",
            () => CollectExternalIpAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Persistence (Live Snapshot)",
            () => Task.FromResult(CollectPersistence(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Wi-Fi Networks (Visible)",
            () => Task.FromResult(CollectWifiVisibleNetworksUnsupported(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Firewall",
            () => CollectFirewallAsync(moduleId, context, ct), ct);

        // Binary Integrity Mapping (§0.2): a BOUNDED set — process images + persistence targets
        // that look like real absolute paths — never a disk walk.
        var integrityCandidates = facts
            .Where(f => f.SubArtifact is "Process Snapshot" or "Persistence (Live Snapshot)")
            .Select(f => f.Fields.GetValueOrDefault("image") ?? f.Fields.GetValueOrDefault("target"))
            .Where(p => !string.IsNullOrWhiteSpace(p) && p!.StartsWith('/'))
            .Select(p => p!)
            .ToList();
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Binary Integrity",
            () => Task.FromResult(BinaryIntegrityScan.Scan(moduleId, integrityCandidates, context)), ct);

        if (context.ScreenshotOptIn)
            await SubArtifactRunner.RunAsync(moduleId, context, facts, "Desktop Screenshot",
                () => CollectScreenshotAsync(moduleId, context, ct), ct);

        return facts;
    }

    // ---- Process Snapshot (ps -axo, two calls merged by pid) --------------------------------

    private static async Task<IReadOnlyList<Fact>> CollectProcessSnapshotAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (identityExit, identityOut, _) = await ProcessRunner.RunAsync(
            PsPath, new[] { "-axo", "pid=,ppid=,user=,command=" }, moduleId, "Process Snapshot", context.Footprint, ct, DefaultTimeout);
        if (identityExit != 0 || string.IsNullOrWhiteSpace(identityOut))
            return Array.Empty<Fact>();

        var (startExit, startOut, _) = await ProcessRunner.RunAsync(
            PsPath, new[] { "-axo", "pid=,lstart=" }, moduleId, "Process Snapshot", context.Footprint, ct, DefaultTimeout);
        var startTimes = new Dictionary<int, DateTimeOffset?>();
        if (startExit == 0)
            foreach (var line in startOut.Split('\n'))
                if (MacOsLiveIocParsers.ParsePsLstartLine(line) is { } row)
                    startTimes[row.Pid] = row.StartUtc;

        var facts = new List<Fact>();
        var kernelResolved = 0;
        foreach (var line in identityOut.Split('\n'))
        {
            var row = MacOsLiveIocParsers.ParsePsProcessLine(line);
            if (row is not { } p)
                continue;

            // Kernel-first image path: proc_pidpath is the kernel's own answer and cannot be
            // spoofed by argv[0]. `ps command=` (argv[0]) is the DISCLOSED fallback for the
            // processes the kernel declines to answer for — every fact says which one it got.
            var cmdline = p.CommandLine is null ? null : TextEscapes.Decode(p.CommandLine);
            // The OperatingSystem.IsMacOS() half is the platform-compat analyzer's recognized guard
            // form for a direct call; the HostOs gate at the top of CollectAsync is the runtime one.
            var kernelPath = OperatingSystem.IsMacOS() ? MacLibProc.TryGetExecutablePath(p.Pid) : null;
            var image = kernelPath ?? cmdline?.Split(' ', 2)[0];
            if (kernelPath is not null)
                kernelResolved++;

            facts.Add(new Fact(moduleId, "Process Snapshot", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["pid"] = p.Pid.ToString(),
                    ["ppid"] = p.Ppid?.ToString(),
                    ["user"] = p.User is null ? null : EncryptionScan.Sanitize(p.User),
                    ["image"] = image,
                    ["cmdline"] = cmdline,
                    ["start_time_utc"] = startTimes.GetValueOrDefault(p.Pid)?.ToString("O"),
                    ["is_path_verified"] = kernelPath is not null ? "verified" : "unverified",
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Live/IoC: process image paths — {kernelResolved} of {facts.Count} resolved by the kernel " +
            "(libproc proc_pidpath, marked 'verified'); the remainder fell back to the argv[0] string " +
            "`ps` reported and are marked 'unverified'. argv[0] is chosen by whatever launched the " +
            "process, so an unverified path is a claim about the binary, not a confirmation of it.");
        return facts;
    }

    // ---- Network Connections (lsof primary, netstat -anv disclosed fallback) ----------------

    private static async Task<IReadOnlyList<Fact>> CollectNetworkConnectionsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (lsofExit, lsofOut, _) = await TryRunOrNullAsync(context, LsofPath, new[] { "-i", "-n", "-P" }, "Network Connections", ct);
        if (lsofOut is not null)
        {
            var facts = new List<Fact>();
            foreach (var line in lsofOut.Split('\n'))
            {
                var row = MacOsLiveIocParsers.ParseLsofLine(line);
                if (row is { } r)
                    facts.Add(SocketFact(moduleId, r));
            }
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Live/IoC: socket→PID join via `lsof -i -n -P` — entries owned by another user are " +
                "invisible when unprivileged (omitted, not shown with an unknown owner); running " +
                "elevated sees the full table (osquery-documented degradation pattern).");
            return facts;
        }

        // Fallback (Q6): lsof missing/failed — try netstat -anv for tcp and udp separately.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Live/IoC: 'lsof' unavailable (exit={lsofExit?.ToString() ?? "spawn failed"}) — falling back to " +
            "`netstat -anv` (disclosed fallback).");
        var netFacts = new List<Fact>();
        foreach (var proto in new[] { "tcp", "udp" })
        {
            var (exit, netOut, _) = await ProcessRunner.RunAsync(
                NetstatPath, new[] { "-anv", "-p", proto }, moduleId, "Network Connections", context.Footprint, ct, DefaultTimeout);
            if (exit != 0)
                continue;
            foreach (var line in netOut.Split('\n'))
            {
                var row = MacOsLiveIocParsers.ParseNetstatAnvLine(line);
                if (row is { } r)
                    netFacts.Add(SocketFact(moduleId, r));
            }
        }
        return netFacts;
    }

    private static Fact SocketFact(string moduleId, SocketRow r) =>
        new(moduleId, "Network Connections", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["protocol"] = r.Proto,
                ["local_address"] = r.LocalAddress,
                ["remote_address"] = r.RemoteAddress,
                ["state"] = r.State,
                ["pid"] = r.Pid?.ToString(),
                ["owner_command"] = r.OwnerCommand is null ? null : EncryptionScan.Sanitize(r.OwnerCommand),
                ["owner_status"] = r.Pid is not null ? "resolved" : "degraded/unknown",
            });

    private static async Task<IReadOnlyList<Fact>?> CollectArpAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdOut, _) = await ProcessRunner.RunAsync(
            ArpPath, new[] { "-an" }, moduleId, "Connected Devices (ARP)", context.Footprint, ct, DefaultTimeout);
        if (exit != 0)
            return null;
        if (string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var oui = OuiLookup.Load(moduleId, context);
        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var row = MacOsLiveIocParsers.ParseArpLine(line);
            if (row is not { } r || r.Mac is null)
                continue; // "(incomplete)" entries carry no MAC — nothing to report

            facts.Add(new Fact(moduleId, "Connected Devices (ARP)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ip"] = r.Ip,
                    ["mac"] = r.Mac,
                    ["interface"] = r.Interface,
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

    private static IReadOnlyList<Fact> CollectWifiVisibleNetworksUnsupported(string moduleId, CollectionContext context)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Live/IoC: currently-visible Wi-Fi network scanning is unsupported on this macOS version — " +
            "the 'airport' binary is removed (Apple80211.framework/Versions/Current/Resources/airport no " +
            "longer exists), 'system_profiler SPAirPortDataType' reports only the interface and its " +
            "CURRENT associated network (no neighbor-network list), and the remaining API (CoreWLAN " +
            "scanForNetworks) requires Location Services authorization — a GUI prompt plus a TCC record " +
            "written to the seized machine, which this tool's zero-footprint/read-only posture refuses. " +
            "Saved/preferred Wi-Fi networks ARE collected separately by the OS Metrics module " +
            "('Saved Wi-Fi Networks').");
        return Array.Empty<Fact>();
    }

    private static async Task<IReadOnlyList<Fact>> CollectFirewallAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();

        var (stateExit, stateOut, _) = await ProcessRunner.RunAsync(
            SocketFilterFwPath, new[] { "--getglobalstate" }, moduleId, "Firewall", context.Footprint, ct, DefaultTimeout);
        if (stateExit != 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: 'socketfilterfw --getglobalstate' failed (exit={stateExit}) — firewall state degraded/unknown.");
            return facts;
        }

        var (stealthExit, stealthOut, _) = await ProcessRunner.RunAsync(
            SocketFilterFwPath, new[] { "--getstealthmode" }, moduleId, "Firewall", context.Footprint, ct, DefaultTimeout);
        var (blockAllExit, blockAllOut, _) = await ProcessRunner.RunAsync(
            SocketFilterFwPath, new[] { "--getblockall" }, moduleId, "Firewall", context.Footprint, ct, DefaultTimeout);
        var (allowSignedExit, allowSignedOut, _) = await ProcessRunner.RunAsync(
            SocketFilterFwPath, new[] { "--getallowsigned" }, moduleId, "Firewall", context.Footprint, ct, DefaultTimeout);
        var allowSigned = allowSignedExit == 0
            ? MacOsLiveIocParsers.ParseFirewallAllowSigned(allowSignedOut)
            : new MacOsLiveIocParsers.FirewallAllowSignedRow(null, null);

        facts.Add(new Fact(moduleId, "Firewall", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["record_type"] = "State",
                ["state"] = MacOsLiveIocParsers.ParseFirewallGlobalState(stateOut),
                ["stealth_mode"] = stealthExit == 0 ? MacOsLiveIocParsers.ParseFirewallStealthMode(stealthOut) : null,
                ["block_all"] = blockAllExit == 0 ? MacOsLiveIocParsers.ParseFirewallBlockAll(blockAllOut) : null,
                ["allow_signed_builtin"] = allowSigned.Builtin,
                ["allow_signed_downloaded"] = allowSigned.Downloaded,
                ["source"] = SocketFilterFwPath,
            }));

        var (appsExit, appsOut, _) = await ProcessRunner.RunAsync(
            SocketFilterFwPath, new[] { "--listapps" }, moduleId, "Firewall", context.Footprint, ct, DefaultTimeout);
        if (appsExit == 0)
        {
            foreach (var row in MacOsLiveIocParsers.ParseFirewallListApps(appsOut))
                facts.Add(new Fact(moduleId, "Firewall", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "Allowed App",
                        ["app_path"] = EncryptionScan.Sanitize(row.AppPath),
                        ["permission"] = row.Permission is null ? null : EncryptionScan.Sanitize(row.Permission),
                    }));
        }
        else
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: 'socketfilterfw --listapps' failed (exit={appsExit}) — allowed-app list degraded/unknown.");
        }

        return facts;
    }

    // ---- Persistence (§6 Q1: enumerated + tagged to reconcile with OS Artifacts) -------------

    // v1 scope: the three operator/attacker-relevant launchd roots (user + all-users agents, system
    // daemons) — deliberately excludes the thousands-strong /System/Library/LaunchAgents|Daemons
    // Apple-baseline noise (same "skip the OS baseline" judgment OUTRIDER/UAC/Patrick Wardle's
    // persistence tooling make). Login items are a known ceiling (see inline note below).
    private static IReadOnlyList<Fact> CollectPersistence(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();

        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchAgent",
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) is { Length: > 0 } home
                ? Path.Combine(home, "Library", "LaunchAgents") : null));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchAgent", "/Library/LaunchAgents"));
        facts.AddRange(ScanLaunchdDir(moduleId, context, "LaunchDaemon", "/Library/LaunchDaemons"));

        facts.AddRange(ScanShellProfiles(moduleId, context));
        facts.AddRange(ScanCronTabs(moduleId, context));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Live/IoC: login items NOT enumerated in v1 — modern macOS stores them in an " +
            "NSKeyedArchiver-wrapped binary plist (com.apple.backgroundtaskmanagement) that is not a " +
            "plain plist; a generic reader would need a full keyed-archiver unpacker. Deferred, known ceiling.");

        return facts;
    }

    private static IEnumerable<Fact> ScanLaunchdDir(string moduleId, CollectionContext context, string type, string? dir)
    {
        if (dir is null)
            yield break;
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(dir))
                yield break;
            files = Directory.GetFiles(dir, "*.plist");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: {type} directory '{EncryptionScan.Sanitize(dir)}' unreadable ({ex.GetType().Name}) — skipped.");
            yield break;
        }

        foreach (var file in files)
        {
            var (label, program) = TryReadLaunchdPlist(file);
            yield return new Fact(moduleId, "Persistence (Live Snapshot)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["type"] = type,
                    ["name"] = label ?? Path.GetFileNameWithoutExtension(file),
                    ["target"] = program,
                    ["launch_dir"] = dir,
                    ["source_file"] = file,
                    ["reconcile_with"] = "OS Artifacts: none — macOS has no scheduled-task/service " +
                                          "catalog enumerated there (Windows-only per); no double-count risk.",
                });
        }
    }

    /// <summary>Reads a launchd plist bounded + DTD-inert (no external entity/network resolution —
    /// Apple plists declare a DOCTYPE with an external DTD reference; ignoring it entirely is both
    /// the safe AND the offline-correct choice), extracting just Label/Program(Arguments). Never
    /// throws — a malformed/oversized/hostile plist degrades to (null, null).</summary>
    private static (string? Label, string? Program) TryReadLaunchdPlist(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length > BoundedFileReader.MaxBytes)
                return (null, null);

            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersFromEntities = 0 };
            using var reader = XmlReader.Create(stream, settings);
            var doc = XDocument.Load(reader);

            var dict = doc.Root?.Element("dict");
            if (dict is null)
                return (null, null);

            string? label = null, program = null;
            var children = dict.Elements().ToList();
            for (int i = 0; i + 1 < children.Count; i += 2)
            {
                if (children[i].Name.LocalName != "key")
                    continue;
                var key = children[i].Value;
                var value = children[i + 1];
                if (key == "Label" && value.Name.LocalName == "string")
                    label = value.Value;
                else if (key == "Program" && value.Name.LocalName == "string")
                    program = value.Value;
                else if (key == "ProgramArguments" && value.Name.LocalName == "array" && program is null)
                    program = value.Elements().FirstOrDefault(e => e.Name.LocalName == "string")?.Value;
            }
            return (label, program);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException or InvalidOperationException)
        {
            return (null, null);
        }
    }

    private static IEnumerable<Fact> ScanShellProfiles(string moduleId, CollectionContext context)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
            yield break;

        foreach (var name in new[] { ".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile" })
        {
            var path = Path.Combine(home, name);
            string? snippet;
            try
            {
                if (!File.Exists(path))
                    continue;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var buffer = new byte[Math.Min(stream.Length, 4096)];
                var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
                // keepLineBreaks: a shell profile's line structure IS its readability. The project-
                // wide Sanitize replaces every control character including '\n', which turned this
                // snippet into one unbroken wall with '\uFFFD' where each line ended.
                snippet = TextEscapes.Decode(System.Text.Encoding.UTF8.GetString(buffer, 0, read), keepLineBreaks: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Live/IoC: shell profile '{EncryptionScan.Sanitize(path)}' unreadable ({ex.GetType().Name}) — skipped.");
                continue;
            }

            yield return new Fact(moduleId, "Persistence (Live Snapshot)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["type"] = "Shell Profile Hook",
                    ["name"] = name,
                    ["target"] = path,
                    ["launch_dir"] = home,
                    ["hook_snippet_first_4kb"] = snippet,
                    ["reconcile_with"] = "OS Artifacts: none — no shell-profile enumeration exists there.",
                });
        }
    }

    private static IEnumerable<Fact> ScanCronTabs(string moduleId, CollectionContext context)
    {
        const string tabsDir = "/usr/lib/cron/tabs";
        IReadOnlyList<string> files;
        try
        {
            if (!Directory.Exists(tabsDir))
                yield break;
            files = Directory.GetFiles(tabsDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Live/IoC: '{tabsDir}' unreadable ({ex.GetType().Name}, likely unprivileged) — cron surface skipped.");
            yield break;
        }

        foreach (var file in files)
        {
            List<string> lines;
            try { lines = File.ReadAllLines(file).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            foreach (var raw in lines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                yield return new Fact(moduleId, "Persistence (Live Snapshot)", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["type"] = "Cron",
                        ["name"] = Path.GetFileName(file),
                        ["target"] = EncryptionScan.Sanitize(line),
                        ["launch_dir"] = tabsDir,
                        ["reconcile_with"] = "OS Artifacts: none — no cron enumeration exists there.",
                    });
            }
        }
    }

    // ---- Desktop Screenshot (§6 Q5, opt-in, output-folder only) ------------------------------

    private static async Task<IReadOnlyList<Fact>> CollectScreenshotAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var fileName = $"live-ioc-screenshot-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.png";
        var outputPath = Path.Combine(context.OutputDirectory, fileName);

        var (exit, _, stdErr) = await TryRunOrNullAsync(context, ScreenCapturePath, new[] { "-x", outputPath }, "Desktop Screenshot", ct, ScreenshotTimeout);
        if (exit != 0 || !File.Exists(outputPath))
        {
            // TCC screen-recording denial (or any other capture failure) — prompt-and-skip, same UX
            // as the Safari Full-Disk-Access skip precedent. Never crash, never treat as an error.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Live/IoC: desktop screenshot capture failed or was denied (likely TCC Screen Recording " +
                $"permission) — skipped cleanly. exit={exit?.ToString() ?? "spawn failed"}" +
                (string.IsNullOrWhiteSpace(stdErr) ? "" : $", stderr='{EncryptionScan.Sanitize(stdErr).Trim()}'") + ".");
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Live/IoC: captured desktop screenshot to '{outputPath}' (output folder only, never the target).");
        return new List<Fact>
        {
            new(moduleId, "Desktop Screenshot", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = outputPath, ["format"] = "png" }),
        };
    }

    // ---- spawn helper: null StdOut on any failure (missing binary/timeout/cap) — never throws ---

    private static async Task<(int? Exit, string? StdOut, string? StdErr)> TryRunOrNullAsync(
        CollectionContext context, string fileName, string[] args, string subArtifact, CancellationToken ct, TimeSpan? timeout = null)
    {
        try
        {
            var (exit, stdOut, stdErr) = await ProcessRunner.RunAsync(
                fileName, args, "crossplatform.liveioc", subArtifact, context.Footprint, ct, timeout ?? DefaultTimeout);
            return exit == 0 ? (exit, stdOut, stdErr) : (exit, null, stdErr);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            context.Footprint.Record(FootprintKind.Other, "crossplatform.liveioc",
                $"{subArtifact}: '{EncryptionScan.Sanitize(fileName)}' could not be run ({ex.GetType().Name}) — surface degraded.");
            return (null, null, null);
        }
    }
}
