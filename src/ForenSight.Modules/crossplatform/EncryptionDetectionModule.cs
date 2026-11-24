using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Encryption &amp; FDE Detection — Gateway Review #5 (docs/decisions/encryption-fde.md), USER-APPROVED
/// 2026-07-19, Option C. HIGH-RISK, individually gated module. This collector implements the §9.1
/// pre-scan environment check (fires BEFORE deep traversal) and the §9.3 opt-in BitLocker
/// recovery-key read; the §9.2 file-triage stage rides the File Category walk (see
/// <see cref="EncryptionFileTriage"/>), and the state→severity mapping lives in the reused
/// severity layer (see <c>EncryptionSeverityAnalyzer</c>) — collectors emit NEUTRAL facts only
/// (§0.1).
///
/// Three detection surfaces run at launch: (1) per-OS FDE-state query — BitLocker via
/// <c>manage-bde -status</c>, FileVault via <c>fdesetup status</c> + <c>diskutil apfs list</c>,
/// LUKS via <c>lsblk -f</c> + <c>/etc/crypttab</c> (catches the mounted-unlocked FDE the on-disk
/// signature misses); (2) raw first-sector signature read (<c>-FVE-FS-</c> / <c>LUKS␺␾</c> — catches
/// dismounted-on-disk FDE the OS query misses); (3) running-process enumeration against an editable
/// encryptor dictionary. Runtime OS gating: BitLocker→Windows, FileVault→macOS, LUKS→Linux; the
/// signature read + process scan + entropy are cross-platform. Wrong OS returns empty cleanly.
/// Read-only throughout; every child PID + raw read + recovery-key read is footprint-logged.
/// </summary>
public sealed class EncryptionDetectionModule : ICollectorModule
{
    public string Id => "crossplatform.encryption";
    public string DisplayName => "Encryption";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    private static readonly TimeSpan CliTimeout = TimeSpan.FromSeconds(30);

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
        ReadOnlyOpen.WithFallbackDisclosure(context.Footprint, Id, () => CollectCoreAsync(context, cancellationToken));

    private async Task<IReadOnlyList<Fact>> CollectCoreAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4/§5 #8): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // §9.1 fires BEFORE deep traversal — this module IS the pre-scan.
        context.Progress.SetActivity("Encryption Pre-Scan");
        var facts = new List<Fact>();

        // (1) per-OS FDE state — the mounted/unlocked-FDE half of §0.1.
        var (fdeFacts, bitlockerVolumes) = await QueryFdeStateAsync(context, cancellationToken);
        facts.AddRange(fdeFacts);

        // (2) raw first-sector signatures — the dismounted-on-disk half of §0.1.
        var sigFacts = VolumeSignatureReader.ReadAll(Id, context);
        facts.AddRange(sigFacts);

        // (3) running encryptor processes.
        var procFacts = EncryptorProcessScan.Scan(Id, context);
        facts.AddRange(procFacts);

        // Progress is items-only here. The live "hits" counter (the §9.1 banner signal) is driven
        // by the single authoritative scorer — EncryptionSeverityAnalyzer — so the count is never
        // double-reported (collector at detection + analyzer at scoring). In the two-phase pipeline
        // the analyzer runs immediately after this fast pre-scan; true BEFORE-collection-completes
        // streaming would need a per-fact severity callback the pipeline doesn't yet have (the same
        // "one batched findings list, no per-finding sink" ceiling recorded for Gateway #4).
        context.Progress.ReportItems(facts.Count);

        // (4) §9.3 BitLocker recovery-key stage — Windows-only, opt-in, elevated (§5 #7 / §6 Q2).
        if (context.HostOs == HostOs.Windows)
        {
            if (context.BitLockerRecoveryKeyOptIn)
                facts.AddRange(await ReadRecoveryKeysAsync(context, bitlockerVolumes, cancellationToken));
            else if (bitlockerVolumes.Count > 0)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"BitLocker was found on {bitlockerVolumes.Count} volume(s) but no recovery key was read. Recovery-key " +
                    "extraction is off (--bitlocker-recovery-key not set) — protector presence/type only, no " +
                    "secret read. Enabling it reads a real recovery password and requires elevation.");
        }
        else if (context.BitLockerRecoveryKeyOptIn)
        {
            // L2: the flag is a no-op off Windows — disclose it rather than silently ignoring.
            context.Footprint.Record(FootprintKind.Other, Id,
                $"BitLocker recovery keys were not read: this is not a Windows computer. --bitlocker-recovery-key was set but the host is {context.HostOs}, not Windows — " +
                "BitLocker recovery-key extraction is Windows-only; skipped, no secret read.");
        }

        return facts;
    }

    // ---- per-OS FDE state dispatch -----------------------------------------------------------

    private async Task<(List<Fact> Facts, List<string> BitLockerVolumes)> QueryFdeStateAsync(
        CollectionContext context, CancellationToken ct) => context.HostOs switch
    {
        HostOs.Windows => await QueryBitLockerAsync(context, ct),
        HostOs.MacOS => (await QueryFileVaultAsync(context, ct), new List<string>()),
        HostOs.Linux => (await QueryLuksAsync(context, ct), new List<string>()),
        _ => (new List<Fact>(), new List<string>()),
    };

    // ---- macOS: fdesetup + diskutil ----------------------------------------------------------

    private async Task<List<Fact>> QueryFileVaultAsync(CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();

        var status = await TryRunAsync(context, "/usr/bin/fdesetup", new[] { "status" }, "FileVault State", ct);
        if (status is { } s)
        {
            var (on, raw) = FdeStateParsers.ParseFdesetupStatus(s.StdOut);
            // fdesetup yields a determinate On/Off from a healthy exit-0 run (Off is a real answer,
            // not a parse miss), so its only degradation signal is a nonzero exit — pass 1.
            NoteIfDegraded(context, "fdesetup status", s, 1);
            facts.Add(new Fact(Id, "FDE Volume State", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_provider"] = "FileVault",
                    ["tool"] = "fdesetup status",
                    ["volume"] = "/",
                    ["fde_active"] = on ? "true" : "false",
                    ["raw_status"] = raw,
                }));
        }

        var apfs = await TryRunAsync(context, "/usr/sbin/diskutil", new[] { "apfs", "list" }, "FileVault State", ct);
        if (apfs is { } a)
        {
            var apfsVols = FdeStateParsers.ParseDiskutilApfs(a.StdOut);
            NoteIfDegraded(context, "diskutil apfs list", a, apfsVols.Count);
            foreach (var vol in apfsVols)
            {
                facts.Add(new Fact(Id, "FDE Volume State", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["os_provider"] = "FileVault (APFS)",
                        ["tool"] = "diskutil apfs list",
                        ["volume"] = vol.Name,
                        ["fde_active"] = vol.FileVault ? "true" : "false",
                    }));
            }
        }

        return facts;
    }

    // ---- Windows: manage-bde -status ---------------------------------------------------------

    private async Task<(List<Fact>, List<string>)> QueryBitLockerAsync(CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var volumes = new List<string>();

        var manageBde = ResolveManageBde(context);
        if (manageBde is null)
            return (facts, volumes);

        var result = await TryRunAsync(context, manageBde, new[] { "-status" }, "BitLocker State", ct);
        if (result is not { } r)
            return (facts, volumes);

        var parsed = FdeStateParsers.ParseManageBdeStatus(r.StdOut);
        NoteIfDegraded(context, "manage-bde -status", r, parsed.Count);
        foreach (var v in parsed)
        {
            facts.Add(new Fact(Id, "FDE Volume State", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_provider"] = "BitLocker",
                    ["tool"] = "manage-bde -status",
                    ["volume"] = v.Volume,
                    ["conversion_status"] = v.ConversionStatus,
                    ["protection_status"] = v.ProtectionStatus,
                    ["encryption_method"] = v.EncryptionMethod,
                    ["fde_active"] = v.Active ? "true" : "false",
                }));
            if (v.Active || (v.ConversionStatus?.Contains("Encrypt", StringComparison.OrdinalIgnoreCase) ?? false))
                volumes.Add(v.Volume);
        }

        return (facts, volumes);
    }

    // ---- Linux: lsblk -f + /etc/crypttab -----------------------------------------------------

    private async Task<List<Fact>> QueryLuksAsync(CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();

        var lsblkPath = ResolveLsblk(context);
        if (lsblkPath is not null)
        {
            // M4: raw NAME,FSTYPE pairs, no header — exact FSTYPE-field match, no label/UUID text
            // in the output for a hostile LABEL="crypto_LUKS" to spoof.
            var lsblk = await TryRunAsync(context, lsblkPath, new[] { "-rno", "NAME,FSTYPE" }, "LUKS State", ct);
            if (lsblk is { } lr)
            {
                var devices = FdeStateParsers.ParseLsblkF(lr.StdOut);
                NoteIfDegraded(context, "lsblk -rno NAME,FSTYPE", lr, devices.Count);
                foreach (var d in devices)
                {
                    facts.Add(new Fact(Id, "FDE Volume State", FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["os_provider"] = "LUKS/dm-crypt",
                            ["tool"] = "lsblk -rno NAME,FSTYPE",
                            ["volume"] = d.Device,
                            ["fstype"] = d.FsType,
                            ["fde_active"] = "true",
                        }));
                }
            }
        }

        // /etc/crypttab is a plain read-only config file — no spawn. Lists mapped crypto devices.
        foreach (var mapping in ReadCrypttab(context))
        {
            facts.Add(new Fact(Id, "FDE Volume State", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_provider"] = "LUKS (crypttab)",
                    ["tool"] = "/etc/crypttab",
                    ["volume"] = mapping,
                    ["fde_active"] = "true",
                }));
        }

        return facts;
    }

    private IEnumerable<string> ReadCrypttab(CollectionContext context)
    {
        const string path = "/etc/crypttab";
        List<string> names = new();
        try
        {
            if (!File.Exists(path))
                return names;
            foreach (var raw in ReadOnlyOpen.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                var name = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                if (name is not null)
                    names.Add(name);
            }
            context.Footprint.Record(FootprintKind.Other, Id,
                $"The Linux encrypted-disk list was read (read-only). /etc/crypttab names {names.Count} mapped crypto device(s).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        return names;
    }

    // ---- §9.3 BitLocker recovery-key read (opt-in, elevated) ---------------------------------

    private async Task<List<Fact>> ReadRecoveryKeysAsync(CollectionContext context, List<string> volumes, CancellationToken ct)
    {
        var facts = new List<Fact>();
        if (volumes.Count == 0)
            return facts;

        if (!Environment.IsPrivilegedProcess)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "BitLocker recovery keys were not read: Administrator rights are needed. --bitlocker-recovery-key was set but the process is not elevated — reading " +
                "protectors requires elevation; recovery-key stage skipped (no secret read).");
            return facts;
        }

        var manageBde = ResolveManageBde(context);
        if (manageBde is null)
            return facts;

        foreach (var vol in volumes.Distinct())
        {
            var result = await TryRunAsync(context, manageBde, new[] { "-protectors", "-get", vol }, "BitLocker Recovery Key", ct);
            if (result is not { } r)
                continue;
            var output = r.StdOut;

            var (keyId, recoveryPassword) = FdeStateParsers.ParseManageBdeProtectors(output);
            if (recoveryPassword is null)
            {
                facts.Add(new Fact(Id, "BitLocker Recovery Key", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["volume"] = vol,
                        ["recovery_password_present"] = "false",
                    }));
                continue;
            }

            // §6 Q2 (locked): store the recovery password VERBATIM (consistent with Gateway #4 L4
            // no-masking). Elevation + opt-in + disclosure are the guardrails, not masking. The
            // footprint log + report MUST disclose that a secret was read.
            context.Footprint.Record(FootprintKind.Other, Id,
                $"A BitLocker recovery password was read and stored in the report. Read for volume '{vol}' (key id '{keyId}') via " +
                "'manage-bde -protectors -get' — this is a real secret, stored verbatim in the artifacts/report " +
                "(opt-in + elevated). Disclosed here, never silent.");

            facts.Add(new Fact(Id, "BitLocker Recovery Key", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["volume"] = vol,
                    ["recovery_password_present"] = "true",
                    ["key_id"] = keyId,
                    ["recovery_password"] = recoveryPassword,
                    ["sensitive"] = "true",
                }));
        }

        return facts;
    }

    // ---- arg-array spawn with a clean skip when the tool is absent/unrunnable -----------------

    private readonly record struct CmdResult(string StdOut, int ExitCode, string StdErr);

    private async Task<CmdResult?> TryRunAsync(CollectionContext context, string fileName, string[] args, string subArtifact, CancellationToken ct)
    {
        try
        {
            var (exit, stdout, stderr) = await ProcessRunner.RunAsync(fileName, args, Id, subArtifact, context.Footprint, ct, CliTimeout);
            return new CmdResult(stdout, exit, stderr);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            // Tool missing (wrong-OS residue / not installed), timed out, or over-produced — skip
            // this surface cleanly, disclosed, never throw (§4).
            context.Footprint.Record(FootprintKind.Other, Id,
                $"An encryption check could not be run. '{EncryptionScan.Sanitize(fileName)} {string.Join(' ', args)}' could not be run ({ex.GetType().Name}) — surface skipped.");
            return null;
        }
    }

    // M3: a nonzero exit — or an exit-0 that parsed nothing yet wrote to stderr — must NOT read as
    // "no FDE". Unelevated `manage-bde -status`, for instance, exits nonzero; silently trusting its
    // (empty) parse would falsely report "no BitLocker". Disclose the degradation with the command,
    // exit code, and a sanitized/truncated stderr snippet so the analyst sees the surface failed.
    private void NoteIfDegraded(CollectionContext context, string command, CmdResult result, int parsedCount)
    {
        var stderr = EncryptionScan.Sanitize(result.StdErr).Trim();
        if (result.ExitCode == 0 && !(parsedCount == 0 && stderr.Length > 0))
            return;

        var snippet = stderr.Length > 200 ? stderr[..200] + "…" : stderr;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"An encryption check gave an incomplete result. '{command}' surface degraded (exit={result.ExitCode}, {parsedCount} volume(s) parsed" +
            (snippet.Length > 0 ? $", stderr='{snippet}'" : "") +
            ") — this is not proof of 'no FDE'; the query may have failed (e.g. unelevated). Treat detection as inconclusive for this surface.");
    }

    // H1: never spawn an UNQUALIFIED executable name — on Windows CreateProcess searches the app
    // dir + CWD + PATH, so a target-planted `manage-bde.exe`/`lsblk` could execute with our
    // (possibly elevated) token and forge FDE state. Only absolute, OS-canonical paths are trusted;
    // if the real tool isn't there, disclose the skip rather than falling back to a PATH lookup.
    private string? ResolveManageBde(CollectionContext context)
    {
        var path = System.IO.Path.Combine(Environment.SystemDirectory, "manage-bde.exe");
        if (File.Exists(path))
            return path;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"The BitLocker check was skipped: manage-bde.exe was not found in System32. Not found at the trusted System32 path '{EncryptionScan.Sanitize(path)}' — " +
            "BitLocker surface skipped (a path/CWD lookup is refused to prevent a target-planted binary executing).");
        return null;
    }

    private string? ResolveLsblk(CollectionContext context)
    {
        foreach (var p in new[] { "/usr/bin/lsblk", "/bin/lsblk" })
            if (File.Exists(p))
                return p;
        context.Footprint.Record(FootprintKind.Other, Id,
            "The Linux disk-encryption check with lsblk was skipped: lsblk was not found. It is not at /usr/bin/lsblk or /bin/lsblk (absolute paths only); /etc/crypttab still read.");
        return null;
    }
}
