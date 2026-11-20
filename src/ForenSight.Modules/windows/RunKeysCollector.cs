using ForenSight.Core;
using Registry;

using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Run/RunOnce persistence sub-collector for Gateway #15 phase-1a: reads the ON-DISK
/// <c>SOFTWARE</c> hive (HKLM Run/RunOnce) and every user's <c>NTUSER.DAT</c> hive (HKCU
/// Run/RunOnce) directly — NOT the live registry (that surface is already covered, differently,
/// by <c>WindowsLiveIocCollector.ScanRunKeys</c> via <c>Microsoft.Win32.Registry</c> for a RUNNING
/// system). This collector's value is reading the persistence entries straight off hive FILES, the
/// same posture as the rest of this suite: works dead-box, bypasses any lock, no live-registry
/// dependency.
/// </summary>
internal static class RunKeysCollector
{
    private const string Sub = "Run Keys";
    private const int MaxUserProfiles = 200; // defensive; targeted enumeration, not a full-disk crawl

    private static readonly string[] RunKeyPaths =
    {
        @"Microsoft\Windows\CurrentVersion\Run",
        @"Microsoft\Windows\CurrentVersion\RunOnce",
    };

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        // HKLM — SOFTWARE hive.
        var softwarePath = Path.Combine(windowsDir, "System32", "config", "SOFTWARE");
        var softwareHive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, softwarePath, Sub);
        if (softwareHive is not null)
        {
            foreach (var runPath in RunKeyPaths)
                ScanRunKey(moduleId, softwareHive, "HKLM", runPath, facts);
        }

        // HKCU — every user profile's NTUSER.DAT. Enumerate the Users root (derived from the
        // CURRENT user's profile path, never a hardcoded "C:\Users") — targeted, single-level
        // enumeration, exactly the "Directory.EnumerateFiles on high-value paths, never a
        // sequential full-disk crawl" discipline this suite follows everywhere else.
        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        if (usersRoot is null || !Directory.Exists(usersRoot))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the Users folder was not found, so no user's NTUSER.DAT was read. Per-user scan skipped.");
            return facts;
        }

        // S1 hardening: this Users-root enumeration is derived from the HOST's own current-user
        // profile path, not context.TargetPath — see WindowsHiveAccess.DiscloseHostRootedEnumeration's
        // doc for why (no raw target-volume directory-listing capability exists yet). No-op on a live
        // boot-volume scan.
        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, Sub, usersRoot);

        IReadOnlyList<string> userDirs;
        try
        {
            userDirs = Directory.EnumerateDirectories(usersRoot).Take(MaxUserProfiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: the Users folder could not be listed, so no user's NTUSER.DAT was read. Listing '{usersRoot}' failed ({ex.GetType().Name}).");
            return facts;
        }

        foreach (var userDir in userDirs)
        {
            ct.ThrowIfCancellationRequested();
            var ntUserPath = Path.Combine(userDir, "NTUSER.DAT");
            var userName = Path.GetFileName(userDir);

            // Not every directory under Users has an NTUSER.DAT (Public, Default profiles that
            // never logged on, etc.) — a missing/unreadable file here is normal, not an error, so
            // it is isolated per-user rather than escalated.
            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, ntUserPath);
            if (bytes is null)
                continue;

            RegistryHive userHive;
            try
            {
                userHive = new RegistryHive(bytes, ntUserPath);
                if (!userHive.ParseHive())
                    continue;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Isolate ONE corrupt NTUSER.DAT from the rest of the users (§4.3) — a hostile or
                // damaged profile hive must not stop the whole Run-keys tier.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: the NTUSER.DAT of '{userName}' could not be read and was skipped. It failed to parse ({ex.GetType().Name}); " +
                    "other users' hives unaffected.");
                continue;
            }

            // NTUSER.DAT's root is the USER key, so its Run paths sit one level deeper than the
            // SOFTWARE hive's — "Software\Microsoft\Windows\CurrentVersion\Run", not
            // "Microsoft\...". Reusing the HKLM spelling here made GetKey miss every time and
            // ScanRunKey return silently, so HKCU autostarts were never reported at all: on the VM
            // the two real HKCU entries (OneDrive, MicrosoftEdgeAutoLaunch) were invisible while the
            // two HKLM ones came through, which reads as "this user has no autostarts".
            foreach (var runPath in RunKeyPaths)
                ScanRunKey(moduleId, userHive, $"HKCU ({userName})", @"Software\" + runPath, facts);
        }

        return facts;
    }

    private static void ScanRunKey(string moduleId, RegistryHive hive, string hiveLabel, string keyPath, List<Fact> facts)
    {
        var key = hive.GetKey(keyPath);
        if (key is null)
            return; // no Run entries under this key is normal, not an error

        foreach (var value in key.Values)
        {
            var exePath = AuthenticodeVerifier.ExtractExecutablePath(value.ValueData);
            var signature = AuthenticodeVerifier.Verify(exePath);
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["hive"] = hiveLabel,
                    ["key"] = keyPath,
                    ["name"] = value.ValueName,
                    ["command"] = value.ValueData,
                    // The binary this autostart actually runs, and whether Windows trusts it. An
                    // UNSIGNED executable on a Run key is the finding this signal exists to surface;
                    // a stock Windows binary comes back trusted THROUGH A CATALOG, which is why the
                    // OS trust provider is asked rather than the PE's embedded certificate.
                    ["executable"] = exePath,
                    ["signature_status"] = signature.Status.ToString(),
                    ["signature_signer"] = signature.Signer,
                    ["signature_detail"] = signature.Detail,
                    // Decoded risk indicator (§4B): a VALID signature is not the whole answer — a genuine signed
                    // Microsoft binary copied into a user-writable path keeps its signature and is exactly what
                    // masquerading looks like. Stated as a fact; scoring stays with the analyzers.
                    ["risk_indicator"] = AuthenticodeVerifier.RiskIndicator(exePath, signature.Status),
                    ["key_last_write_utc"] = key.LastWriteTime?.UtcDateTime.ToString("o"),
                }));
        }
    }
}
