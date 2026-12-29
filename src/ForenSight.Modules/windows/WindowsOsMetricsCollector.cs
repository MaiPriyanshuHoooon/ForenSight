using System.Runtime.Versioning;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Registry;
using Registry.Abstractions;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows sub-collector for the OS Artifacts / Operating System Metrics module (Gateway #1,
/// docs/decisions/os-artifacts-metrics.md §4 Option C + §5): persistent host state is read from the
/// on-disk SOFTWARE/SYSTEM/NTUSER.DAT hives through <see cref="WindowsHiveAccess"/> (raw-volume
/// first, disclosed standard-API fallback — no live registry, no VSS, no atime touch), and the ONE
/// artifact with no on-disk source (cleartext saved Wi-Fi keys, DPAPI-sealed) goes through an
/// elevation-gated `netsh` argument-array spawn.
///
/// <c>Win32_Product</c> is NEVER used (§4 Option A landmine: it triggers an MSI reconfiguration —
/// a write on the seized machine). Installed applications come from the Uninstall hive keys.
///
/// Deliberately NOT collected here, because another module already collects them and a second copy
/// would double-count in the report: scheduled tasks
/// (windows.artifacts); live network connections, ARP, external IP, services, firewall, visible
/// Wi-Fi (crossplatform.liveioc). <see cref="DiscloseDelegatedSubArtifacts"/> says so in the
/// footprint log so an empty row here is never read as a finding about the target.
///
/// Class-level <c>[SupportedOSPlatform("windows")]</c> for the same reason
/// <see cref="WindowsLiveIocCollector"/> carries it: the Hardware Footprint sub-artifact opens the
/// LIVE registry (<c>Microsoft.Win32.Registry</c>), and the platform-compat analyzer does not follow
/// an <c>OperatingSystem.IsWindows()</c> guard into the lambdas these sub-artifacts are wrapped in.
/// The pure parsers live in <see cref="WindowsOsMetricsParsers"/>, un-attributed, so they stay
/// directly unit-testable on the macOS dev host.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsOsMetricsCollector
{
    private static readonly TimeSpan NetshTimeout = TimeSpan.FromSeconds(30);
    private const int MaxUserProfiles = 200;      // targeted enumeration, never a full-disk crawl
    private const int MaxUninstallKeys = 10_000;  // defensive; a real Uninstall tree is hundreds

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Windows-only code path off-host, never throws.
        if (context.HostOs != HostOs.Windows || !OperatingSystem.IsWindows())
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // Elevation gates the raw-volume route, the SAM/other-user hives and the cleartext Wi-Fi
        // keys — record the privilege once, up front, whether or not any of them is reached.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"The scan started {(Environment.IsPrivilegedProcess ? "with" : "without")} Administrator rights. Process privilege at scan start = {(Environment.IsPrivilegedProcess ? "elevated (Administrator)" : "unprivileged")}.");

        using var raw = WindowsRawVolumeReader.TryOpen(moduleId, context);
        var configDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config");
        var software = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, Path.Combine(configDir, "SOFTWARE"), "OS Artifacts");
        var system = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, Path.Combine(configDir, "SYSTEM"), "OS Artifacts");
        var controlSet = system is null ? null : WindowsHiveAccess.ResolveCurrentControlSet(system, moduleId, context);

        if (software is null)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "The SOFTWARE registry file could not be read (see the entry above). Installed " +
                "applications, user accounts, last-logged-on user, OS install info and saved networks are " +
                "all unavailable this run. Empty is a read failure here, not a finding about the target. " +
                "The usual cause on a live Windows host is running unprivileged: Windows holds SOFTWARE and " +
                "SYSTEM exclusively open, so the only way in is the raw-volume route, and that needs " +
                "Administrator. Re-run elevated.");

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Installed Applications",
            () => Task.FromResult(CollectInstalledApplications(moduleId, context, raw, software, ct)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "User Accounts",
            () => Task.FromResult(CollectUserAccounts(moduleId, context, software, ct)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Recently Logged-On Users",
            () => Task.FromResult(CollectLastLoggedOnUser(moduleId, context, software)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "OS Install Info",
            () => Task.FromResult(CollectOsInstallInfo(moduleId, context, raw, software, system, controlSet)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Hardware Footprint",
            () => Task.FromResult(CollectHardwareFootprint(moduleId, context, software, system, controlSet)), ct);
        // Same module on every OS (macOS/Linux emit this sub-artifact here too); SYSTEM/SOFTWARE/NTUSER hit the shared parse cache.
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "USB Device History",
            () => Task.FromResult(UsbRegistryCollector.Collect(moduleId, context, raw, ct)), ct);
        if (system is not null && controlSet is not null)
            await SubArtifactRunner.RunAsync(moduleId, context, facts, BluetoothDevices.Sub, () =>
            {
                var devices = BluetoothDevices.FromWindowsHive(moduleId, system, controlSet);
                BluetoothDevices.Disclose(moduleId, context, devices.Count);
                return Task.FromResult(devices);
            }, ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Mapped Network Drives",
            () => Task.FromResult(CollectMappedDrives(moduleId, context, raw, ct)), ct);
        // Passwords are gathered first so they can be stamped onto the network rows as a COLUMN —
        // one Wi-Fi table per OS, matching macOS/Linux, instead of a second table to join by hand.
        var wifiKeys = await CollectWifiPasswordsAsync(moduleId, context, ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Saved Wi-Fi Networks",
            () => Task.FromResult(CollectSavedNetworks(moduleId, context, software, system, controlSet, wifiKeys)), ct);

        DiscloseDelegatedSubArtifacts(moduleId, context);
        return facts;
    }

    // ---- Installed applications (Uninstall keys — never Win32_Product) -----------------------
    private static IReadOnlyList<Fact> CollectInstalledApplications(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, RegistryHive? software, CancellationToken ct)
    {
        var facts = new List<Fact>();
        if (software is null)
            return facts;

        var noDisplayName = 0;
        var osComponents = 0;
        ScanUninstallTree(moduleId, software, @"Microsoft\Windows\CurrentVersion\Uninstall", "HKLM (64-bit)", facts, ref noDisplayName, ref osComponents, ct);
        ScanUninstallTree(moduleId, software, @"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM (32-bit)", facts, ref noDisplayName, ref osComponents, ct);

        foreach (var (userName, userHive) in EnumerateUserHives(moduleId, context, raw, "Installed Applications", ct))
            ScanUninstallTree(moduleId, userHive, @"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                $"HKCU ({userName})", facts, ref noDisplayName, ref osComponents, ct);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed programs were listed from the Uninstall registry keys. Read from the Uninstall keys (HKLM 64-bit + WOW6432Node " +
            $"32-bit + each user's NTUSER.DAT), never from WMI Win32_Product — that class triggers an MSI " +
            $"reconfiguration, i.e. a write on the seized machine. {noDisplayName} Uninstall key(s) carrying " +
            "no DisplayName were skipped: those are overwhelmingly OS patches/components, not user-installed " +
            "applications. Machine-wide entries are visible even for apps installed by a user who has never " +
            "logged on during this scan; per-user entries depend on that user's NTUSER.DAT being readable.");
        return facts;
    }

    private static readonly HashSet<string> UpdateReleaseTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Security Update", "Update", "Hotfix", "ServicePack", "Update Rollup",
    };

    private static void ScanUninstallTree(
        string moduleId, RegistryHive hive, string keyPath, string hiveLabel, List<Fact> facts,
        ref int noDisplayName, ref int osComponents, CancellationToken ct)
    {
        var root = hive.GetKey(keyPath);
        if (root is null)
            return; // absent on a 32-bit-only install (WOW6432Node) or a never-logged-on profile — normal

        var count = 0;
        foreach (var app in root.SubKeys)
        {
            ct.ThrowIfCancellationRequested();
            if (++count > MaxUninstallKeys)
                break;

            var displayName = Val(app, "DisplayName");
            if (string.IsNullOrWhiteSpace(displayName))
            {
                noDisplayName++;
                continue;
            }

            // Same reporting filter macOS applies to /System and /Library bundles: an Uninstall key
            // flagged SystemComponent, or typed as an update/hotfix, or owned by a parent product, is
            // OS/vendor plumbing — a redistributable runtime or a patch, not software somebody chose
            // to install. Counted and disclosed, never silently dropped.
            var releaseType = Val(app, "ReleaseType");
            if (Val(app, "SystemComponent") is "1"
                || !string.IsNullOrWhiteSpace(Val(app, "ParentKeyName"))
                || (releaseType is not null && UpdateReleaseTypes.Contains(releaseType.Trim())))
            {
                osComponents++;
                continue;
            }

            facts.Add(new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["name"] = Clean(displayName),
                    ["version"] = Clean(Val(app, "DisplayVersion")),
                    ["publisher"] = Clean(Val(app, "Publisher")),
                    ["install_date"] = Clean(Val(app, "InstallDate")), // vendor-written YYYYMMDD, often absent
                    ["install_location"] = Clean(Val(app, "InstallLocation")),
                    ["uninstall_string"] = Clean(Val(app, "UninstallString")),
                    ["registry_key"] = app.KeyName,
                    ["hive"] = hiveLabel,
                    ["key_last_write_utc"] = app.LastWriteTime?.UtcDateTime.ToString("o"),
                }));
        }
    }

    // ---- User accounts (ProfileList — the on-disk profile record) ----------------------------
    private static IReadOnlyList<Fact> CollectUserAccounts(
        string moduleId, CollectionContext context, RegistryHive? software, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var profileList = software?.GetKey(@"Microsoft\Windows NT\CurrentVersion\ProfileList");
        if (profileList is null)
            return facts;

        foreach (var profile in profileList.SubKeys)
        {
            ct.ThrowIfCancellationRequested();
            var sid = profile.KeyName;
            var profilePath = Val(profile, "ProfileImagePath");

            facts.Add(new Fact(moduleId, "User Accounts", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["username"] = Clean(profilePath is null ? null : Path.GetFileName(profilePath.TrimEnd('\\'))),
                    ["sid"] = Clean(sid),
                    ["profile_path"] = Clean(profilePath),
                    ["account_type"] = WellKnownSid(sid),
                    // NTUSER.DAT is written at logoff, so its mtime is the best on-disk proxy for
                    // "when this profile was last used". A metadata-only stat: it never opens the
                    // hive, so it cannot bump atime and works on a hive the OS holds locked.
                    ["profile_hive_last_write_utc"] = profilePath is null ? null : NtUserLastWriteUtc(profilePath),
                    ["profile_key_last_write_utc"] = profile.LastWriteTime?.UtcDateTime.ToString("o"),
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "User accounts were listed from the ProfileList key of the SOFTWARE registry file. Accounts without a profile are not listed. " +
            "'profile_hive_last_write_utc' is the NTUSER.DAT modification time, not a logon record.");
        return facts;
    }

    // ---- Last logged-on user (LogonUI) --------------------------------------------------------
    private static IReadOnlyList<Fact> CollectLastLoggedOnUser(string moduleId, CollectionContext context, RegistryHive? software)
    {
        var logonUi = software?.GetKey(@"Microsoft\Windows\CurrentVersion\Authentication\LogonUI");
        if (logonUi is null)
            return Array.Empty<Fact>();

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Only the most recent sign-in was recorded (Recently Logged-On Users). The LogonUI key records only the single most recent interactive " +
            "logon, not a session history — a full logon history needs the Security event log (EVTX), which " +
            "this module does not parse. Per-profile last-use proxies are on the User Accounts artifacts.");

        return new List<Fact>
        {
            new(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["user"] = Clean(Val(logonUi, "LastLoggedOnSAMUser") ?? Val(logonUi, "LastLoggedOnUser")),
                    ["display_name"] = Clean(Val(logonUi, "LastLoggedOnDisplayName")),
                    ["sid"] = Clean(Val(logonUi, "LastLoggedOnUserSID")),
                    ["logon_provider"] = Clean(Val(logonUi, "LastLoggedOnProvider")),
                    ["source"] = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI",
                    ["key_last_write_utc"] = logonUi.LastWriteTime?.UtcDateTime.ToString("o"),
                }),
        };
    }

    // ---- OS install info (owner, install date, build, time zone) ------------------------------
    private static IReadOnlyList<Fact> CollectOsInstallInfo(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, RegistryHive? software, RegistryHive? system, string? controlSet)
    {
        var cv = software?.GetKey(@"Microsoft\Windows NT\CurrentVersion");
        var tz = controlSet is null ? null : system?.GetKey($@"{controlSet}\Control\TimeZoneInformation");
        var computerName = controlSet is null ? null : system?.GetKey($@"{controlSet}\Control\ComputerName\ComputerName");
        if (cv is null && tz is null && computerName is null)
            return Array.Empty<Fact>();

        var build = cv is null ? null : Val(cv, "CurrentBuild") ?? Val(cv, "CurrentBuildNumber");
        var productName = cv is null ? null : Val(cv, "ProductName");
        var ubr = cv is null ? null : Val(cv, "UBR");
        var bias = WindowsOsMetricsParsers.DecodeTimeZoneBias(tz is null ? null : Val(tz, "Bias"));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Windows install details were read from the registry. Read from the SOFTWARE hive's CurrentVersion key and the SYSTEM hive's " +
            "TimeZoneInformation/ComputerName keys. 'install_date_utc' is the CurrentVersion InstallDate " +
            "value (Unix epoch) — Windows rewrites it on a major feature upgrade, so it dates the current " +
            "build's install, not necessarily the machine's first install.");

        var installed = cv is null ? null : WindowsOsMetricsParsers.UnixSecondsToUtc(Val(cv, "InstallDate"));
        var formatted = SystemVolumeFormatted(moduleId, context, raw);
        return new List<Fact>
        {
            new(moduleId, "OS Install Info", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_version"] = Clean(productName),
                    // ProductName still literally reads "Windows 10 ..." on Windows 11 — every build
                    // >= 22000 is Windows 11. Report the raw value AND the correction, never silently
                    // rewrite what the registry actually says.
                    ["os_version_note"] = int.TryParse(build, out var b) && b >= 22000 && productName?.Contains("Windows 10", StringComparison.OrdinalIgnoreCase) == true
                        ? $"Registry ProductName reads '{productName}'; build {build} is Windows 11."
                        : null,
                    ["display_version"] = Clean(cv is null ? null : Val(cv, "DisplayVersion") ?? Val(cv, "ReleaseId")),
                    ["build"] = Clean(ubr is null ? build : $"{build}.{ubr}"),
                    ["edition"] = Clean(cv is null ? null : Val(cv, "EditionID")),
                    ["installation_type"] = Clean(cv is null ? null : Val(cv, "InstallationType")),
                    ["computer_name"] = Clean(computerName is null ? null : Val(computerName, "ComputerName")),
                    ["owner_user_name"] = Clean(cv is null ? null : Val(cv, "RegisteredOwner")),
                    ["registered_organization"] = Clean(cv is null ? null : Val(cv, "RegisteredOrganization")),
                    ["install_date_utc"] = installed,
                    ["install_date_source"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate",
                    ["system_volume_formatted_utc"] = formatted,
                    ["system_volume_formatted_note"] = WindowsOsMetricsParsers.FormatDateNote(formatted, installed),
                    ["time_zone"] = Clean(tz is null ? null : Val(tz, "TimeZoneKeyName")),
                    // Bias is a SIGNED minute count in a REG_DWORD; read unsigned it renders India's
                    // -330 as 4294966966, which is what the first real Windows run reported.
                    ["time_zone_bias_minutes"] = bias.BiasMinutes,
                    ["time_zone_utc_offset"] = bias.UtcOffset,
                }),
        };
    }

    /// <summary>The $MFT is created when the volume is formatted and a Windows upgrade does not recreate it.</summary>
    private static string? SystemVolumeFormatted(string moduleId, CollectionContext context, WindowsRawVolumeReader? raw)
    {
        var windowsRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (raw is null || !string.Equals(windowsRoot, Path.GetPathRoot(Path.GetFullPath(context.TargetPath)), StringComparison.OrdinalIgnoreCase))
            return null; // the raw handle is on the target volume; its date says nothing about another drive
        try
        {
            using var mft = raw.OpenMftStream();
            var record = new byte[1024];
            if (mft is null || mft.ReadAtLeast(record, record.Length, throwOnEndOfStream: false) < record.Length)
                return null;
            var at = WindowsOsMetricsParsers.MftCreatedUtc(record);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: 'system_volume_formatted_utc' is the creation time of the $MFT, written when the Windows volume was formatted. " +
                "A disk restored from an image keeps the date of the original volume.");
            return at;
        }
        catch (IOException) { return null; }
    }

    // ---- Hardware footprint / machine identity ------------------------------------------------
    private static IReadOnlyList<Fact> CollectHardwareFootprint(
        string moduleId, CollectionContext context, RegistryHive? software, RegistryHive? system, string? controlSet)
    {
        // The firmware/SMBIOS values under Control\SystemInformation are published by the kernel at
        // BOOT and are NOT flushed to the on-disk SYSTEM hive — the first real Windows run read the
        // hive copy and got a row of blanks while `reg query` on the same host showed "VMware, Inc.",
        // "VMware20,1" and a BIOS version. That is exactly the broken-vs-legitimately-empty trap, so
        // this sub-artifact reads the LIVE registry, which is what Gateway #1 §4 Option C routes
        // volatile hardware/UUID state to anyway. Read-only key opens: no WMI, no provider host, no
        // Win32_Product, nothing written.
        var live = ReadLiveSystemInformation();
        var hiveInfo = controlSet is null ? null : system?.GetKey($@"{controlSet}\Control\SystemInformation");
        var crypto = software?.GetKey(@"Microsoft\Cryptography");
        if (live is null && hiveInfo is null && crypto is null)
            return Array.Empty<Fact>();

        // Live first, on-disk hive as the fallback — so a dead-box/hive-only run still reports
        // whatever the hive did retain instead of nothing.
        string? Hw(string name) => live?.GetValueOrDefault(name) ?? (hiveInfo is null ? null : Val(hiveInfo, name));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            live is not null
                ? @"Hardware details were read from the running computer's registry. Firmware/SMBIOS values read from the LIVE registry key HKLM\SYSTEM\" +
                  @"CurrentControlSet\Control\SystemInformation (read-only open, no WMI provider host spawned, " +
                  "Win32_Product never touched). The live route is used since the kernel publishes these at " +
                  "boot and does not flush them to the on-disk SYSTEM hive — reading the hive copy returns " +
                  "blanks on a machine that plainly has a BIOS."
                : @"Hardware Footprint: the live registry key HKLM\SYSTEM\CurrentControlSet\Control\" +
                  "SystemInformation could not be opened, so these values fall back to the on-disk SYSTEM " +
                  "hive, which typically does not carry them — blank firmware fields here mean 'not " +
                  "retrievable this run', not 'this machine reports no BIOS'.");

        return new List<Fact>
        {
            new(moduleId, "Hardware Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["machine_guid"] = Clean(crypto is null ? null : Val(crypto, "MachineGuid")),
                    ["system_manufacturer"] = Clean(Hw("SystemManufacturer")),
                    ["model_name"] = Clean(Hw("SystemProductName")),
                    // Cross-OS Hardware Footprint schema: macOS and Linux already fill these two.
                    ["cpu_type"] = Clean(ReadProcessorName()),
                    ["physical_memory"] = HardwareText.DescribeMemory(RamCapacityCheck.ProbePhysicalRam().Bytes),
                    ["system_family"] = Clean(Hw("SystemFamily")),
                    ["system_sku"] = Clean(Hw("SystemSKU")),
                    ["bios_vendor"] = Clean(Hw("BIOSVendor")),
                    ["bios_version"] = Clean(Hw("BIOSVersion")),
                    ["bios_release_date"] = Clean(Hw("BIOSReleaseDate")),
                    ["computer_hardware_id"] = Clean(Hw("ComputerHardwareId")),
                    ["source"] = live is not null
                        ? @"live HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation (read-only)"
                        : @"on-disk SYSTEM hive (live key unavailable)",
                    ["ceiling"] = "The SMBIOS system UUID and chassis serial are not read; MachineGuid identifies the Windows install, not the hardware.",
                }),
        };
    }

    // ---- Mapped network drives (persistent HKCU\Network mappings) -----------------------------
    private static IReadOnlyList<Fact> CollectMappedDrives(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        var facts = new List<Fact>();
        foreach (var (userName, userHive) in EnumerateUserHives(moduleId, context, raw, "Mapped Network Drives", ct))
        {
            var network = userHive.GetKey("Network");
            if (network is null)
                continue;

            foreach (var drive in network.SubKeys)
                facts.Add(new Fact(moduleId, "Mapped Network Drives", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["user"] = Clean(userName),
                        ["drive_letter"] = Clean(drive.KeyName),
                        ["remote_path"] = Clean(Val(drive, "RemotePath")),
                        ["connect_as_user"] = Clean(Val(drive, "UserName")),
                        ["provider_name"] = Clean(Val(drive, "ProviderName")),
                        ["key_last_write_utc"] = drive.LastWriteTime?.UtcDateTime.ToString("o"),
                    }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Mapped network drives were read from each user's NTUSER.DAT. The 'Network' key lists the " +
            "persistent (reconnect-at-logon) mappings recorded on disk. A drive mapped for the current " +
            "session only, or a UNC path used without mapping a letter, leaves no entry here and is not " +
            "reported. Currently-mounted network sessions are live state, not an on-disk artifact.");
        return facts;
    }

    // ---- Saved networks (NetworkList profiles — Wi-Fi and wired) ------------------------------
    private static IReadOnlyList<Fact> CollectSavedNetworks(
        string moduleId, CollectionContext context, RegistryHive? software, RegistryHive? system,
        string? controlSet, IReadOnlyDictionary<string, string> wifiKeys)
    {
        var profiles = software?.GetKey(@"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles");
        if (profiles is null)
            return Array.Empty<Fact>();

        // The machine's OWN bias, so the derived UTC columns are computed against the target's clock
        // rather than the examining workstation's.
        var tz = system is null || controlSet is null ? null : system.GetKey($@"{controlSet}\Control\TimeZoneInformation");
        var (biasMinutes, _) = WindowsOsMetricsParsers.DecodeTimeZoneBias(tz is null ? null : Val(tz, "Bias"));

        var facts = new List<Fact>();
        foreach (var profile in profiles.SubKeys)
        {
            var ssid = Clean(Val(profile, "ProfileName"));
            facts.Add(new Fact(moduleId, "Saved Wi-Fi Networks", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ssid"] = ssid,
                    ["password"] = ssid is null ? null : wifiKeys.GetValueOrDefault(ssid),
                    ["description"] = Clean(Val(profile, "Description")),
                    ["network_type"] = WindowsOsMetricsParsers.DecodeNameType(Val(profile, "NameType")),
                    // Normalized cross-OS Wi-Fi timestamps (one schema on Windows/macOS/Linux).
                    // first_seen_utc = when THIS device first recorded the network. On Windows that is
                    // DateCreated, which is a genuine first connection; macOS fills the same column
                    // from its record-creation time (AddedAt). Same column, no nulls on either OS.
                    ["first_seen_utc"] = WindowsOsMetricsParsers.SystemTimeToUtc(RawVal(profile, "DateCreated"), biasMinutes),
                    ["last_connected_utc"] = WindowsOsMetricsParsers.SystemTimeToUtc(RawVal(profile, "DateLastConnected"), biasMinutes),
                    ["first_seen_local"] = WindowsOsMetricsParsers.SystemTimeToLocalString(RawVal(profile, "DateCreated")),
                    ["last_connected_local"] = WindowsOsMetricsParsers.SystemTimeToLocalString(RawVal(profile, "DateLastConnected")),
                    ["profile_guid"] = Clean(profile.KeyName),
                    ["source"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles",
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Saved Wi-Fi networks were read from the SOFTWARE registry file. The NetworkList profile keys are the OS's list of networks this machine " +
            "has connected to, wired as well as wireless (see 'network_type') — read straight off the " +
            "SOFTWARE hive, no scan requested and no radio touched. Windows records DateCreated/" +
            "DateLastConnected as SYSTEMTIME in the machine's local time. Both spellings are reported: " +
            "'*_local' is exactly as recorded and remains the authoritative reading, and '*_utc' is that " +
            "same value converted using the machine's own time-zone bias" +
            (biasMinutes is null
                ? " — except the bias could not be read on this host, so the UTC columns are empty and only the local ones are present."
                : $" of {biasMinutes} minute(s), so the report can sort these rows against other artifacts and " +
                  "re-render them in the examiner's zone. That conversion uses the current bias: an event " +
                  "recorded under the opposite DST state converts one hour out, and a machine whose time zone " +
                  "changed after the event converts by the wrong offset entirely. Where the two disagree, the " +
                  "local column is the record."));
        return facts;
    }

    // ---- Saved Wi-Fi passwords (the one elevation-gated, non-on-disk secret) -------------------
    /// <summary>SSID -> cleartext key, for stamping onto the Saved Wi-Fi Networks rows. Returns facts
    /// no longer: the password is a COLUMN on the network it belongs to, not a second table.</summary>
    private static async Task<IReadOnlyDictionary<string, string>> CollectWifiPasswordsAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var keys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // Locked decision #3 / §3: privilege used is ALWAYS recorded, whether or not the privileged
        // read is then attempted.
        var elevated = Environment.IsPrivilegedProcess;
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Wi-Fi passwords were attempted {(elevated ? "with" : "without")} Administrator rights. Privilege at time of attempt = {(elevated ? "elevated (Administrator)" : "unprivileged")}.");
        if (!elevated)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Wi-Fi passwords were not read (Administrator rights are needed). The cleartext key is DPAPI-sealed and only 'netsh wlan show " +
                "profile ... key=clear' running as Administrator can unseal it. Not attempted, so the absence " +
                "of this artifact type says nothing about whether saved keys exist.");
            return keys;
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            "Saved Wi-Fi passwords are read in clear text on every elevated scan. 'netsh wlan show profile ... key=clear' runs as Administrator and the DPAPI-sealed key is unsealed by Windows (as SYSTEM) and returned to this scan.");
        var netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        if (!File.Exists(netsh))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Wi-Fi passwords were not read: netsh.exe was not found in the Windows System32 folder. No other folder was searched.");
            return keys;
        }

        var (listExit, listOut, _) = await ProcessRunner.RunAsync(
            netsh, new[] { "wlan", "show", "profiles" }, moduleId, "Saved Wi-Fi Passwords", context.Footprint, ct, NetshTimeout);
        if (listExit != 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Saved Wi-Fi profiles could not be listed. 'netsh wlan show profiles' exited {listExit} (no Wi-Fi adapter, adapter " +
                "disabled, or the WLAN AutoConfig service isn't running) — surface degraded/unknown, not a " +
                "finding of 'no saved networks'.");
            return keys;
        }

        var profileNames = WindowsOsMetricsParsers.ParseProfileNames(listOut);
        if (profileNames.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "No saved Wi-Fi profile names could be read. 'netsh wlan show profiles' succeeded but zero profile names parsed. The " +
                "parser matches the english label 'All User Profile', so a localized Windows install produces " +
                "exactly this outcome even when profiles exist. Degraded/unknown, not evidence of absence.");
            return keys;
        }

        // Every profile is read (no count cap), but all the key reads together share one time budget so a machine with thousands of profiles cannot stall the scan.
        var budget = System.Diagnostics.Stopwatch.StartNew();
        var attempted = 0;
        foreach (var name in profileNames)
        {
            ct.ThrowIfCancellationRequested();
            if (budget.Elapsed > KeyReadBudget)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Saved Wi-Fi passwords: keys read for {attempted:N0} of {profileNames.Count:N0} profiles; the rest were not read because the {KeyReadBudget.TotalMinutes:N0}-minute time budget ran out.");
                break;
            }
            attempted++;
            var (keyExit, keyOut, _) = await ProcessRunner.RunAsync(
                netsh, new[] { "wlan", "show", "profile", $"name={name}", "key=clear" },
                moduleId, "Saved Wi-Fi Passwords", context.Footprint, ct, NetshTimeout);

            var keyContent = keyExit == 0 ? WindowsOsMetricsParsers.ParseLabelled(keyOut, "Key Content") : null;
            if (keyContent is null)
            {
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"No Wi-Fi password was returned for profile '{Clean(name)}'. Possible reasons: (open network, " +
                    "enterprise/802.1X profile, or a localized 'Key Content' label).");
                continue;
            }

            var cleanName = Clean(name);
            if (cleanName is not null && Clean(keyContent) is { } cleanKey)
                keys[cleanName] = cleanKey;
        }

        return keys;
    }

    private static readonly TimeSpan KeyReadBudget = TimeSpan.FromMinutes(3);

    // ---- Shared helpers -----------------------------------------------------------------------

    /// <summary>
    /// Opens every user profile's NTUSER.DAT once per calling sub-artifact, isolating a corrupt or
    /// unreadable profile hive to that ONE user. The Users root is derived from this process's own
    /// profile path (never a hardcoded C:\Users) and is host-rooted, so the same S1 disclosure the
    /// other per-user hive collectors make applies here too.
    /// </summary>
    internal static IEnumerable<(string UserName, RegistryHive Hive)> EnumerateUserHives(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, string sub, CancellationToken ct)
    {
        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        if (usersRoot is null || !Directory.Exists(usersRoot))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: the Users folder was not found, so no user's NTUSER.DAT was read. Per-user scan skipped.");
            yield break;
        }

        WindowsHiveAccess.DiscloseHostRootedEnumeration(moduleId, context, sub, usersRoot);

        List<string> userDirs;
        try
        {
            userDirs = Directory.EnumerateDirectories(usersRoot).Take(MaxUserProfiles).ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{sub}: the Users folder could not be listed, so no user's NTUSER.DAT was read. Listing '{usersRoot}' failed ({ex.GetType().Name}).");
            yield break;
        }

        foreach (var userDir in userDirs)
        {
            ct.ThrowIfCancellationRequested();
            var ntUserPath = Path.Combine(userDir, "NTUSER.DAT");
            var userName = Path.GetFileName(userDir);

            // Absent NTUSER.DAT (Public/Default profiles that never logged on) is normal, not an error.
            var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, ntUserPath);
            if (bytes is null)
                continue;

            RegistryHive hive;
            try
            {
                hive = new RegistryHive(bytes, ntUserPath);
                if (!hive.ParseHive())
                    continue;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{sub}: the NTUSER.DAT of '{userName}' could not be read and was skipped. It failed to parse ({ex.GetType().Name}); " +
                    "other users' hives unaffected.");
                continue;
            }

            yield return (userName, hive);
        }
    }

    /// <summary>Names the sub-artifacts in this module's §7 scope that are collected by a DIFFERENT
    /// module on Windows, so an investigator never reads their absence here as absence on the host.</summary>
    private static void DiscloseDelegatedSubArtifacts(string moduleId, CollectionContext context) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Some artifact types are reported by other modules, not OS Artifacts. They are not collected " +
            "here since another module already collects them, and a second copy would double-count in the " +
            "report — scheduled tasks come from 'Windows Artifacts' " +
            "(Task-Scheduler-store reads; USB Device History, which absorbed Mounted Devices, is collected here on every OS); active network connections, services, external IP, firewall " +
            "and visible Wi-Fi come from 'Live System Artifacts & IoC Radar'. Their absence from this section " +
            "is a routing decision, not a finding about the target.");

    /// <summary>Read-only open of the live Control\SystemInformation key. Returns null (never
    /// throws) if the key is missing or unreadable, so the caller falls back to the hive copy and
    /// discloses which route produced the values.</summary>
    /// <summary>CPU model name from the live HARDWARE hive, which the kernel populates at boot.
    /// Read-only registry open — deliberately NOT WMI Win32_Processor, which spawns a provider host.</summary>
    private static string? ReadProcessorName()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"HARDWARE\DESCRIPTION\System\CentralProcessor\0", writable: false);
            return key?.GetValue("ProcessorNameString") as string;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    private static Dictionary<string, string>? ReadLiveSystemInformation()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\SystemInformation", writable: false);
            if (key is null)
                return null;

            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in key.GetValueNames())
                if (key.GetValue(name) is string s && s.Length > 0)
                    values[name] = s;
            return values.Count == 0 ? null : values;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    private static string? Val(RegistryKey key, string name) => key.Values
        .FirstOrDefault(v => v.ValueName.Equals(name, StringComparison.OrdinalIgnoreCase))?.ValueData;

    private static byte[]? RawVal(RegistryKey key, string name) => key.Values
        .FirstOrDefault(v => v.ValueName.Equals(name, StringComparison.OrdinalIgnoreCase))?.ValueDataRaw;

    /// <summary>Null-preserving control-character scrub for registry/CLI strings, which are
    /// attacker-controlled seized-device data before they reach the report.</summary>
    private static string? Clean(string? value) => value is null ? null : EncryptionScan.Sanitize(value);

    /// <summary>Well-known SIDs Windows itself creates, so a service profile is never read as a person.</summary>
    private static string WellKnownSid(string sid) => sid switch
    {
        "S-1-5-18" => "system (LocalSystem)",
        "S-1-5-19" => "system (LocalService)",
        "S-1-5-20" => "system (NetworkService)",
        _ => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) ? "local or domain user" : "other",
    };

    /// <summary>NTUSER.DAT's mtime as a last-logoff proxy — a metadata-only stat that never opens
    /// the hive, so it works while Windows holds it locked and cannot bump atime.</summary>
    private static string? NtUserLastWriteUtc(string profilePath)
    {
        try
        {
            var hive = Path.Combine(profilePath, "NTUSER.DAT");
            return File.Exists(hive) ? File.GetLastWriteTimeUtc(hive).ToString("o") : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }
}
