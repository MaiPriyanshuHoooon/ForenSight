using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS sub-collector for the OS Artifacts / Operating System Metrics module
/// (docs/gateways/os-artifacts-metrics.md §5 locked decision #4: CLI shell-out for v1 —
/// `system_profiler`/`scutil`/`dscl`/`networksetup`/`security`, all via argument arrays,
/// each child recorded to the footprint log; native IOKit/SystemConfiguration reads are
/// a deferred low-footprint optimization, not v1 scope).
///
/// Every sub-artifact runs independently and is wrapped so a TCC/Full Disk Access denial,
/// a missing binary, or malformed output degrades that ONE sub-artifact (skip + footprint
/// entry) rather than aborting the whole module (§4 graceful degradation, mirrors OUTRIDER's
/// normal-vs-admin split).
/// </summary>
internal static class MacOsMetricsCollector
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);
    // SPApplicationsDataType hashes/verifies every app's code signature — a well-known slow
    // system_profiler data type on machines with a large /Applications tree.
    private static readonly TimeSpan InstalledAppsTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan KeychainTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ExternalIpTimeout = TimeSpan.FromSeconds(4);

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never blindly runs off-host.

        var facts = new List<Fact>();

        // Record the privilege the whole scan runs at once, up front — elevation gates several
        // sub-artifacts, and a host with no Wi-Fi interface would otherwise leave no privilege
        // record at all (that entry only fired inside the Wi-Fi sub-artifact).
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Process privilege at scan start = {(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")}.");

        await RunSubArtifactAsync(moduleId, context, facts, "USB Device History",
            () => CollectUsbDevicesAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Recently Logged-On Users",
            () => CollectLoggedOnUsersAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Installed Applications",
            () => CollectInstalledApplicationsAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Active Network Connections",
            () => CollectNetworkConnectionsAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Mapped Network Drives",
            () => CollectMappedDrivesAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Saved Wi-Fi Networks",
            () => CollectWifiNetworksAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "User Accounts",
            () => CollectUserAccountsAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "OS Install Info",
            () => CollectOsInstallInfoAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "Hardware Footprint",
            () => CollectHardwareFootprintAsync(moduleId, context, ct), ct);
        await RunSubArtifactAsync(moduleId, context, facts, "External IP",
            () => CollectExternalIpAsync(moduleId, context, ct), ct);

        // Scheduled tasks / services are Windows-only per Planning.md §7 — intentionally
        // not attempted on macOS (there is no in-scope equivalent to route here).

        return facts;
    }

    /// <summary>Runs one sub-artifact's collector; any failure is caught, logged to the
    /// footprint, and skipped rather than aborting the whole module (§4).</summary>
    private static async Task RunSubArtifactAsync(
        string moduleId,
        CollectionContext context,
        List<Fact> facts,
        string subArtifact,
        Func<Task<IReadOnlyList<Fact>>> collect,
        CancellationToken ct)
    {
        try
        {
            var result = await collect();
            facts.AddRange(result);
            if (result.Count > 0)
                context.Progress.ReportItems(result.Count);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Covers TCC/Full Disk Access denials, missing CLI tools, timeouts, malformed
            // JSON — never crash the module (§4 graceful degradation).
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: skipped — {ex.GetType().Name}: {ex.Message}");
        }
    }

    // ---- USB connection history (best-effort v1: current-session snapshot) ---------------
    private static async Task<IReadOnlyList<Fact>> CollectUsbDevicesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPUSBDataType", "-json" },
            moduleId, "USB Device History", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        using var doc = JsonDocument.Parse(stdOut);
        if (doc.RootElement.TryGetProperty("SPUSBDataType", out var buses))
            foreach (var bus in buses.EnumerateArray())
                WalkUsbNode(bus, moduleId, facts);

        return facts;
    }

    private static void WalkUsbNode(JsonElement node, string moduleId, List<Fact> facts)
    {
        var hasIdentity = node.TryGetProperty("serial_num", out _)
            || node.TryGetProperty("vendor_id", out _)
            || node.TryGetProperty("manufacturer", out _);

        if (hasIdentity)
        {
            facts.Add(new Fact(moduleId, "USB Device History", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["name"] = GetString(node, "_name"),
                    ["vendor_id"] = GetString(node, "vendor_id"),
                    ["product_id"] = GetString(node, "product_id"),
                    ["manufacturer"] = GetString(node, "manufacturer"),
                    ["serial_num"] = GetString(node, "serial_num"),
                    ["scope"] = "current-session snapshot (system_profiler) — full historical " +
                                 "USB log requires IOKit registry timestamps or Unified Log " +
                                 "parsing, deferred past v1",
                }));
        }

        if (node.TryGetProperty("_items", out var children))
            foreach (var child in children.EnumerateArray())
                WalkUsbNode(child, moduleId, facts);
    }

    // ---- Recently logged-on users (wtmp via `last`, read-only) ----------------------------
    private static async Task<IReadOnlyList<Fact>> CollectLoggedOnUsersAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Recently Logged-On Users: `last` opens the utmpx/wtmp login records (read-only).");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/last", Array.Empty<string>(),
            moduleId, "Recently Logged-On Users", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n').Take(50))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("wtmp begins", StringComparison.Ordinal))
                continue;

            var tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2)
                continue;

            facts.Add(new Fact(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["user"] = tokens[0],
                    ["tty_or_source"] = tokens[1],
                    ["raw_entry"] = trimmed,
                }));
        }

        return facts;
    }

    // ---- Installed applications ------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectInstalledApplicationsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Installed Applications: `system_profiler SPApplicationsDataType` walks /Applications " +
            "reading each bundle's Info.plist and validating its code signature — may update file " +
            "atime and generate Unified Log entries.");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPApplicationsDataType", "-json" },
            moduleId, "Installed Applications", context.Footprint, ct, InstalledAppsTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        using var doc = JsonDocument.Parse(stdOut);
        if (doc.RootElement.TryGetProperty("SPApplicationsDataType", out var apps))
            foreach (var app in apps.EnumerateArray())
                facts.Add(new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["name"] = GetString(app, "_name"),
                        ["version"] = GetString(app, "version"),
                        ["obtained_from"] = GetString(app, "obtained_from"),
                        ["last_modified"] = GetString(app, "lastModified") ?? GetString(app, "last_modified"),
                        ["path"] = GetString(app, "path"),
                    }));

        return facts;
    }

    // ---- Active network connections (live state — no on-disk artifact) --------------------
    private static async Task<IReadOnlyList<Fact>> CollectNetworkConnectionsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/netstat", new[] { "-an", "-p", "tcp" },
            moduleId, "Active Network Connections", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            if (!trimmed.StartsWith("tcp", StringComparison.OrdinalIgnoreCase))
                continue; // skips header row and non-tcp noise

            var tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 4)
                continue;

            facts.Add(new Fact(moduleId, "Active Network Connections", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["proto"] = tokens[0],
                    ["local_address"] = tokens[3],
                    ["foreign_address"] = tokens.Length > 4 ? tokens[4] : null,
                    ["state"] = tokens.Length > 5 ? tokens[5] : null,
                }));
        }

        return facts;
    }

    // ---- Mapped network drives (mounted network filesystems) ------------------------------
    private static readonly string[] NetworkFsTypes = { "smbfs", "afpfs", "nfs", "cifs", "webdav" };

    private static async Task<IReadOnlyList<Fact>> CollectMappedDrivesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/sbin/mount", Array.Empty<string>(),
            moduleId, "Mapped Network Drives", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            var onIdx = trimmed.IndexOf(" on ", StringComparison.Ordinal);
            var parenIdx = trimmed.IndexOf(" (", StringComparison.Ordinal);
            if (onIdx < 0 || parenIdx < onIdx)
                continue;

            var optionsBlock = trimmed.EndsWith(")", StringComparison.Ordinal)
                ? trimmed[(parenIdx + 2)..^1]
                : trimmed[(parenIdx + 2)..];
            var fsType = optionsBlock.Split(',')[0].Trim();
            if (!NetworkFsTypes.Contains(fsType, StringComparer.OrdinalIgnoreCase))
                continue;

            facts.Add(new Fact(moduleId, "Mapped Network Drives", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source"] = trimmed[..onIdx],
                    ["mount_point"] = trimmed[(onIdx + 4)..parenIdx],
                    ["fs_type"] = fsType,
                }));
        }

        return facts;
    }

    // ---- Saved Wi-Fi networks + elevation-gated cleartext passwords -----------------------
    private static async Task<IReadOnlyList<Fact>> CollectWifiNetworksAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var device = await GetWifiDeviceNameAsync(moduleId, context, ct);
        if (device is null)
            return Array.Empty<Fact>();

        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/networksetup", new[] { "-listpreferredwirelessnetworks", device },
            moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var ssids = stdOut.Split('\n').Skip(1)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();

        var facts = new List<Fact>();
        foreach (var ssid in ssids)
            facts.Add(new Fact(moduleId, "Saved Wi-Fi Networks", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["ssid"] = ssid, ["interface"] = device }));

        // Elevation-gated cleartext secret (locked decision #3/gateway §5): privilege used is
        // ALWAYS recorded, whether or not we go on to attempt the privileged read.
        var elevated = Environment.IsPrivilegedProcess;
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi Passwords: privilege at time of attempt = {(elevated ? "elevated (root)" : "unprivileged")}.");

        if (!elevated)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Saved Wi-Fi Passwords: skipped — requires elevation (Keychain access), running unprivileged.");
            return facts;
        }

        // Cap the number of Keychain prompts we can trigger in one run — each is a real,
        // user-visible side effect and a real elevation use, not a free query.
        foreach (var ssid in ssids.Take(10))
        {
            try
            {
                var (pwExit, pwOut, _) = await ProcessRunner.RunAsync(
                    "/usr/bin/security",
                    new[] { "find-generic-password", "-D", "AirPort network password", "-a", ssid, "-w" },
                    moduleId, "Saved Wi-Fi Passwords", context.Footprint, ct, KeychainTimeout);

                if (pwExit == 0 && !string.IsNullOrWhiteSpace(pwOut))
                {
                    facts.Add(new Fact(moduleId, "Saved Wi-Fi Passwords", FactClassification.SystemContextMetric,
                        new Dictionary<string, string?> { ["ssid"] = ssid, ["password"] = pwOut.Trim() }));
                }
                else
                {
                    context.Footprint.Record(FootprintKind.Elevation, moduleId,
                        $"Saved Wi-Fi Passwords: keychain read for SSID '{ssid}' denied or not found.");
                }
            }
            catch (Exception ex)
            {
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"Saved Wi-Fi Passwords: keychain read for SSID '{ssid}' failed — {ex.GetType().Name}.");
            }
        }

        return facts;
    }

    private static async Task<string?> GetWifiDeviceNameAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/networksetup", new[] { "-listallhardwareports" },
            moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0)
            return null;

        var lines = stdOut.Split('\n');
        for (var i = 0; i < lines.Length - 1; i++)
        {
            var port = lines[i].Trim();
            if (port is "Hardware Port: Wi-Fi" or "Hardware Port: AirPort")
            {
                var deviceLine = lines[i + 1].Trim();
                const string prefix = "Device: ";
                if (deviceLine.StartsWith(prefix, StringComparison.Ordinal))
                    return deviceLine[prefix.Length..];
            }
        }

        return null;
    }

    // ---- User accounts ----------------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectUserAccountsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/dscl", new[] { ".", "-list", "/Users" },
            moduleId, "User Accounts", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var user = line.Trim();
            // Leading "_" is macOS's own convention for system/service accounts, not real users.
            if (user.Length == 0 || user.StartsWith('_'))
                continue;

            facts.Add(new Fact(moduleId, "User Accounts", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["username"] = user }));
        }

        return facts;
    }

    // ---- OS install info (owner, install date, time zone) ---------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectOsInstallInfoAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPSoftwareDataType", "-json" },
            moduleId, "OS Install Info", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        JsonElement? software = null;
        if (doc.RootElement.TryGetProperty("SPSoftwareDataType", out var arr) && arr.GetArrayLength() > 0)
            software = arr[0];

        // Install-date proxy: creation time of a fixed, well-known OS-setup marker file
        // (AutoMacTC precedent). This is a metadata-only stat() — it does not open/read the
        // file's content, so it cannot bump atime. Not a per-user path, so
        // Environment.GetFolderPath does not apply; /var/db is a fixed OS location on every
        // macOS install.
        string? installDateUtc = null;
        try
        {
            const string setupMarker = "/var/db/.AppleSetupDone";
            if (File.Exists(setupMarker))
                installDateUtc = File.GetCreationTimeUtc(setupMarker).ToString("O");
        }
        catch (UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: install-date marker unreadable (permission denied).");
        }

        var facts = new List<Fact>
        {
            new(moduleId, "OS Install Info", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_version"] = software is { } s1 ? GetString(s1, "os_version") : null,
                    ["computer_name"] = software is { } s2 ? GetString(s2, "local_host_name") : null,
                    ["owner_user_name"] = software is { } s3 ? GetString(s3, "user_name") : null,
                    ["boot_volume"] = software is { } s4 ? GetString(s4, "boot_volume") : null,
                    ["time_zone"] = TimeZoneInfo.Local.Id,
                    ["install_date_utc"] = installDateUtc,
                    ["install_date_source"] = installDateUtc is null ? null : "/var/db/.AppleSetupDone creation time (proxy)",
                }),
        };

        return facts;
    }

    // ---- System UUID / hardware footprint --------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectHardwareFootprintAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPHardwareDataType", "-json" },
            moduleId, "Hardware Footprint", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        if (!doc.RootElement.TryGetProperty("SPHardwareDataType", out var arr) || arr.GetArrayLength() == 0)
            return Array.Empty<Fact>();

        var hw = arr[0];
        return new List<Fact>
        {
            new(moduleId, "Hardware Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["platform_uuid"] = GetString(hw, "platform_UUID"),
                    ["serial_number"] = GetString(hw, "serial_number"),
                    ["model_name"] = GetString(hw, "machine_name") ?? GetString(hw, "model_name"),
                    ["model_identifier"] = GetString(hw, "machine_model") ?? GetString(hw, "model_identifier"),
                    ["physical_memory"] = GetString(hw, "physical_memory"),
                    ["cpu_type"] = GetString(hw, "cpu_type"),
                }),
        };
    }

    // ---- External IP (the sole network-touching sub-artifact) -----------------------------
    private static async Task<IReadOnlyList<Fact>> CollectExternalIpAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Locked decision #2: attempt if online, else skip-and-log. Never blocks the module.
        if (!NetworkInterface.GetIsNetworkAvailable())
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                "External IP: skipped — no network interface available (offline-first).");
            return Array.Empty<Fact>();
        }

        using var http = new HttpClient { Timeout = ExternalIpTimeout };
        try
        {
            var ip = await http.GetStringAsync("https://api.ipify.org", ct);
            context.Footprint.Record(FootprintKind.Network, moduleId,
                "External IP: GET https://api.ipify.org succeeded.");
            return new List<Fact>
            {
                new(moduleId, "External IP", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["external_ip"] = ip.Trim() }),
            };
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"External IP: attempted and failed — {ex.GetType().Name}: {ex.Message}");
            return Array.Empty<Fact>();
        }
    }

    private static string? GetString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
