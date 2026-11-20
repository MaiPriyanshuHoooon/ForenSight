using System.Globalization;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// What ADB alone reads, with no app on the phone (Gateway #26 §6): <c>getprop</c> for the Device,
/// <c>dumpsys package</c> + the launcher query for Installed Applications when the app is unavailable,
/// plus the isolation check. Pure parsing lives here; <see cref="AndroidPhoneModule"/> runs the commands.
/// </summary>
internal static class AdbSystemCollectors
{
    /// <summary>The Device fact from getprop (and the adb serial, which getprop may withhold).</summary>
    public static Dictionary<string, string?> DeviceFields(IReadOnlyDictionary<string, string> props, string serial)
    {
        string? P(string key) => props.TryGetValue(key, out var v) && v.Length > 0 ? v : null;
        return new Dictionary<string, string?>
        {
            ["model"] = AdbText.ModelName(props),
            ["manufacturer"] = P("ro.product.manufacturer"),
            ["os_version"] = AdbText.OsVersion(props),
            ["sdk_level"] = P("ro.build.version.sdk"),
            ["security_patch"] = P("ro.build.version.security_patch"),
            ["serial"] = P("ro.serialno") ?? serial,
            ["identifier"] = serial,
            ["build_fingerprint"] = P("ro.build.fingerprint"),
            ["product_code"] = P("ro.product.model"),
            ["timezone"] = P("persist.sys.timezone"),
            ["sim_operator"] = P("gsm.sim.operator.alpha") ?? P("gsm.operator.alpha"),
            ["sim_state"] = P("gsm.sim.state"),
            ["bootloader_locked"] = P("ro.boot.verifiedbootstate") switch { "green" => "true", "orange" => "false", _ => null },
            ["extraction_type"] = "Logical",
            ["source"] = AdbFallback.Source,
        };
    }

    // Curated, not exhaustive: a root manager installed under a random package name (Magisk "hide") is not found.
    private static readonly Dictionary<string, string> RootManagers = new(StringComparer.Ordinal)
    {
        ["com.topjohnwu.magisk"] = "Magisk",
        ["me.weishu.kernelsu"] = "KernelSU",
        ["com.rifsxd.ksunext"] = "KernelSU Next",
        ["me.bmax.apatch"] = "APatch",
        ["eu.chainfire.supersu"] = "SuperSU",
        ["com.koushikdutta.superuser"] = "Superuser",
        ["com.noshufou.android.su"] = "Superuser (ChainsDD)",
        ["com.thirdparty.superuser"] = "Superuser (third party)",
    };

    /// <summary>Decoded root/unlock signs from getprop and the installed-package list only (no su, no file probing). Null when
    /// getprop gave nothing; otherwise the signs joined by newlines, or "none found". <paramref name="packages"/> is null
    /// when no package list was collected, which is disclosed in the text.</summary>
    public static string? RootIndicators(IReadOnlyDictionary<string, string> props, IEnumerable<string>? packages)
    {
        if (props.Count == 0)
            return null;
        string? P(string k) => props.TryGetValue(k, out var v) && v.Length > 0 ? v : null;
        var signs = new List<string>();
        if (packages is not null)
            signs.AddRange(packages.Where(RootManagers.ContainsKey).Distinct().OrderBy(x => x, StringComparer.Ordinal).Select(x => $"root manager installed: {RootManagers[x]} ({x})"));
        if (P("ro.debuggable") == "1") signs.Add("ro.debuggable=1 (debuggable build)");
        if (P("ro.secure") == "0") signs.Add("ro.secure=0 (adb runs as root)");
        if (P("ro.build.tags") is { } tags && tags.Contains("test-keys", StringComparison.Ordinal)) signs.Add("build signed with test-keys");
        if (P("ro.boot.verifiedbootstate") == "orange") signs.Add("bootloader unlocked (verified boot state orange)");
        if (signs.Count == 0)
            return packages is null ? "No root indicators matched in system properties (the app list was not collected)" : "No root indicators matched";
        return string.Join("\n", signs);
    }

    /// <summary>Device owner and profile owners from <c>dumpsys device_policy</c>. Null fields mean the dump did not look like
    /// the policy service's. Written against documented output (Android 9-15), not yet seen on hardware.</summary>
    public static (string? DeviceOwner, string? ProfileOwner) ParseDevicePolicy(string? text)
    {
        if (text is null || !text.Contains("Device Policy Manager state", StringComparison.Ordinal))
            return (null, null);
        var owners = new List<string>();
        var profiles = new List<string>();
        string? kind = null, label = null, pkg = null;
        var orgOwned = false;
        void Flush()
        {
            if (kind is not null && pkg is not null)
                (kind == "device" ? owners : profiles).Add(pkg + (kind == "device" ? "" : $" ({label})") + (orgOwned ? " [organisation-owned]" : ""));
            kind = label = pkg = null;
            orgOwned = false;
        }
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var t = line.Trim();
            var indent = line.Length - line.TrimStart().Length;
            if (t == "Device Owner:") { Flush(); kind = "device"; continue; }
            if (t.StartsWith("Profile Owner (", StringComparison.Ordinal) && t.EndsWith("):", StringComparison.Ordinal)) { Flush(); kind = "profile"; label = t[15..^2]; continue; }
            if (kind is null)
                continue;
            if (t.Length > 0 && indent <= 2) { Flush(); continue; } // a sibling section ends the block
            if (t.StartsWith("package=", StringComparison.Ordinal)) pkg = t[8..];
            else if (t.StartsWith("admin=ComponentInfo{", StringComparison.Ordinal) && pkg is null)
            {
                var inner = t[20..].TrimEnd('}');
                pkg = inner.Split('/')[0];
            }
            else if (t == "isOrganizationOwnedDevice=true") orgOwned = true;
        }
        Flush();
        const string None = "No owner entries matched in the dump (parser not verified on hardware)";   // an unparsed block reads the same as an absent one
        return (owners.Count == 0 ? None : string.Join("; ", owners), profiles.Count == 0 ? None : string.Join("; ", profiles));
    }

    /// <summary>Packages of the "Enabled Device Admins" block of <c>dumpsys device_policy</c> (entries read "pkg/cls:" or "ComponentInfo{pkg/cls}:"). Empty when the block is absent. Written against documented output, not yet seen on hardware.</summary>
    public static HashSet<string> ParseActiveAdmins(string? text)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (text is null) return set;
        var inBlock = false;
        var baseIndent = 0;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var t = line.Trim();
            var indent = line.Length - line.TrimStart().Length;
            if (t.StartsWith("Enabled Device Admins", StringComparison.Ordinal)) { inBlock = true; baseIndent = indent; continue; }
            if (!inBlock || t.Length == 0) continue;
            if (indent <= baseIndent) { inBlock = false; continue; }
            if (!t.EndsWith(':')) continue;   // an admin entry is a component line; its detail lines have no trailing colon
            var c = t.TrimEnd(':');
            if (c.StartsWith("ComponentInfo{", StringComparison.Ordinal)) c = c[14..].TrimEnd('}');
            var slash = c.IndexOf('/');
            if (slash > 0 && c[..slash].All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_')) set.Add(c[..slash]);
        }
        return set;
    }

    /// <summary>One package from <c>dumpsys package packages</c>.</summary>
    public sealed record DumpsysPackage(
        string Package, string? VersionName, string? FirstInstall, string? LastUpdate, string? Installer,
        bool System, bool UpdatedSystem, IReadOnlyList<string> Granted);

    /// <summary>Parses the <c>Packages:</c> section. Stops at the next top-level section so "Hidden system
    /// packages:" (the factory copies of updated system apps) never duplicates a package.</summary>
    public static List<DumpsysPackage> ParsePackages(string text)
    {
        var list = new List<DumpsysPackage>();
        var inPackages = false;
        string? pkg = null, version = null, first = null, last = null, installer = null;
        bool system = false, updated = false;
        var flagLines = 0;
        var granted = new List<string>();

        void Flush()
        {
            if (pkg is not null)
                // A block carries ONE flags= line. More than one means a value (a versionName is chosen by the app's
                // author) smuggled a line into dumpsys's text, so the block's system flag cannot be trusted: not system.
                list.Add(new DumpsysPackage(pkg, version, first, last, installer, system && flagLines == 1, updated && flagLines == 1, granted.ToArray()));
            pkg = version = first = last = installer = null;
            system = updated = false;
            flagLines = 0;
            granted.Clear();
        }

        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length > 0 && !char.IsWhiteSpace(line[0]))
            {
                Flush();
                inPackages = line.StartsWith("Packages:", StringComparison.Ordinal);
                continue;
            }
            if (!inPackages)
                continue;
            var t = line.Trim();
            if (t.StartsWith("Package [", StringComparison.Ordinal))
            {
                Flush();
                var close = t.IndexOf(']');
                pkg = close > 9 ? t[9..close] : null;
                continue;
            }
            if (pkg is null)
                continue;
            if (t.StartsWith("versionName=", StringComparison.Ordinal)) version = t[12..];
            else if (t.StartsWith("firstInstallTime=", StringComparison.Ordinal)) first = t[17..];
            else if (t.StartsWith("lastUpdateTime=", StringComparison.Ordinal)) last = t[15..];
            else if (t.StartsWith("installerPackageName=", StringComparison.Ordinal)) installer = t[21..];
            else if (t.StartsWith("flags=[", StringComparison.Ordinal))
            {
                flagLines++;
                var flags = t[7..].TrimEnd(']').Split(' ', StringSplitOptions.RemoveEmptyEntries);
                system |= flags.Contains("SYSTEM");
                updated |= flags.Contains("UPDATED_SYSTEM_APP");
            }
            else if (t.StartsWith("android.permission.", StringComparison.Ordinal) || t.StartsWith("com.", StringComparison.Ordinal))
            {
                var colon = t.IndexOf(": granted=true", StringComparison.Ordinal);
                if (colon > 0)
                    granted.Add(t[..colon]);
            }
        }
        Flush();
        return list;
    }

    /// <summary><c>pm list packages -s</c> / <c>-3</c>: <c>package:com.foo</c> lines → names. pm prints names only, so an
    /// author-chosen value (a versionName) cannot reach this list the way it can reach dumpsys's text.</summary>
    public static HashSet<string> ParsePmList(string text)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var t = raw.Trim();
            if (t.StartsWith("package:", StringComparison.Ordinal) && AdbClient.IsPackageName(t[8..]))
                set.Add(t[8..]);
        }
        return set;
    }

    /// <summary>Checks dumpsys blocks against pm's lists: system/user status comes from pm, a block for a package pm does not
    /// list or a package seen twice (a block planted through a versionName) is rejected, and every user (-3) package is
    /// kept, with a bare record when its block was rejected or missing.</summary>
    public static List<DumpsysPackage> Reconcile(List<DumpsysPackage> parsed, IReadOnlySet<string> system, IReadOnlySet<string> user, out int rejected)
    {
        var twice = parsed.GroupBy(p => p.Package).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        var kept = new List<DumpsysPackage>();
        rejected = 0;
        foreach (var p in parsed)
        {
            var isSystem = system.Contains(p.Package);
            if (twice.Contains(p.Package) || (!isSystem && !user.Contains(p.Package)) || (isSystem && user.Contains(p.Package)))
            {
                rejected++;
                continue;
            }
            kept.Add(p with { System = isSystem, UpdatedSystem = isSystem && p.UpdatedSystem });
        }
        var have = kept.Select(p => p.Package).ToHashSet(StringComparer.Ordinal);
        foreach (var name in user.Where(n => !have.Contains(n)).Order(StringComparer.Ordinal))
            kept.Add(new DumpsysPackage(name, null, null, null, null, false, false, Array.Empty<string>()));
        return kept;
    }

    /// <summary><c>cmd package query-activities --brief … LAUNCHER</c>: <c>com.foo/.Main</c> lines → packages.</summary>
    public static HashSet<string> ParseLauncherPackages(string text)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var t = raw.Trim();
            var slash = t.IndexOf('/');
            if (slash > 0 && AdbClient.IsPackageName(t[..slash]))
                set.Add(t[..slash]);
        }
        return set;
    }

    /// <summary>A dumpsys local time ("2024-01-02 10:11:13") → epoch ms, in the phone's own zone.
    /// <paramref name="zone"/> is null when the zone could not be resolved on this computer; then the phone's
    /// current UTC offset (<c>date +%z</c>) is used.</summary>
    public static long? LocalToUnixMs(string? local, TimeZoneInfo? zone, TimeSpan? phoneOffset)
    {
        if (local is null || !DateTime.TryParseExact(local, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
            return null;
        if (zone is not null)
            return new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(DateTime.SpecifyKind(dt, DateTimeKind.Unspecified), zone)).ToUnixTimeMilliseconds();
        if (phoneOffset is { } off)
            return new DateTimeOffset(dt, off).ToUnixTimeMilliseconds();
        return null;
    }

    /// <summary><c>date +%z</c> → offset ("+0530").</summary>
    public static TimeSpan? ParseOffset(string? s)
    {
        s = s?.Trim();
        if (s is not { Length: 5 } || s[0] is not ('+' or '-')
            || !int.TryParse(s.AsSpan(1, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var h)
            || !int.TryParse(s.AsSpan(3, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var m))
            return null;
        if (m >= 60 || h * 60 + m > 14 * 60) // a real zone offset is under 60 minutes past the hour and within +-14 h; DateTimeOffset throws on anything else
            return null;
        var span = new TimeSpan(h, m, 0);
        return s[0] == '-' ? -span : span;
    }

    public static TimeZoneInfo? FindZone(string? iana)
    {
        if (string.IsNullOrWhiteSpace(iana))
            return null;
        try { return TimeZoneInfo.FindSystemTimeZoneById(iana); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return null; }
    }

    /// <summary>Packages from dumpsys → agent <c>app</c> records, so the agent's mapping and noise rule apply.</summary>
    /// <param name="launchable">Null when the launcher query was refused: no app is then marked either way.</param>
    public static IEnumerable<string> PackagesToAgentLines(IEnumerable<DumpsysPackage> packages, IReadOnlySet<string>? launchable, TimeZoneInfo? zone, TimeSpan? offset) =>
        packages.Select(p => AdbFallback.Line("app", w =>
        {
            w.WriteString("package", p.Package);
            if (p.VersionName is not null) w.WriteString("version_name", p.VersionName);
            if (LocalToUnixMs(p.FirstInstall, zone, offset) is { } fi) w.WriteNumber("first_install", fi);
            if (LocalToUnixMs(p.LastUpdate, zone, offset) is { } lu) w.WriteNumber("last_update", lu);
            if (p.Installer is not null) w.WriteString("installer", p.Installer);
            w.WriteBoolean("system", p.System);
            w.WriteBoolean("updated_system", p.UpdatedSystem);
            if (launchable is not null)
                w.WriteBoolean("launcher", launchable.Contains(p.Package));
            w.WriteStartArray("granted_permissions");
            foreach (var g in p.Granted)
                w.WriteStringValue(g);
            w.WriteEndArray();
        }));

    /// <summary>"1" from <c>settings get global airplane_mode_on</c>.</summary>
    public static bool? AirplaneOn(string? settingsValue) => settingsValue?.Trim() switch
    {
        "1" => true,
        "0" => false,
        _ => null,
    };
}
