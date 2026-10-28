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
