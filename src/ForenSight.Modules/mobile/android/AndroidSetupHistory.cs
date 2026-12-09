using System.Globalization;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Setup and Reset History: when this phone's data was last initialised (first setup, or the first boot after a factory reset). Android keeps no reset
/// log a USB reader can open, so the dates are UPPER BOUNDS from two signals, each justified from AOSP:
/// (1) the earliest modification time of the default folders MediaProvider creates on shared storage at the first mount after /data is wiped
/// (Alarms, Notifications, Ringtones, Podcasts, Android): a directory's mtime is never earlier than its creation, and these are rarely written
/// into, so the earliest of them is at or just after the first boot; (2) the earliest firstInstallTime of an app installed to /data (install_type user, not
/// ForenSight's own Collector). It is NOT the first install time of system packages: PackageManagerService scans the system image with currentTime 0, so
/// a preinstalled package takes its APK file's time (the factory image date), not the first-boot time (AOSP PackageManagerService.scanPackageOnlyLI).
/// user 0's UserInfo.creationTime is never set (it prints "unknown" in dumpsys user), and ro.runtime.firstboot is rewritten every boot, so neither is used.
/// A third row records the setup-wizard state (settings secure user_setup_complete, global device_provisioned), which has no time. UNVERIFIED ON HARDWARE.
/// </summary>
internal static class AndroidSetupHistory
{
    public const string SubArtifact = "Setup and Reset History";
    internal static readonly string[] StorageFolders =
    {
        "/storage/emulated/0/Alarms", "/storage/emulated/0/Notifications", "/storage/emulated/0/Ringtones", "/storage/emulated/0/Podcasts", "/storage/emulated/0/Android",
    };
    private static readonly long Floor = new DateTimeOffset(2010, 1, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();

    /// <summary>Lines of <c>stat -c %Y:%n</c> (mtime seconds, path) for the five folders; only those exact paths are accepted. Returns the earliest plausible time and the folder it came from.</summary>
    public static (long Seconds, string Folder, int Seen)? EarliestFolder(string? statOutput)
    {
        (long, string)? best = null;
        var seen = 0;
        foreach (var raw in (statOutput ?? "").Split('\n'))
        {
            var parts = raw.TrimEnd('\r').Split(':', 2);
            if (parts.Length != 2 || !StorageFolders.Contains(parts[1], StringComparer.Ordinal)) continue;
            if (!long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var s) || s < Floor || s > DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 86400) continue;
            seen++;
            if (best is null || s < best.Value.Item1) best = (s, parts[1]);
        }
        return best is { } b ? (b.Item1, b.Item2, seen) : null;
    }

    /// <summary>The earliest installed_on among user-installed apps other than the Collector; null when none has a date.</summary>
    public static (string Utc, string App)? EarliestUserInstall(IEnumerable<Fact> facts)
    {
        (string, string)? best = null;
        foreach (var f in facts)
        {
            if (f.SubArtifact != PhoneFacts.InstalledApplications || f.Fields.GetValueOrDefault("install_type") != "user" || f.Fields.GetValueOrDefault("package") == CollectorSession.Package) continue;
            if (f.Fields.GetValueOrDefault("installed_on") is not { Length: > 0 } t || !DateTimeOffset.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var when) || when.ToUnixTimeSeconds() < Floor) continue;
            if (best is null || string.CompareOrdinal(t, best.Value.Item1) < 0) best = (t, f.Fields.GetValueOrDefault("application") ?? f.Fields.GetValueOrDefault("package") ?? "an app");
        }
        return best is { } b ? (b.Item1, b.Item2) : null;
    }

    public static string? SettingValue(string? output)
    {
        var v = output?.Trim();
        return v is { Length: > 0 and <= 16 } && v != "null" && v.All(char.IsAsciiLetterOrDigit) ? v : null;
    }

    private static Fact Row(string moduleId, string ev, string? utc, string detail, string source) => PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
    {
        ["event"] = ev, ["timestamp_utc"] = utc, ["detail"] = detail, ["source"] = source,
    });

    public static List<Fact> ToFacts(string moduleId, (long Seconds, string Folder, int Seen)? folder, (string Utc, string App)? install, string? setupComplete, string? provisioned)
    {
        var rows = new List<Fact>();
        if (folder is { } f)
            rows.Add(Row(moduleId, "Phone storage first set up (no later than)", PhoneFacts.FromUnixSeconds(f.Seconds),
                $"Earliest change time of {f.Seen} default storage folder{(f.Seen == 1 ? "" : "s")} Android creates at the first start after the phone is erased (earliest: {f.Folder[(f.Folder.LastIndexOf('/') + 1)..]}). The phone does not record the reset itself, so this is the latest the phone's data can have been created, not an exact reset time.",
                "adb shell (stat of default storage folders)"));
        if (install is { } i)
            rows.Add(Row(moduleId, "Earliest app still installed from setup", i.Utc,
                $"The oldest install time among apps the user installed is {i.App}. Everything installed on the phone now is this date or later, so a reset (or first setup) happened before it. System apps are not used: their dates are the factory image's.",
                "adb shell (package manager install times)"));
        if (setupComplete is not null || provisioned is not null)
            rows.Add(Row(moduleId, "Setup wizard state", null,
                $"Setup complete: {Describe(setupComplete)}; device provisioned: {Describe(provisioned)}. Android keeps no time for either; 'not finished' on a phone in use can mean it is partly or newly set up.",
                "adb shell (settings get secure user_setup_complete; settings get global device_provisioned)"));
        return rows;
    }

    private static string Describe(string? v) => v switch { "1" => "yes", "0" => "no", null => "not recorded", _ => "value " + v };
}
