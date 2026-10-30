namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Package-level knowledge for Installed Applications and App Usage: who installed a package, which
/// granted permissions matter, and which packages are machinery rather than something a person used
/// (Gateway #26 §7). Native signals first — the package manager's own system flag, launcher entry and
/// installer record — and a short named list only where Android keeps no signal (launcher / keyboard).
/// </summary>
internal static class AndroidApps
{
    /// <summary>The installer package worded for an investigator.</summary>
    public static string InstallerName(string? installer, bool system) => installer switch
    {
        null or "" or "null" => system ? "System image" : "ADB / sideloaded (no installer recorded)",
        "com.android.vending" => "Google Play Store",
        "com.sec.android.app.samsungapps" => "Samsung Galaxy Store",
        "com.xiaomi.market" or "com.xiaomi.mipicks" => "Xiaomi GetApps",
        "com.huawei.appmarket" => "Huawei AppGallery",
        "com.oppo.market" or "com.heytap.market" => "OPPO App Market",
        "com.amazon.venezia" => "Amazon Appstore",
        "com.google.android.packageinstaller" or "com.android.packageinstaller" or "com.samsung.android.packageinstaller"
            => "Package installer (APK file opened on the phone)",
        "com.android.shell" => "ADB (installed from a computer)",
        _ => installer,
    };

    /// <summary>True when the installer is not an app store — the package arrived as a file or over ADB.</summary>
    public static bool IsSideloaded(string? installer, bool system) =>
        !system && installer is null or "" or "null" or "com.google.android.packageinstaller" or "com.android.packageinstaller"
            or "com.samsung.android.packageinstaller" or "com.android.shell";

    /// <summary>Dangerous (runtime) permissions an investigator reads as capability, short names.</summary>
    private static readonly (string Permission, string Name)[] Dangerous =
    {
        ("android.permission.READ_SMS", "read SMS"), ("android.permission.RECEIVE_SMS", "receive SMS"),
        ("android.permission.SEND_SMS", "send SMS"), ("android.permission.READ_CALL_LOG", "read call log"),
        ("android.permission.READ_CONTACTS", "read contacts"), ("android.permission.RECORD_AUDIO", "microphone"),
        ("android.permission.CAMERA", "camera"), ("android.permission.ACCESS_FINE_LOCATION", "precise location"),
        ("android.permission.ACCESS_BACKGROUND_LOCATION", "background location"),
        ("android.permission.READ_PHONE_STATE", "phone state"), ("android.permission.CALL_PHONE", "make calls"),
        ("android.permission.READ_EXTERNAL_STORAGE", "read storage"), ("android.permission.READ_MEDIA_IMAGES", "read photos"),
        ("android.permission.MANAGE_EXTERNAL_STORAGE", "all files"), ("android.permission.BIND_ACCESSIBILITY_SERVICE", "accessibility"),
        ("android.permission.BIND_DEVICE_ADMIN", "device admin"), ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "read notifications"),
        ("android.permission.SYSTEM_ALERT_WINDOW", "draw over apps"), ("android.permission.REQUEST_INSTALL_PACKAGES", "install apps"),
    };

    public static string? DangerousSummary(IEnumerable<string?> granted)
    {
        var set = granted.Where(g => g is not null).ToHashSet(StringComparer.Ordinal);
        return PhoneFacts.Join(Dangerous.Where(d => set.Contains(d.Permission)).Select(d => d.Name));
    }

    /// <summary>A decoded fact about the package, never a score: "Sideloaded + can read SMS".</summary>
    public static string? RiskIndicator(string? installer, bool system, IEnumerable<string?> granted)
    {
        if (!IsSideloaded(installer, system))
            return null;
        var set = granted.Where(g => g is not null).ToHashSet(StringComparer.Ordinal);
        var reach = new List<string>();
        if (set.Contains("android.permission.READ_SMS") || set.Contains("android.permission.RECEIVE_SMS")) reach.Add("can read SMS");
        if (set.Contains("android.permission.BIND_ACCESSIBILITY_SERVICE")) reach.Add("accessibility control");
        if (set.Contains("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE")) reach.Add("reads notifications");
        if (set.Contains("android.permission.RECORD_AUDIO")) reach.Add("microphone");
        if (set.Contains("android.permission.ACCESS_BACKGROUND_LOCATION")) reach.Add("background location");
        return reach.Count == 0 ? "Sideloaded" : "Sideloaded + " + string.Join(", ", reach);
    }

    /// <summary>Packages named by a <c>settings get secure enabled_*</c> value ("pkg/pkg.Service:other/.Svc", or "null" when none). Bounded; never throws.</summary>
    public static HashSet<string> ServicePackages(string? value)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(value) || value.Trim() == "null" || value.Length > 20000) return set;
        foreach (var part in value.Trim().Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (part.IndexOf('/') is > 0 and var at && part[..at] is var pkg && pkg.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_')) set.Add(pkg);
        return set;
    }

    /// <summary>Adds the takeover access a package really holds (enabled accessibility service, enabled notification listener, active device admin) to its granted-permission summary and risk indicator. BIND_* are service permissions the system never "grants", so the permission list alone cannot show them. UNVERIFIED ON HARDWARE.</summary>
    public static IReadOnlyDictionary<string, string?> WithTakeover(IReadOnlyDictionary<string, string?> f, IReadOnlySet<string> accessibility, IReadOnlySet<string> listeners, IReadOnlySet<string> admins)
    {
        if (f.GetValueOrDefault("package") is not { } pkg) return f;
        var names = new List<string>();
        var reach = new List<string>();
        if (accessibility.Contains(pkg)) { names.Add("accessibility"); reach.Add("accessibility control"); }
        if (listeners.Contains(pkg)) { names.Add("read notifications"); reach.Add("reads notifications"); }
        if (admins.Contains(pkg)) names.Add("device admin");
        if (names.Count == 0) return f;
        var copy = new Dictionary<string, string?>(f.ToDictionary(kv => kv.Key, kv => kv.Value));
        copy["granted_permissions"] = PhoneFacts.Join((f.GetValueOrDefault("granted_permissions") ?? "").Split("; ", StringSplitOptions.RemoveEmptyEntries).Concat(names));
        if (reach.Count > 0 && f.GetValueOrDefault("risk_indicator") is { } risk && risk.StartsWith("Sideloaded", StringComparison.Ordinal))
            copy["risk_indicator"] = (risk == "Sideloaded" ? "Sideloaded + " : risk + ", ") + string.Join(", ", reach.Where(r => !risk.Contains(r, StringComparison.Ordinal)));
        return copy;
    }

    /// <summary>The app behind an account type ("com.whatsapp" → WhatsApp).</summary>
    public static string? AccountApp(string? type) => type switch
    {
        null => null,
        "com.google" => "Google",
        "com.whatsapp" or "com.whatsapp.w4b" => "WhatsApp",
        "org.telegram.messenger" => "Telegram",
        "org.thoughtcrime.securesms" => "Signal",
        "com.facebook.auth.login" => "Facebook",
        "com.instagram.android" or "www.instagram.com" => "Instagram",
        "com.truecaller.account" => "Truecaller",
        "digilocker" => "DigiLocker",
        "com.google.android.apps.tachyon" => "Google Meet (Duo)",
        "com.microsoft.workaccount" or "com.microsoft.office" => "Microsoft",
        "com.osp.app.signin" or "com.samsung.android.mobileservice" => "Samsung account",
        "com.xiaomi" => "Xiaomi account",
        "com.skype.contacts.sync" or "com.skype.raider" => "Skype",
        "com.viber.voip" or "com.viber.voip.account" => "Viber",
        _ => null,
    };

    /// <summary>Foreground slices that are machinery, not use (Gateway #26 §7): the System UI, keyboards and
    /// home-screen launchers come to the front around every real app switch.
    ///
    /// A package name is chosen by whoever built the app, so a name alone never removes a row: a sideloaded
    /// "com.evil.launcher" must stay visible. A slice is machinery only when its package is on the exact list
    /// below AND the phone's package manager says it is a SYSTEM package (part of the firmware image).</summary>
    public static bool IsMachineryForeground(string? package, IReadOnlySet<string> systemPackages)
    {
        if (string.IsNullOrEmpty(package))
            return true;
        return MachineryPackages.Contains(package) && systemPackages.Contains(package);
    }

    private static readonly HashSet<string> MachineryPackages = new(StringComparer.Ordinal)
    {
        "android", "com.android.systemui", "com.android.settings.intelligence", "com.google.android.permissioncontroller",
        // home-screen launchers
        "com.android.launcher3", "com.google.android.apps.nexuslauncher", "com.sec.android.app.launcher", "com.miui.home",
        "com.oppo.launcher", "com.huawei.android.launcher", "net.oneplus.launcher", "com.motorola.launcher3", "com.coloros.launcher",
        "com.vivo.launcher", "com.bbk.launcher2", "com.realme.launcher", "com.transsion.hilauncher", "com.nothing.launcher",
        // keyboards as shipped in the firmware
        "com.google.android.inputmethod.latin", "com.samsung.android.honeyboard", "com.touchtype.swiftkey",
        "com.android.inputmethod.latin", "com.baidu.input_mi", "com.sohu.inputmethod.sogou.xiaomi",
    };
}
