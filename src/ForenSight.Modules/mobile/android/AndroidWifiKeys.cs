using System.Text.Json;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Saved Wi-Fi passwords (owner decision 2026-12-09: recover them). Android 11+ lets the adb shell user (uid 2000) call
/// IWifiManager.getPrivilegedConfiguredNetworks (the route WiFiList and Shizuku apps use). The Collector APK carries a class with a
/// static main (<c>WifiKeys.kt</c>) that the host runs as the shell user with <c>app_process</c>; it prints one NDJSON line per
/// network to stdout and writes nothing to the phone. Parsed defensively here (the phone's output is untrusted). Wire format: PROTOCOL.md
/// "Wi-Fi key helper". UNVERIFIED ON HARDWARE.
/// </summary>
internal static partial class AndroidWifiKeys
{
    public const string HelperClass = CollectorSession.Package + ".WifiKeys";
    private const int MaxLineChars = 64 * 1024, MaxKeys = 5000;
    private static readonly TimeSpan HelperTimeout = TimeSpan.FromSeconds(60);

    internal sealed record Key(string Ssid, string? NetworkId, string? Password, string? Identity, string Security, bool Hidden, bool NotUser);

    internal sealed record Outcome(List<Key> Keys, string? State, string? Message, int Malformed);

    /// <summary>Why no helper ran, or the helper's raw stdout (saved to the case folder as received). Call only while the Collector app is installed.</summary>
    public static async Task<(string? Output, string? WhyNot)> RunAsync(AdbClient adb, int? sdk, CancellationToken ct, CollectorSession? session = null)
    {
        if (sdk is null or < 30)
            return (null, $"needs Android 11 or later, or root (this phone reports {(sdk is { } v ? "Android SDK " + v : "no SDK level")}); no process was started on the phone");
        var path = await adb.RunAsync(AndroidWifi.SubArtifact, new[] { "shell", "pm", "path", CollectorSession.Package }, ct, TimeSpan.FromSeconds(30));
        var apk = ApkPath(path.StdOut);
        if (apk is null)
            return (null, "the installed Collector app's path could not be read ('pm path'), so the privileged helper could not be started");
        // adb joins these into one sh command line: the path is the phone's own text, so it is checked against a strict shape first (no spaces, quotes, ; | $ or backticks)
        if (session is not null) session.WifiHelperStarted = true; // set BEFORE the spawn: every path after this point has put a process on the phone
        (int ExitCode, string StdOut, string StdErr) run;
        try { run = await adb.RunAsync(AndroidWifi.SubArtifact, new[] { "shell", "CLASSPATH=" + apk, "app_process", "/system/bin", HelperClass }, ct, HelperTimeout); }
        catch (TimeoutException)
        {
            if (session is not null) session.WifiHelperTimedOut = true;
            return (null, $"the helper did not finish within {HelperTimeout.TotalSeconds:N0} s and was stopped on this computer");
        }
        if (run.StdOut.Length == 0)
            return (null, $"the helper printed nothing (exit {run.ExitCode}): {MobileTools.Trim(AndroidWifi.Redact(run.StdErr))}");
        return (run.StdOut, null);
    }

    /// <summary>The base.apk path from <c>pm path</c> output (<c>package:/data/app/~~x==/app.forensight.collector-y==/base.apk</c>), or null for any other shape.</summary>
    internal static string? ApkPath(string? pmOutput)
    {
        foreach (var raw in (pmOutput ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("package:", StringComparison.Ordinal) && !line[8..].Split('/').Contains("..") && line[8..].StartsWith("/data/app/", StringComparison.Ordinal) && ApkShape().IsMatch(line[8..]) && line.EndsWith("/base.apk", StringComparison.Ordinal))
                return line[8..];
        }
        return null;
    }

    internal static Outcome Parse(string? output)
    {
        var keys = new List<Key>();
        string? state = null, message = null;
        var malformed = 0;
        foreach (var raw in (output ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            if (line.Length > MaxLineChars || line[0] != '{') { malformed++; continue; }
            try
            {
                using var doc = JsonDocument.Parse(line);
                var o = doc.RootElement;
                if (o.ValueKind != JsonValueKind.Object) { malformed++; continue; }
                switch (Str(o, "t"))
                {
                    case "wifi_status":
                        state = Str(o, "state");
                        message = Str(o, "message");
                        break;
                    case "wifi" when keys.Count < MaxKeys:
                        if (ToKey(o) is { } k) keys.Add(k);
                        break;
                    default:
                        malformed++;
                        break;
                }
            }
            catch (JsonException) { malformed++; }
        }
        return new Outcome(keys, state, message, malformed);
    }

    private static Key? ToKey(JsonElement o)
    {
        var ssid = AndroidWifi.DecodeSsid(Str(o, "ssid") ?? "");
        if (ssid.Length == 0) return null;
        var wep = o.TryGetProperty("wep", out var w) && w.ValueKind == JsonValueKind.Array
            ? w.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => Secret(e.GetString())).Where(v => v is not null).Take(4).ToList()
            : new List<string?>();
        var password = Secret(Str(o, "psk")) ?? (wep.Count > 0 ? string.Join("; ", wep) : null);
        var km = o.TryGetProperty("km", out var k) && k.ValueKind == JsonValueKind.Array
            ? k.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out _)).Select(e => e.GetInt32()).ToHashSet()
            : new HashSet<int>();
        return new Key(ssid, o.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.Number ? id.GetRawText() : null, password,
            Secret(Str(o, "identity")), Security(km, wep.Count > 0), o.TryGetProperty("hidden", out var h) && h.ValueKind == JsonValueKind.True,
            o.TryGetProperty("not_user", out var nu) && nu.ValueKind == JsonValueKind.True);
    }

    /// <summary>WifiConfiguration stores a passphrase inside quotes ("secret") and a raw 64-digit hex PSK without; "*" is what a caller without the permission is given.</summary>
    internal static string? Secret(string? v)
    {
        if (string.IsNullOrEmpty(v)) return null;
        if (v.Length >= 2 && v[0] == '"' && v[^1] == '"') v = v[1..^1];
        return v.Length == 0 || v is "*" or "null" or "<removed>" or "<redacted>" or "<none>" ? null : ScrubControl(v);
    }

    /// <summary>Control and bidi-control characters become '?'; every visible character of a password is kept exactly (a passphrase cannot legitimately hold these).</summary>
    internal static string ScrubControl(string v)
    {
        if (!v.Any(c => char.IsControl(c) || c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or '\u200E' or '\u200F' or '\u061C')) return v;
        return new string(v.Select(c => char.IsControl(c) || c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or '\u200E' or '\u200F' or '\u061C' ? '?' : c).ToArray());
    }

    // WifiConfiguration.KeyMgmt bit numbers: NONE 0, WPA_PSK 1, WPA_EAP 2, IEEE8021X 3, WPA2_PSK 4, OSEN 5, FT_PSK 6, FT_EAP 7, SAE 8, OWE 9, SUITE_B_192 10, WPA_PSK_SHA256 11, WPA_EAP_SHA256 12.
    private static string Security(HashSet<int> km, bool hasWep) =>
        km.Overlaps(new[] { 2, 3, 5, 7, 10, 12 }) ? "Enterprise (802.1X)"
        : km.Contains(8) && !km.Overlaps(new[] { 1, 4, 6, 11 }) ? "WPA3-Personal"
        : km.Overlaps(new[] { 1, 4, 6, 8, 11 }) ? "WPA/WPA2-Personal"
        : km.Contains(9) ? "Enhanced Open (OWE)"
        : hasWep ? "WEP"
        : km.Contains(0) || km.Count == 0 ? "Open" : "Unknown";

    /// <summary>Puts each key on the row for the same network (network id and name, else the name alone); a key with a secret and no row becomes its own row. Returns (rows given a password, rows added, keys skipped).</summary>
    internal static (int Matched, int Added, int Skipped) Apply(List<AndroidWifi.Net> nets, IEnumerable<Key> keys)
    {
        int matched = 0, added = 0, skipped = 0;
        foreach (var key in keys)
        {
            if (key.Password is null && key.Identity is null) continue; // an open network has no secret to add
            var row = nets.FirstOrDefault(n => n.NetworkId is not null && n.NetworkId == key.NetworkId && n.Ssid == key.Ssid)
                ?? nets.FirstOrDefault(n => n.Ssid == key.Ssid && n.Password is null && n.Identity is null && SameFamily(n.Security, key.Security));
            if (row is null)
            {
                if (key.NotUser) { skipped++; continue; } // Passpoint, app-suggested, temporary or carrier networks are not ones the person joined
                row = new AndroidWifi.Net { Ssid = key.Ssid, Security = key.Security, NetworkId = key.NetworkId, Hidden = key.Hidden ? true : null };
                nets.Add(row);
                added++;
            }
            else matched++;
            row.Password = key.Password;
            row.Identity = key.Identity;
            row.Sources.Add("getPrivilegedConfiguredNetworks (shell helper)");
        }
        return (matched, added, skipped);
    }

    // Personal (WPA/WPA3), enterprise, open/OWE and WEP are separate families; an unknown or missing security on either side is compatible.
    private static bool SameFamily(string? a, string? b)
    {
        static string? Family(string? s) => s is null or { Length: 0 } || s.StartsWith("Unknown", StringComparison.Ordinal) ? null
            : s.Contains("Personal") ? "personal" : s.StartsWith("Enterprise") ? "enterprise" : s is "Open" or "Enhanced Open (OWE)" ? "open" : s;
        return Family(a) is not { } fa || Family(b) is not { } fb || fa == fb;
    }

    private static string? Str(JsonElement o, string name) => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    [GeneratedRegex(@"^/data/app/[A-Za-z0-9._~=+\-/]{1,300}\.apk$")]
    private static partial Regex ApkShape();
}
