using System.Globalization;
using ForenSight.Core;
using System.Text;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Saved Wi-Fi networks from two ADB reads — <c>cmd wifi list-networks</c> (Android 11+) and the "Configured networks" block of
/// <c>dumpsys wifi</c> — merged to one row per network. Both outputs are phone-written text: parsed defensively, never trusted for
/// structure, and a Wi-Fi password is never read into a row (a line that exposes one is only counted). UNVERIFIED ON HARDWARE.
/// </summary>
internal static partial class AndroidWifi
{
    public const string SubArtifact = "Android Wi-Fi Networks";
    private const int MaxBlockLines = 200, MaxNetworks = 5000;

    internal sealed class Net
    {
        public string Ssid = "";
        public string? Security, Bssid, SavedBy, UpdatedBy, CreatedUtc, CreatedLocal, LastConnectedUtc, Mac, Metered, IpSettings, MacRandomization, NetworkId;
        public bool? Hidden, EverConnected;
        public bool NotUsers; // Passpoint / carrier / app suggestion / ephemeral — not a network the person joined
        public int Records = 1;
        public SortedSet<string> Sources = new(StringComparer.Ordinal);
    }

    public sealed record Result(List<Net> Networks, int ListRows, int DumpRows, int NotUsers, int PasswordLinesRedacted, string? Unrecognised);

    /// <summary>Both outputs → merged networks. <paramref name="unrecognised"/> quotes a trimmed sample when a non-empty output yielded nothing.</summary>
    public static Result Parse(string? listOutput, string? dumpsysOutput)
    {
        var list = ParseList(listOutput);
        var dump = ParseDumpsys(dumpsysOutput, out var redacted);
        var merged = new List<Net>();
        foreach (var n in list.Concat(dump))
        {
            var hit = merged.FirstOrDefault(m => m.Ssid == n.Ssid && (m.Security is null || n.Security is null || m.Security == n.Security));
            if (hit is null) { if (merged.Count < MaxNetworks) merged.Add(n); continue; }
            Fold(hit, n);
        }
        var users = merged.Where(m => !m.NotUsers).ToList();
        string? unrec = null;
        if (merged.Count == 0 && (Sample(listOutput) is not null || Sample(dumpsysOutput) is not null))
            unrec = $"cmd wifi list-networks: \"{Sample(listOutput) ?? "(empty)"}\"; dumpsys wifi: \"{Sample(dumpsysOutput) ?? "(empty)"}\"";
        return new Result(users, list.Count, dump.Count, merged.Count - users.Count, redacted, unrec);
    }

    private static string? Sample(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var t = Clean(s.Trim()).Replace('\n', ' ').Replace('\r', ' ');
        return t.Length > 120 ? t[..120] + "…" : t;
    }

    private static void Fold(Net a, Net b)
    {
        a.Records += b.Records;
        a.Security ??= b.Security; a.Bssid ??= b.Bssid; a.SavedBy ??= b.SavedBy; a.UpdatedBy ??= b.UpdatedBy; a.CreatedUtc ??= b.CreatedUtc;
        a.CreatedLocal ??= b.CreatedLocal; a.LastConnectedUtc ??= b.LastConnectedUtc; a.Mac ??= b.Mac; a.Metered ??= b.Metered; a.IpSettings ??= b.IpSettings;
        a.MacRandomization ??= b.MacRandomization; a.NetworkId ??= b.NetworkId; a.Hidden ??= b.Hidden; a.EverConnected ??= b.EverConnected;
        a.NotUsers |= b.NotUsers;
        foreach (var s in b.Sources) a.Sources.Add(s);
    }

    /// <summary>Table from <c>cmd wifi list-networks</c>: "Network Id  SSID  Security type", columns found from the header.</summary>
    public static List<Net> ParseList(string? text)
    {
        var rows = new List<Net>();
        if (string.IsNullOrWhiteSpace(text))
            return rows;
        int ssidCol = -1, secCol = -1;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (ssidCol < 0 && line.Contains("SSID", StringComparison.Ordinal) && line.Contains("Network Id", StringComparison.OrdinalIgnoreCase))
            {
                ssidCol = line.IndexOf("SSID", StringComparison.Ordinal);
                secCol = line.IndexOf("Security", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            if (ssidCol < 0 || rows.Count >= MaxNetworks) continue;
            var m = ListRow().Match(line);
            if (!m.Success) continue;
            string ssid, sec;
            if (secCol > ssidCol && line.Length > secCol && line[..secCol].Length > ssidCol && char.IsWhiteSpace(line[secCol - 1]))
            {
                ssid = line[ssidCol..secCol].Trim(); sec = line[secCol..].Trim();
            }
            else { ssid = m.Groups["s"].Value.Trim(); sec = m.Groups["k"].Value.Trim(); }
            if (ssid.Length == 0) continue;
            var n = new Net { Ssid = Clean(ssid), Security = Canon(sec), NetworkId = m.Groups["i"].Value };
            n.Sources.Add("cmd wifi list-networks");
            rows.Add(n);
        }
        return rows;
    }

    /// <summary>"Configured networks" WifiConfiguration blocks of <c>dumpsys wifi</c>; one entry per block.</summary>
    public static List<Net> ParseDumpsys(string? text, out int passwordLines)
    {
        passwordLines = 0;
        var rows = new List<Net>();
        if (string.IsNullOrWhiteSpace(text))
            return rows;
        var lines = text.Split('\n');
        for (var i = 0; i < lines.Length && rows.Count < MaxNetworks; i++)
        {
            var head = HeaderLine().Match(lines[i].TrimEnd('\r'));
            if (!head.Success) continue;
            var n = new Net { Ssid = DecodeSsid(head.Groups["s"].Value), NetworkId = head.Groups["i"].Value };
            n.Sources.Add("dumpsys wifi");
            var b = new StringBuilder(lines[i]);
            var j = i + 1;
            for (; j < lines.Length && j - i <= MaxBlockLines; j++)
            {
                var l = lines[j].TrimEnd('\r');
                if (l.Length == 0 || !char.IsWhiteSpace(l[0]) || HeaderLine().IsMatch(l)) break;
                b.Append('\n').Append(l);
            }
            i = j - 1;
            var block = b.ToString();
            ReadBlock(n, block, ref passwordLines);
            if (n.Ssid.Length > 0) rows.Add(n);
        }
        return rows;
    }

    private static void ReadBlock(Net n, string block, ref int passwordLines)
    {
        n.Hidden = Bool(block, @"\bHIDDEN:\s*(true|false)");
        n.EverConnected = Bool(block, @"hasEverConnected:?\s*=?\s*(true|false)");
        var bssid = Regex.Match(block, @"\bBSSID:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
        n.Bssid = bssid.Success ? bssid.Groups[1].Value.ToLowerInvariant() : null;
        var km = Regex.Match(block, @"KeyMgmt:\s*([A-Za-z0-9_+\- ]*?)(?:\s+Protocols:|\r?\n|$)");
        n.Security = km.Success ? CanonKeyMgmt(km.Groups[1].Value) : null;
        n.SavedBy = Who(block, @"\b(?:cname|creatorName)[=:]\s*(\S+)", @"\b(?:cuid|creatorUid)[=:]\s*(\d+)");
        n.UpdatedBy = Who(block, @"\b(?:lname|lastUpdateName)[=:]\s*(\S+)", @"\b(?:luid|lastUpdateUid)[=:]\s*(\d+)");
        if (n.UpdatedBy == n.SavedBy) n.UpdatedBy = null;
        SetTime(Regex.Match(block, @"\b(?:creation(?:\s|)time|creationTime|created)[=:]\s*([^\r\n]+?)(?=\s+(?:update|updated|lastConnect)|\r?\n|$)", RegexOptions.IgnoreCase), out n.CreatedUtc, out n.CreatedLocal);
        SetTime(Regex.Match(block, @"\blast\s?Connect(?:ed|Time)?[=:]\s*([^\r\n]+?)(?=\s+\w+[=:]|\r?\n|$)", RegexOptions.IgnoreCase), out n.LastConnectedUtc, out _);
        var mac = Regex.Match(block, @"mRandomizedMacAddress[=:]\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
        n.Mac = mac.Success && !mac.Groups[1].Value.Equals("02:00:00:00:00:00", StringComparison.Ordinal) ? mac.Groups[1].Value.ToLowerInvariant() : null;
        n.MacRandomization = Regex.Match(block, @"macRandomizationSetting[=:]\s*(\d+)") is { Success: true } mr ? mr.Groups[1].Value switch
        {
            "0" => "Off (the phone's real MAC address is used)", "1" => "On (a persistent private address)", "2" => "On (a new address each connection)", "3" => "Automatic", _ => null
        } : null;
        var mo = Regex.Match(block, @"meteredOverride[=:]\s*(\d+)");
        n.Metered = mo.Success && mo.Groups[1].Value is "1" ? "Yes (set by the user)" : mo.Success && mo.Groups[1].Value is "2" ? "No (set by the user)"
            : Bool(block, @"meteredHint[=:]\s*(true|false)") == true ? "Yes (detected)" : mo.Success ? "Automatic" : null;
        var ip = Regex.Match(block, @"IP assignment:\s*(\w+)").Groups[1].Value;
        var proxy = Regex.Match(block, @"Proxy settings:\s*(\w+)").Groups[1].Value;
        var parts = new List<string>();
        if (ip.Equals("STATIC", StringComparison.OrdinalIgnoreCase)) parts.Add("static IP address");
        if (proxy.Length > 0 && !proxy.Equals("NONE", StringComparison.OrdinalIgnoreCase) && !proxy.Equals("UNASSIGNED", StringComparison.OrdinalIgnoreCase)) parts.Add($"proxy ({proxy.ToLowerInvariant()})");
        n.IpSettings = parts.Count > 0 ? string.Join(" + ", parts) : null;
        // Passpoint (a real FQDN), carrier-provisioned, app suggestions and scorer-ephemeral networks are not ones the person joined.
        var fqdn = Regex.Match(block, @"\bFQDN:\s*(\S+)");
        var carrier = Regex.Match(block, @"\bcarrierId[=:]\s*(\d+)");
        n.NotUsers = (fqdn.Success && !fqdn.Groups[1].Value.Equals("null", StringComparison.OrdinalIgnoreCase))
            || (carrier.Success && carrier.Groups[1].Value != "0" && long.TryParse(carrier.Groups[1].Value, out var c) && c > 0)
            || Regex.IsMatch(block, @"\b(?:fromWifiNetworkSuggestion|fromWifiNetworkSpecifier|ephemeral|isCarrierMerged)[=:]\s*true", RegexOptions.IgnoreCase);
        foreach (Match m in Regex.Matches(block, @"(?:\bPSK(?:/SAE)?|preSharedKey|sae_password|wepKeys?\d?|wepKey\d)\s*[:=]\s*(\S+)", RegexOptions.IgnoreCase))
            if (m.Groups[1].Value is not ("*" or "null" or "<none>" or "\"\"" or "none"))
                passwordLines++;
    }

    private static bool? Bool(string s, string pattern) => Regex.Match(s, pattern, RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value.Equals("true", StringComparison.OrdinalIgnoreCase) : null;

    private static string? Who(string block, string namePattern, string uidPattern)
    {
        var name = Regex.Match(block, namePattern).Groups[1].Value;
        if (name.Length > 0 && !name.Equals("null", StringComparison.OrdinalIgnoreCase) && name.Length <= 256) return Clean(name);
        var uid = Regex.Match(block, uidPattern).Groups[1].Value;
        return uid.Length is > 0 and <= 10 ? (uid == "1000" ? "Android system (uid 1000)" : $"app with uid {uid}") : null;
    }

    private static void SetTime(Match m, out string? utc, out string? local)
    {
        utc = local = null;
        if (!m.Success) return;
        var v = m.Groups[1].Value.Trim();
        if (long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var ms))
            utc = v.Length >= 12 ? PhoneFacts.FromUnixMs(ms) : PhoneFacts.FromUnixSeconds(ms);
        else if (v.Length is > 0 and <= 40 && !v.Equals("null", StringComparison.OrdinalIgnoreCase))
            local = Clean(v);
    }

    private static string DecodeSsid(string raw)
    {
        raw = raw.Trim();
        if (raw.Length >= 2 && raw[0] == '"' && raw[^1] == '"') return Clean(raw[1..^1]);
        if (raw.Length is > 0 and <= 64 && raw.Length % 2 == 0 && HexOnly().IsMatch(raw))
            try { return Clean(new UTF8Encoding(false, true).GetString(Convert.FromHexString(raw))); }
            catch (Exception ex) when (ex is ArgumentException or FormatException) { return "hex:" + raw.ToLowerInvariant(); }
        return raw.Equals("<unknown ssid>", StringComparison.OrdinalIgnoreCase) || raw.Equals("null", StringComparison.OrdinalIgnoreCase) ? "" : Clean(raw);
    }

    /// <summary>Control characters out of a phone-written name, so a crafted SSID cannot forge a line in a table or log.</summary>
    private static string Clean(string s) => s.Length > 256 ? Clean(s[..256]) : new string(s.Select(c => char.IsControl(c) && c != '\n' ? '?' : c).ToArray());

    private static string? Canon(string? s) => s?.Trim().ToLowerInvariant() switch
    {
        null or "" => null,
        "open" or "none" => "Open",
        "owe" => "Enhanced Open (OWE)",
        "wep" => "WEP",
        var k when k.Contains("sae") || k.Contains("wpa3") && !k.Contains("eap") && !k.Contains("enterprise") => "WPA3-Personal",
        var k when k.Contains("eap") || k.Contains("enterprise") => "Enterprise (802.1X)",
        var k when k.Contains("psk") => "WPA/WPA2-Personal",
        var k => k.Length <= 40 ? k : k[..40],
    };

    private static string? CanonKeyMgmt(string keyMgmt)
    {
        var k = keyMgmt.Trim().ToUpperInvariant();
        if (k.Length == 0) return null;
        if (k.Contains("WPA_EAP") || k.Contains("IEEE8021X")) return "Enterprise (802.1X)";
        if (k.Contains("SAE")) return "WPA3-Personal";
        if (k.Contains("OWE")) return "Enhanced Open (OWE)";
        if (k.Contains("PSK")) return "WPA/WPA2-Personal";
        if (k == "NONE") return "Open";
        return Canon(k.ToLowerInvariant());
    }

    public static Fact ToFact(string moduleId, Net n) => PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
    {
        ["ssid"] = n.Ssid,
        ["security"] = n.Security,
        ["hidden_network"] = n.Hidden is { } h ? (h ? "yes" : "no") : null,
        ["saved_by"] = n.SavedBy,
        ["last_updated_by"] = n.UpdatedBy,
        ["last_connected_utc"] = n.LastConnectedUtc,
        ["created_utc"] = n.CreatedUtc,
        ["created_phone_local"] = n.CreatedLocal is null ? null : n.CreatedLocal + " (the phone's local time; the year is not recorded)",
        ["ever_connected"] = n.EverConnected is { } e ? (e ? "yes" : "no") : null,
        ["mac_randomization"] = n.MacRandomization,
        ["private_mac_address"] = n.Mac,
        ["metered"] = n.Metered,
        ["ip_settings"] = n.IpSettings,
        ["bssid"] = n.Bssid,
        ["network_id"] = n.NetworkId,
        ["sources"] = string.Join("; ", n.Sources),
        ["record_count"] = n.Records.ToString(CultureInfo.InvariantCulture),
        ["source"] = "adb shell",
    });

    [GeneratedRegex(@"^\s*(?<i>-?\d+)\s+(?<s>.+?)\s{2,}(?<k>\S.*?)\s*$")]
    private static partial Regex ListRow();

    [GeneratedRegex(@"^\s{0,2}(?:Network:\s*)?ID:\s*(?<i>-?\d+)\s+SSID:\s*(?:(?<s>.*)\s+PROVIDER-NAME:|(?<s>.*)\s+BSSID:)")]
    private static partial Regex HeaderLine();

    [GeneratedRegex(@"^[0-9A-Fa-f]+$")]
    private static partial Regex HexOnly();
}
