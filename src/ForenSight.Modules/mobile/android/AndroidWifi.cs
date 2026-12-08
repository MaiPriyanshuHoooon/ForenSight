using System.Globalization;
using ForenSight.Core;
using System.Text;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Saved Wi-Fi networks from two ADB reads — <c>cmd wifi list-networks</c> (Android 11+) and the "Configured networks" section of
/// <c>dumpsys wifi</c> — merged to one row per network. Formats are taken from AOSP (WifiShellCommand list-networks printf,
/// WifiConfiguration.toString, WifiConfigManager.dump markers; android-10 to android-15 and main). Both outputs are phone-written
/// text: parsed defensively, only the Configured-networks section of dumpsys is read, and a Wi-Fi password is never read into a row.
/// UNVERIFIED ON HARDWARE.
/// </summary>
internal static partial class AndroidWifi
{
    public const string SubArtifact = "Android Wi-Fi Networks";
    private const int MaxBlockLines = 200, MaxNetworks = 5000;
    private const string SectionBegin = "WifiConfigManager - Configured networks Begin ----", SectionEnd = "WifiConfigManager - Configured networks End ----";
    // WifiConfiguration.SECURITY_TYPE_NAMES, longest first so "wpa3 enterprise 192-bit" is not read as "wpa3 enterprise".
    private const string SecTokens = @"wpa3 enterprise 192-bit|wpa3 enterprise|wpa2-enterprise|wpa2-psk|wpa3-sae|passpoint r1/r2|passpoint r3|wapi-psk|wapi-cert|open|wep|owe|dpp|unknown";
    private static readonly Regex SecToken = new($@"(?<t>{SecTokens})(?<auto>\^)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex KnownListRow = new($@"^\s*(?<i>-?\d+)\s+(?<s>.*?)\s+(?<k>(?:{SecTokens})\^?(?:/(?:{SecTokens})\^?)*)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex PasswordLike = new(@"(?<k>(?:\bPSK(?:/SAE)?|preSharedKey|sae_password|wepKeys?\d?)\s*[:=]\s*|\bpassword(?:\s*[:=]\s*|\s+))(?<v>""[^""]*""|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal sealed class Net
    {
        public string Ssid = "";
        public string? Password, Identity, RawSsid, Security, Bssid, SavedBy, UpdatedBy, LastConnectedLocal, Mac, Metered, IpSettings, MacRandomization, NetworkId;
        public bool? Hidden, EverConnected;
        public bool NotUsers; // Passpoint / carrier / app suggestion / ephemeral — not a network the person joined
        public int Records = 1;
        public SortedSet<string> Sources = new(StringComparer.Ordinal);
    }

    public sealed record Result(List<Net> Networks, int ListRows, int DumpRows, int NotUsers, int PasswordLinesRedacted, string? Unrecognised, int DumpOnly = 0, bool DumpSection = false);

    /// <summary>Both outputs → merged networks. <paramref name="unrecognised"/> quotes a trimmed sample when a non-empty output yielded nothing.</summary>
    public static Result Parse(string? listOutput, string? dumpsysOutput)
    {
        var list = ParseList(listOutput);
        var dump = ParseDumpsys(dumpsysOutput, out var redacted, out var section);
        var listOk = list.Count > 0 || (listOutput is not null && NoNetworks().IsMatch(listOutput));
        var merged = new List<Net>(list);
        var dumpOnly = 0;
        foreach (var n in dump)
        {
            var hit = merged.FirstOrDefault(m => Same(m, n));
            if (hit is not null) Fold(hit, n);
            else if (listOk) dumpOnly++; // list-networks answered: dumpsys only enriches what it listed
            else if (merged.Count < MaxNetworks) merged.Add(n);
        }
        var users = merged.Where(m => !m.NotUsers).ToList();
        string? unrec = null;
        if (merged.Count == 0 && dumpOnly == 0 && !listOk && !section && (Sample(listOutput) is not null || Sample(dumpsysOutput) is not null))
            unrec = $"cmd wifi list-networks: \"{Sample(listOutput) ?? "(empty)"}\"; dumpsys wifi: \"{Sample(dumpsysOutput) ?? "(empty)"}\"";
        return new Result(users, list.Count, dump.Count, merged.Count - users.Count, redacted, unrec, dumpOnly, section);
    }

    // Network ids are unique per phone; the SSID check stops a forged header from enriching someone else's network.
    private static bool Same(Net m, Net n) => m.NetworkId == n.NetworkId && (m.Ssid == n.Ssid || m.Ssid.Equals(n.RawSsid, StringComparison.OrdinalIgnoreCase) || n.Ssid.Equals(m.RawSsid, StringComparison.OrdinalIgnoreCase));

    private static string? Sample(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var t = Clean(Redact(s.Trim().Replace('\n', ' ').Replace('\r', ' ')));
        return t.Length > 120 ? t[..120] + "…" : t;
    }

    /// <summary>Wi-Fi password-like values replaced by a marker, for any phone text that is quoted into the footprint.</summary>
    public static string Redact(string s) => PasswordLike.Replace(s, m => IsBenign(m.Groups["v"].Value) ? m.Value : m.Groups["k"].Value + "<redacted>");

    private static bool IsBenign(string v) => v is "*" or "null" or "<none>" or "\"\"" or "none" or "<removed>" or "<redacted>";

    private static void Fold(Net a, Net b)
    {
        a.Records += b.Records;
        a.Security ??= b.Security; a.Bssid ??= b.Bssid; a.SavedBy ??= b.SavedBy; a.UpdatedBy ??= b.UpdatedBy;
        a.LastConnectedLocal ??= b.LastConnectedLocal; a.Mac ??= b.Mac; a.Metered ??= b.Metered; a.IpSettings ??= b.IpSettings;
        a.MacRandomization ??= b.MacRandomization; a.NetworkId ??= b.NetworkId; a.Hidden ??= b.Hidden; a.EverConnected ??= b.EverConnected;
        a.NotUsers |= b.NotUsers;
        foreach (var s in b.Sources) a.Sources.Add(s);
    }

    /// <summary>Table from <c>cmd wifi list-networks</c>: header "Network Id      SSID                         Security type", rows <c>%-12d %-32s %-4s</c>.</summary>
    public static List<Net> ParseList(string? text)
    {
        var rows = new List<Net>();
        if (string.IsNullOrWhiteSpace(text))
            return rows;
        var seenHeader = false;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (!seenHeader)
            {
                seenHeader = line.Contains("SSID", StringComparison.Ordinal) && line.Contains("Network Id", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            if (rows.Count >= MaxNetworks) break;
            var m = KnownListRow.Match(line);
            string? secRaw = null;
            if (m.Success) secRaw = m.Groups["k"].Value;
            else if (UnknownListRow().Match(line) is { Success: true } u) m = u;
            else continue;
            var ssid = m.Groups["s"].Value.Trim();
            if (ssid.Length == 0) continue;
            var n = new Net { Ssid = Clean(ssid), Security = secRaw is null ? Canon(m.Groups["k"].Value, false) : Canon(secRaw, true), NetworkId = m.Groups["i"].Value };
            if (secRaw is not null && secRaw.StartsWith("passpoint", StringComparison.OrdinalIgnoreCase)) n.NotUsers = true;
            n.Sources.Add("cmd wifi list-networks");
            rows.Add(n);
        }
        return rows;
    }

    /// <summary>The "Configured networks" section of <c>dumpsys wifi</c> only (never the scan results); one entry per WifiConfiguration block.</summary>
    public static List<Net> ParseDumpsys(string? text, out int passwordLines, out bool sectionFound)
    {
        passwordLines = 0;
        sectionFound = false;
        var rows = new List<Net>();
        if (string.IsNullOrWhiteSpace(text))
            return rows;
        var lines = text.Split('\n');
        int begin = -1, end = -1, begins = 0, ends = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            var t = lines[i].TrimEnd('\r');
            if (t == SectionBegin) { begins++; begin = i; }
            else if (t == SectionEnd) { ends++; end = i; }
        }
        // More than one marker pair means a scanned network name imitated one: the section is ambiguous, so none is read.
        sectionFound = begins == 1 && ends == 1 && begin < end;
        if (!sectionFound)
            return rows;
        for (var i = begin + 1; i < end && rows.Count < MaxNetworks; i++)
        {
            var head = HeaderLine().Match(lines[i].TrimEnd('\r'));
            if (!head.Success) continue;
            var raw = head.Groups["s"].Value;
            var n = new Net { Ssid = DecodeSsid(raw), RawSsid = raw.Trim(), NetworkId = head.Groups["i"].Value };
            n.Sources.Add("dumpsys wifi");
            var body = new StringBuilder();
            var j = i + 1;
            for (; j < end && j - i <= MaxBlockLines; j++)
            {
                var l = lines[j].TrimEnd('\r');
                if (HeaderLine().IsMatch(l)) break;
                body.Append(l).Append('\n');
            }
            i = j - 1;
            ReadBlock(n, head.Groups["r"].Value, body.ToString(), ref passwordLines);
            if (n.Ssid.Length > 0) rows.Add(n);
        }
        return rows;
    }

    /// <summary><paramref name="rest"/> is the header after the SSID (so a crafted name cannot fake its fields); <paramref name="block"/> the lines under it.</summary>
    private static void ReadBlock(Net n, string rest, string block, ref int passwordLines)
    {
        n.Hidden = Bool(rest, @"\bHIDDEN:\s*(true|false)");
        n.EverConnected = Bool(block, @"\bhasEverConnected:\s*(true|false)");
        var bssid = Regex.Match(rest, @"\bBSSID:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
        n.Bssid = bssid.Success ? bssid.Groups[1].Value.ToLowerInvariant() : null;
        var km = Regex.Match(block, @"KeyMgmt:\s*([A-Za-z0-9_+\- ]*?)(?:\s+Protocols:|\r?\n|$)");
        n.Security = km.Success ? CanonKeyMgmt(km.Groups[1].Value) : null;
        n.SavedBy = Who(block, @"\bcname=(\S+)", @"\bcuid=(\d+)");
        n.UpdatedBy = Who(block, @"\blname=(\S+)", @"\bluid=(\d+)");
        if (n.UpdatedBy == n.SavedBy) n.UpdatedBy = null;
        // logTimeOfDay prints the phone's local clock: "MM-dd HH:mm:ss.SSS" (Android 10-14) or an ISO local date-time (15+); no zone either way.
        var lc = Regex.Match(block, @"(?m)^lastConnected:[ \t]*(.+?)[ \t]*$");
        n.LastConnectedLocal = lc.Success && lc.Groups[1].Value.Length <= 40 && !lc.Groups[1].Value.StartsWith('-') ? Clean(lc.Groups[1].Value) : null;
        var mac = Regex.Match(block, @"\bmRandomizedMacAddress:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
        n.Mac = mac.Success && !mac.Groups[1].Value.Equals("02:00:00:00:00:00", StringComparison.Ordinal) ? mac.Groups[1].Value.ToLowerInvariant() : null;
        n.MacRandomization = Regex.Match(block, @"\bmacRandomizationSetting:\s*(\d+)") is { Success: true } mr ? mr.Groups[1].Value switch
        {
            "0" => "Off (the phone's real MAC address is used)", "1" => "On (a persistent private address)", "2" => "On (a new address each connection)", "3" => "Automatic", _ => null
        } : null;
        // meteredOverride is printed only when not NONE; meteredHint is a bare flag word.
        var mo = Regex.Match(block, @"\bmeteredOverride[ =:]\s*(\d+)");
        n.Metered = mo.Success && mo.Groups[1].Value is "1" ? "Yes (set by the user)" : mo.Success && mo.Groups[1].Value is "2" ? "No (set by the user)"
            : Flag(block, "meteredHint") ? "Yes (detected)" : null;
        var ip = Regex.Match(block, @"(?m)^IP assignment:\s*(\w+)").Groups[1].Value;
        var proxy = Regex.Match(block, @"(?m)^Proxy settings:\s*(\w+)").Groups[1].Value;
        var parts = new List<string>();
        if (ip.Equals("STATIC", StringComparison.OrdinalIgnoreCase)) parts.Add("static IP address");
        if (proxy.Length > 0 && !proxy.Equals("NONE", StringComparison.OrdinalIgnoreCase) && !proxy.Equals("UNASSIGNED", StringComparison.OrdinalIgnoreCase)) parts.Add($"proxy ({proxy.ToLowerInvariant()})");
        n.IpSettings = parts.Count > 0 ? string.Join(" + ", parts) : null;
        // Passpoint (a real FQDN), carrier-provisioned (CarrierId > 0; -1 is unknown), app suggestions, specifier and ephemeral networks are not ones the person joined.
        var fqdn = Regex.Match(rest, @"\bFQDN:\s*(\S+)");
        var carrier = Regex.Match(rest, @"CarrierId:\s*(-?\d+)");
        n.NotUsers = (fqdn.Success && !fqdn.Groups[1].Value.Equals("null", StringComparison.OrdinalIgnoreCase))
            || (carrier.Success && long.TryParse(carrier.Groups[1].Value, out var c) && c > 0)
            || Flag(block, "ephemeral") || Flag(block, "carrierMerged") || Flag(block, "fromWifiNetworkSuggestion") || Flag(block, "fromWifiNetworkSpecifier");
        foreach (Match m in PasswordLike.Matches(block))
            if (!IsBenign(m.Groups["v"].Value))
                passwordLines++;
    }

    // A bare flag word in WifiConfiguration.toString's flag line, not text inside a quoted value.
    private static bool Flag(string block, string word) => Regex.IsMatch(block, $@"(?m)(?<=^|[ ]){word}(?=[ ]|$)");

    private static bool? Bool(string s, string pattern) => Regex.Match(s, pattern, RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value.Equals("true", StringComparison.OrdinalIgnoreCase) : null;

    private static string? Who(string block, string namePattern, string uidPattern)
    {
        var name = Regex.Match(block, namePattern).Groups[1].Value;
        if (name.Length > 0 && !name.Equals("null", StringComparison.OrdinalIgnoreCase) && name.Length <= 256) return Clean(name);
        var uid = Regex.Match(block, uidPattern).Groups[1].Value;
        return uid.Length is > 0 and <= 10 ? (uid == "1000" ? "Android system (uid 1000)" : $"app with uid {uid}") : null;
    }

    internal static string DecodeSsid(string raw)
    {
        raw = raw.Trim();
        if (raw.Length >= 2 && raw[0] == '"' && raw[^1] == '"') return Clean(raw[1..^1]);
        if (raw.Length is > 0 and <= 64 && raw.Length % 2 == 0 && HexOnly().IsMatch(raw))
            try { return Clean(new UTF8Encoding(false, true).GetString(Convert.FromHexString(raw))); }
            catch (Exception ex) when (ex is ArgumentException or FormatException) { return "hex:" + raw.ToLowerInvariant(); }
        return raw.Equals("<unknown ssid>", StringComparison.OrdinalIgnoreCase) || raw.Equals("null", StringComparison.OrdinalIgnoreCase) ? "" : Clean(raw);
    }

    /// <summary>Control, line-break and Unicode format characters (e.g. U+202E) out of a phone-written name, so a crafted SSID cannot forge a line or flip text direction.</summary>
    private static string Clean(string s)
    {
        if (s.Length > 256) s = s[..256];
        return new string(s.Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator ? '?' : c).ToArray());
    }

    /// <summary>A security token (list-networks name, or the raw column for the unknown path) → the canonical name dumpsys also produces.</summary>
    private static string? Canon(string? raw, bool known)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        if (!known) return "Unknown (raw: " + Clean(raw.Trim().Length > 40 ? raw.Trim()[..40] : raw.Trim()) + ")";
        // "wpa2-psk/wpa3-sae^": the "^" marks the entry the phone added by auto-upgrade, so the first unmarked one is what was saved.
        var tokens = SecToken.Matches(raw).Where(m => m.Value.Length > 0).ToList();
        var pick = tokens.FirstOrDefault(m => !m.Groups["auto"].Success) ?? tokens.FirstOrDefault();
        return pick is null ? "Unknown (raw: " + Clean(raw.Trim().Length > 40 ? raw.Trim()[..40] : raw.Trim()) + ")" : pick.Groups["t"].Value.ToLowerInvariant() switch
        {
            "open" => "Open",
            "wep" => "WEP",
            "wpa2-psk" => "WPA/WPA2-Personal",
            "wpa3-sae" => "WPA3-Personal",
            "owe" => "Enhanced Open (OWE)",
            "wpa2-enterprise" or "wpa3 enterprise" or "wpa3 enterprise 192-bit" => "Enterprise (802.1X)",
            "wapi-psk" => "WAPI-Personal",
            "wapi-cert" => "WAPI-Certificate",
            "dpp" => "DPP",
            var p when p.StartsWith("passpoint") => "Passpoint",
            _ => "Unknown (raw: unknown)",
        };
    }

    // KeyMgmt.strings from WifiConfiguration; the first KeyMgmt line is the legacy bitset of the first security entry.
    private static string? CanonKeyMgmt(string keyMgmt)
    {
        var k = keyMgmt.Trim().ToUpperInvariant();
        if (k.Length == 0) return null;
        if (k.Contains("WPA_EAP") || k.Contains("IEEE8021X") || k.Contains("SUITE_B_192") || k.Contains("FT_EAP") || k.Contains("OSEN")) return "Enterprise (802.1X)";
        if (k.Contains("SAE")) return "WPA3-Personal";
        if (k.Contains("OWE")) return "Enhanced Open (OWE)";
        if (k.Contains("WAPI_CERT")) return "WAPI-Certificate";
        if (k.Contains("WAPI_PSK")) return "WAPI-Personal";
        if (k.Contains("PSK")) return "WPA/WPA2-Personal";
        if (k.Contains("DPP")) return "DPP";
        if (k == "NONE") return "Open";
        return "Unknown (raw: " + Clean(k.Length > 40 ? k[..40] : k) + ")";
    }

    public static Fact ToFact(string moduleId, Net n) => PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
    {
        ["ssid"] = n.Ssid,
        ["password"] = n.Password,
        ["enterprise_identity"] = n.Identity,
        ["security"] = n.Security,
        ["hidden_network"] = n.Hidden is { } h ? (h ? "yes" : "no") : null,
        ["saved_by"] = n.SavedBy,
        ["last_updated_by"] = n.UpdatedBy,
        ["last_connected_phone_local"] = n.LastConnectedLocal is null ? null : n.LastConnectedLocal + (Regex.IsMatch(n.LastConnectedLocal, @"^\d{4}-") ? " (the phone's local time)" : " (the phone's local time; the year is not recorded)"),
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

    [GeneratedRegex(@"^\s*(?<i>-?\d+)\s+(?<s>.+?)\s+(?<k>\S+)\s*$")]
    private static partial Regex UnknownListRow();

    [GeneratedRegex(@"^(?:\* |- DSBLE )?ID: (?<i>-?\d+) SSID: (?<s>.*) PROVIDER-NAME: (?<r>.*)$")]
    private static partial Regex HeaderLine();

    [GeneratedRegex(@"^\s*No networks\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase)]
    private static partial Regex NoNetworks();

    [GeneratedRegex(@"^[0-9A-Fa-f]+$")]
    private static partial Regex HexOnly();
}
