using System.Globalization;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// iPhone Wi-Fi networks from the backup's property lists (RFU / Gateway #27 Phase 4). One row per network (SSID) across the known-networks list (iOS 14+, the same format as
/// macOS, parsed by <see cref="MacWifiKnownNetworks"/>), the removed-networks list (networks taken off the phone) and the private-address list. The Wi-Fi password is NOT in any of
/// these (it is in the keychain). The legacy <c>com.apple.wifi.plist</c> holds settings, not a network list, and the nearby-recommended list is the system's own suggestion list:
/// neither is a person's act, so neither is emitted.
/// </summary>
internal static class IosWifi
{
    public const string Sub = "iPhone Wi-Fi Networks";
    private const string Known = "com.apple.wifi.known-networks.plist";
    private const string Removed = "Library/Preferences/com.apple.wifi.removed-networks.plist";
    private const string PrivateMac = "SystemConfiguration/com.apple.wifi-private-mac-networks.plist";
    private const string Legacy = "SystemConfiguration/com.apple.wifi.plist";
    private const string Nearby = "Library/Preferences/com.apple.wifi.nearby-recommended-networks.plist";
    private const string SystemDomain = "SystemPreferencesDomain";

    private sealed class Row
    {
        public required string Ssid;
        public MacWifiKnownNetworks.WifiHistory? History;
        public bool Saved;
        public string? Security, Captive, Mac, LocationLat, LocationLon;
        public DateTimeOffset? RemovedAt, LocationAt;
        public bool Hidden, Removed;
        public SortedSet<string> Bssids = new(StringComparer.Ordinal);
        public int Records;
    }

    public static (List<Fact> Facts, string Disclosure) Read(IosBackup backup, string moduleId)
    {
        var rows = new Dictionary<string, Row>(StringComparer.Ordinal);
        var notes = new List<string>();
        var gaps = new List<string>();
        Row Get(string ssid) => rows.TryGetValue(ssid, out var r) ? r : rows[ssid] = new Row { Ssid = ssid };

        Dictionary<string, object?>? Load(string domain, string path, string label)
        {
            if (backup.Extract(domain, path, "iPhone Wi-Fi networks") is not { } file)
            {
                notes.Add($"{label}: not in the backup");
                return null;
            }
            try
            {
                if (PlistReader.ParseAny(File.ReadAllBytes(file)) is Dictionary<string, object?> root)
                    return root;
                gaps.Add($"{label}: not a dictionary, not parsed");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                gaps.Add($"{label}: unreadable ({ex.GetType().Name})");
            }
            return null;
        }

        // ---- known networks ----
        long knownEntries = 0, noAdded = 0, noSecurity = 0;
        if (Load(SystemDomain, Known, "known networks") is { } known)
            foreach (var (key, value) in known)
            {
                if (value is not Dictionary<string, object?> e || MacWifiKnownNetworks.ResolveSsid(key, e) is not { } ssid)
                    continue;
                knownEntries++;
                noAdded += e.ContainsKey("AddedAt") ? 0 : 1;
                noSecurity += e.ContainsKey("SupportedSecurityTypes") ? 0 : 1;
                var row = Get(ssid);
                row.Saved = true;
                row.Records++;
                row.History = MacWifiKnownNetworks.ReadEntry(ssid, e);
                row.Security = row.History.SecurityType;
                row.Hidden = row.History.Hidden == true;
                row.Captive = (e.GetValueOrDefault("CaptiveProfile") as Dictionary<string, object?>)?.GetValueOrDefault("CaptiveNetwork") is true ? "yes" : null;
                var os = e.GetValueOrDefault("__OSSpecific__") as Dictionary<string, object?>;
                if (os?.GetValueOrDefault("BSSID") is string b0 && b0.Length > 0)
                    row.Bssids.Add(b0);
                row.Mac = MacText((os?.GetValueOrDefault("PRIVATE_MAC_ADDRESS") as Dictionary<string, object?>)?.GetValueOrDefault("PRIVATE_MAC_ADDRESS_VALUE") as byte[]);
                if (e.GetValueOrDefault("BSSList") is List<object?> list)
                    foreach (var item in list.OfType<Dictionary<string, object?>>())
                    {
                        if (item.GetValueOrDefault("BSSID") is string b && b.Length > 0)
                            row.Bssids.Add(b);
                        // the place of the access point the phone most recently associated with
                        if (item.GetValueOrDefault("Location") is Dictionary<string, object?> loc
                            && PlaceAt(item) is { } at && (row.LocationAt is null || at > row.LocationAt)
                            && IosParsers.PhotoCoordinates(Num(loc, "LocationLatitude"), Num(loc, "LocationLongitude")) is { Lat: not null } c)
                        {
                            row.LocationAt = at;
                            row.LocationLat = c.Lat;
                            row.LocationLon = c.Lon;
                        }
                    }
            }
        if (knownEntries > 0 && (noAdded > 0 || noSecurity > 0))
            gaps.Add($"known networks: {noAdded} entr(ies) without AddedAt, {noSecurity} without SupportedSecurityTypes (those fields are empty)");

        // ---- removed networks ----
        long removedEntries = 0, noRemovedAt = 0;
        if (Load("HomeDomain", Removed, "removed networks") is { } removed)
            foreach (var (key, value) in removed)
            {
                if (value is not Dictionary<string, object?> e || MacWifiKnownNetworks.ResolveSsid(key, e) is not { } ssid)
                    continue;
                removedEntries++;
                noRemovedAt += e.GetValueOrDefault("RemovedAt") is DateTimeOffset ? 0 : 1;
                var row = Get(ssid);
                row.Records++;
                row.Removed = true;
                row.RemovedAt = e.GetValueOrDefault("RemovedAt") as DateTimeOffset?;
                row.Security ??= e.GetValueOrDefault("SupportedSecurityTypes") as string;
                row.Captive ??= (e.GetValueOrDefault("CaptiveProfile") as Dictionary<string, object?>)?.GetValueOrDefault("CaptiveNetwork") is true ? "yes" : null;
            }
        if (noRemovedAt > 0)
            gaps.Add($"removed networks: {noRemovedAt} entr(ies) without RemovedAt (no removal time)");

        // ---- private addresses: matched to a network by name; one only here adds a row ----
        long privateEntries = 0, privateOnly = 0;
        if (Load(SystemDomain, PrivateMac, "private-address networks") is { } priv)
            foreach (var item in priv.Values.OfType<List<object?>>().SelectMany(l => l).OfType<Dictionary<string, object?>>())
            {
                var ssid = item.GetValueOrDefault("SSID_STR") as string ?? (item.GetValueOrDefault("SSID") is byte[] { Length: > 0 } sb ? Encoding.UTF8.GetString(sb) : null);
                if (ssid is null)
                    continue;
                privateEntries++;
                privateOnly += rows.ContainsKey(ssid) ? 0 : 1;
                var row = Get(ssid);
                row.Records++;
                row.Mac ??= MacText((item.GetValueOrDefault("PRIVATE_MAC_ADDRESS") as Dictionary<string, object?>)?.GetValueOrDefault("PRIVATE_MAC_ADDRESS_VALUE") as byte[]);
                if (item.GetValueOrDefault("BSSID") is string b && b.Length > 0)
                    row.Bssids.Add(b);
            }

        // ---- lists that are not a person's act: read only to say what they held ----
        var legacy = Load(SystemDomain, Legacy, "legacy Wi-Fi settings");
        if (legacy is not null)
            notes.Add($"legacy Wi-Fi settings: {legacy.Count} setting(s), {(legacy.GetValueOrDefault("List of known networks") is List<object?> l ? l.Count : 0)} network(s) listed, not emitted");
        if (Load("HomeDomain", Nearby, "nearby-recommended networks") is { } nearby)
            notes.Add($"nearby-recommended networks: {nearby.Count} entr(ies), the system's own suggestions, not emitted");

        var facts = rows.Values.OrderByDescending(r => r.History?.LastConnectedUtc ?? r.RemovedAt ?? DateTimeOffset.MinValue).ThenBy(r => r.Ssid, StringComparer.Ordinal)
            .Select(r => PhoneFacts.Make(moduleId, Sub, new Dictionary<string, string?>
            {
                ["ssid"] = r.Ssid,
                ["status"] = r.Saved ? "Saved on the phone" : r.Removed ? "Removed from the phone's list" : "Private-address record only",
                ["security_type"] = r.Security,
                ["bssid"] = r.Bssids.Count > 0 ? string.Join("; ", r.Bssids) : null,
                ["first_seen_utc"] = Iso(r.History?.FirstSeenUtc),
                ["last_connected_utc"] = Iso(r.History?.LastConnectedUtc),
                ["connect_mode"] = r.History?.ConnectMode,
                ["user_joined_utc"] = Iso(r.History?.UserJoinedUtc),
                ["auto_joined_utc"] = Iso(r.History?.AutoJoinedUtc),
                ["how_it_was_added"] = r.History?.AddReason,
                ["hidden_network"] = r.Hidden ? "yes" : null,
                ["captive_portal"] = r.Captive,
                ["removed_utc"] = Iso(r.RemovedAt),
                ["gps_latitude"] = r.LocationLat,
                ["gps_longitude"] = r.LocationLon,
                ["location_utc"] = Iso(r.LocationAt),
                ["private_mac_address"] = r.Mac,
                ["record_count"] = r.Records.ToString(CultureInfo.InvariantCulture),
                ["source"] = IosParsers.Source,
            })).ToList();

        var line = $"iPhone Wi-Fi networks: {facts.Count:N0} network(s) — {knownEntries:N0} saved, {removedEntries:N0} removed from the list, {privateEntries:N0} private-address record(s) ({privateOnly:N0} naming no other list). " +
                   "The Wi-Fi password is not in these lists (it is in the keychain). " + string.Join("; ", notes.Concat(gaps.Select(g => "SCHEMA NOT RECOGNISED — " + g))) + ".";
        return (facts, line);
    }

    private static string? Iso(DateTimeOffset? t) => t is { } v ? PhoneFacts.Utc(v) : null;

    private static DateTimeOffset? PlaceAt(Dictionary<string, object?> bss) =>
        (bss.GetValueOrDefault("Location") as Dictionary<string, object?>)?.GetValueOrDefault("LocationTimestamp") as DateTimeOffset?;

    private static double? Num(Dictionary<string, object?> d, string key) => d.GetValueOrDefault(key) switch { double v => v, long v => v, _ => null };

    private static string? MacText(byte[]? b) => b is { Length: 6 } ? string.Join(':', b.Select(x => x.ToString("x2", CultureInfo.InvariantCulture))) : null;
}
