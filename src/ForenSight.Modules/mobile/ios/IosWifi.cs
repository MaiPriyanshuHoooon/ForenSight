using System.Globalization;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// iPhone Wi-Fi networks from the backup's property lists (RFU / Gateway #27 Phase 4). One row per network (SSID) across the known-networks list (iOS 14+, the same format as
/// macOS, parsed by <see cref="MacWifiKnownNetworks"/>), the removed-networks list (networks taken off the phone) and the private-address list. The Wi-Fi password is not in any of
/// these lists; it is read from the keychain-backup.plist of the encrypted backup (<see cref="IosKeychainWifi"/>) and added as a <c>password</c> column. The legacy <c>com.apple.wifi.plist</c> holds settings, not a network list, and the nearby-recommended list is the system's own suggestion list:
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
        public byte[] Bytes = Array.Empty<byte>();
        public MacWifiKnownNetworks.WifiHistory? History;
        public bool Saved, Removed, Hidden;
        public string? Password;
        public string? SavedSecurity, RemovedSecurity, Captive, Mac;
        public DateTimeOffset? RemovedAt;
        public SortedSet<string> Bssids = new(StringComparer.Ordinal);
        public List<(string? Bssid, string Lat, string Lon, DateTimeOffset? At)> Places = new();
        public int Records;
    }

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const long PlistCap = IosBackup.PlistCap;

    /// <summary>Zero-padded lowercase xx:xx:xx:xx:xx:xx, or null for any other shape (iOS may write a pair without its leading zero).</summary>
    internal static string? NormBssid(string? raw)
    {
        var parts = raw?.Split(':', '-');
        if (parts is not { Length: 6 } || parts.Any(x => x.Length is < 1 or > 2 || !x.All(Uri.IsHexDigit)))
            return null;
        return string.Join(':', parts.Select(x => x.PadLeft(2, '0').ToLowerInvariant()));
    }

    public static (List<Fact> Facts, string Disclosure) Read(IosBackup backup, string moduleId, CancellationToken ct = default)
    {
        var rows = new Dictionary<string, Row>(StringComparer.Ordinal);
        var notes = new List<string>();
        var gaps = new List<string>();
        var badBssid = 0;
        // one network = one row, keyed on the raw SSID bytes so a name that is not valid UTF-8 never merges with another
        Row Get(byte[] bytes, string display)
        {
            var key = Convert.ToHexString(bytes);
            return rows.TryGetValue(key, out var r) ? r : rows[key] = new Row { Ssid = display, Bytes = bytes };
        }
        void AddBssid(Row row, string? raw)
        {
            if (string.IsNullOrEmpty(raw))
                return;
            if (NormBssid(raw) is { } b)
                row.Bssids.Add(b);
            else
                badBssid++;
        }
        static string? Captive(Dictionary<string, object?> e) =>
            (e.GetValueOrDefault("CaptiveProfile") as Dictionary<string, object?>)?.GetValueOrDefault("CaptiveNetwork") is true ? "yes" : null;
        static byte[] SsidBytes(Dictionary<string, object?> e, string ssid) =>
            e.GetValueOrDefault("SSID") is byte[] { Length: > 0 } b ? b : Encoding.UTF8.GetBytes(ssid);

        Dictionary<string, object?>? Load(string domain, string path, string label)
        {
            if (backup.Extract(domain, path, "iPhone Wi-Fi networks") is not { } file)
            {
                notes.Add($"{label}: not in the backup");
                return null;
            }
            try
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream, PlistCap)) is Dictionary<string, object?> root)
                    return root;
                gaps.Add($"{label}: not a dictionary, not parsed");
            }
            catch (InvalidDataException)
            {
                gaps.Add($"{label}: larger than the {PlistCap / (1024 * 1024)} MiB size cap, not read");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                gaps.Add($"{label}: unreadable ({ex.GetType().Name})");
            }
            return null;
        }

        // ---- known networks ----
        long knownEntries = 0, noAdded = 0, noSecurity = 0, noUser = 0, noSystem = 0, knownSkipped = 0;
        if (Load(SystemDomain, Known, "known networks") is { } known)
            foreach (var (key, value) in known)
            {
                ct.ThrowIfCancellationRequested();
                if (value is not Dictionary<string, object?> e || MacWifiKnownNetworks.ResolveSsid(key, e) is not { } ssid)
                {
                    knownSkipped++;
                    continue;
                }
                knownEntries++;
                noAdded += e.ContainsKey("AddedAt") ? 0 : 1;
                noSecurity += e.ContainsKey("SupportedSecurityTypes") ? 0 : 1;
                noUser += e.ContainsKey("JoinedByUserAt") ? 0 : 1;
                noSystem += e.ContainsKey("JoinedBySystemAt") ? 0 : 1;
                var row = Get(SsidBytes(e, ssid), ssid);
                row.Saved = true;
                row.Records++;
                row.History = MacWifiKnownNetworks.ReadEntry(ssid, e);
                row.SavedSecurity = row.History.SecurityType;
                row.Hidden = row.History.Hidden == true;
                row.Captive = Captive(e);
                var os = e.GetValueOrDefault("__OSSpecific__") as Dictionary<string, object?>;
                AddBssid(row, os?.GetValueOrDefault("BSSID") as string);
                row.Mac = MacText((os?.GetValueOrDefault("PRIVATE_MAC_ADDRESS") as Dictionary<string, object?>)?.GetValueOrDefault("PRIVATE_MAC_ADDRESS_VALUE") as byte[]);
                if (e.GetValueOrDefault("BSSList") is List<object?> list)
                    foreach (var item in list.OfType<Dictionary<string, object?>>())
                    {
                        var bssid = item.GetValueOrDefault("BSSID") as string;
                        AddBssid(row, bssid);
                        // the phone's recorded position when it associated with this access point
                        if (item.GetValueOrDefault("Location") is Dictionary<string, object?> loc
                            && IosParsers.PhotoCoordinates(Num(loc, "LocationLatitude"), Num(loc, "LocationLongitude")) is { Lat: { } lat, Lon: { } lon })
                            row.Places.Add((NormBssid(bssid), lat, lon, item.GetValueOrDefault("LastAssociatedAt") as DateTimeOffset? ?? loc.GetValueOrDefault("LocationTimestamp") as DateTimeOffset?));
                    }
            }
        if (knownSkipped > 0)
            gaps.Add($"known networks: {knownSkipped} entr{(knownSkipped == 1 ? "y" : "ies")} skipped (not a dictionary, or no SSID)");
        if (knownEntries > 0 && (noAdded > 0 || noSecurity > 0))
            gaps.Add($"known networks: {noAdded} entr{(noAdded == 1 ? "y" : "ies")} without AddedAt, {noSecurity} without SupportedSecurityTypes (those fields are empty)");
        if (knownEntries > 0 && noUser == knownEntries)
            gaps.Add($"known networks: none of {knownEntries} entr{(knownEntries == 1 ? "y" : "ies")} has JoinedByUserAt (no join is attributed to the owner)");
        if (knownEntries > 0 && noSystem == knownEntries)
            gaps.Add($"known networks: none of {knownEntries} entr{(knownEntries == 1 ? "y" : "ies")} has JoinedBySystemAt");

        // ---- removed networks ----
        long removedEntries = 0, noRemovedAt = 0, removedSkipped = 0;
        if (Load("HomeDomain", Removed, "removed networks") is { } removed)
            foreach (var (key, value) in removed)
            {
                ct.ThrowIfCancellationRequested();
                if (value is not Dictionary<string, object?> e || MacWifiKnownNetworks.ResolveSsid(key, e) is not { } ssid)
                {
                    removedSkipped++;
                    continue;
                }
                removedEntries++;
                noRemovedAt += e.GetValueOrDefault("RemovedAt") is DateTimeOffset ? 0 : 1;
                var row = Get(SsidBytes(e, ssid), ssid);
                row.Records++;
                row.Removed = true;
                row.RemovedAt = e.GetValueOrDefault("RemovedAt") as DateTimeOffset?;
                row.RemovedSecurity = e.GetValueOrDefault("SupportedSecurityTypes") as string;
                row.Captive ??= Captive(e);
            }
        if (removedSkipped > 0)
            gaps.Add($"removed networks: {removedSkipped} entr{(removedSkipped == 1 ? "y" : "ies")} skipped (not a dictionary, or no SSID)");
        if (noRemovedAt > 0)
            gaps.Add($"removed networks: {noRemovedAt} entr{(noRemovedAt == 1 ? "y" : "ies")} without RemovedAt (no removal time)");

        // ---- private addresses: only the joined-network list names a person's network; a scanned-only list is the phone listening ----
        long privateJoined = 0, privateOnly = 0;
        if (Load(SystemDomain, PrivateMac, "private-address networks") is { } priv)
            foreach (var (listKey, listValue) in priv)
            {
                var count = (listValue as List<object?>)?.Count ?? 0;
                if (!listKey.Contains("joined", StringComparison.OrdinalIgnoreCase))
                {
                    notes.Add($"private-address list '{listKey}': {count:N0} entr{(count == 1 ? "y" : "ies")}{(listKey.Contains("scanned", StringComparison.OrdinalIgnoreCase) ? ", networks only scanned, not emitted" : ", not a recognised list, not emitted")}");
                    if (!listKey.Contains("scanned", StringComparison.OrdinalIgnoreCase))
                        gaps.Add($"private-address networks: unrecognised list '{listKey}'");
                    continue;
                }
                foreach (var item in (listValue as List<object?>)?.OfType<Dictionary<string, object?>>() ?? Enumerable.Empty<Dictionary<string, object?>>())
                {
                    ct.ThrowIfCancellationRequested();
                    var bytes = item.GetValueOrDefault("SSID") is byte[] { Length: > 0 } sb ? sb : item.GetValueOrDefault("SSID_STR") is string str && str.Length > 0 ? Encoding.UTF8.GetBytes(str) : null;
                    if (bytes is null)
                        continue;
                    privateJoined++;
                    privateOnly += rows.ContainsKey(Convert.ToHexString(bytes)) ? 0 : 1;
                    var row = Get(bytes, Display(bytes));
                    row.Records++;
                    row.Mac ??= MacText((item.GetValueOrDefault("PRIVATE_MAC_ADDRESS") as Dictionary<string, object?>)?.GetValueOrDefault("PRIVATE_MAC_ADDRESS_VALUE") as byte[]);
                    AddBssid(row, item.GetValueOrDefault("BSSID") as string);
                }
            }

        // ---- lists that are not a person's act: read only to say what they held ----
        if (Load(SystemDomain, Legacy, "legacy Wi-Fi settings") is { } legacy)
            notes.Add($"legacy Wi-Fi settings: {legacy.Count} setting{(legacy.Count == 1 ? "" : "s")}, {(legacy.GetValueOrDefault("List of known networks") is List<object?> l ? l.Count : 0)} network(s) listed, not emitted");
        if (Load("HomeDomain", Nearby, "nearby-recommended networks") is { } nearby)
            notes.Add($"nearby-recommended networks: {nearby.Count} entr{(nearby.Count == 1 ? "y" : "ies")}, the system's own suggestions, not emitted");

        // ---- removals: the plist names no actor, so say how they cluster instead of guessing ----
        var times = rows.Values.Where(r => r.RemovedAt is not null).Select(r => r.RemovedAt!.Value.UtcDateTime).OrderBy(t => t).ToList();
        var sameMinute = times.GroupBy(t => t.Ticks / TimeSpan.TicksPerMinute).ToDictionary(g => g.Key, g => g.Count());
        if (times.Count >= 5)
        {
            var best = 0;
            for (int i = 0, j = 0; i < times.Count; i++)
            {
                while (times[i] - times[j] > TimeSpan.FromHours(1))
                    j++;
                best = Math.Max(best, i - j + 1);
            }
            if (best * 2 >= times.Count)
                notes.Add($"{best:N0} of {times.Count:N0} removals within one hour; the list records no actor (a Reset Network Settings, a restore or an OS migration would produce this)");
        }
        if (badBssid > 0)
            gaps.Add($"{badBssid} access-point address{(badBssid == 1 ? "" : "es")} not in xx:xx:xx:xx:xx:xx form, left out");

        // ---- saved passwords + wallet keychain items: read in clear text from the encrypted backup's keychain ----
        var (pwLine, walletFacts, walletLine) = ReadPasswords(backup, moduleId, rows, ct);

        var facts = rows.Values.OrderByDescending(r => r.History?.LastConnectedUtc ?? r.RemovedAt ?? DateTimeOffset.MinValue).ThenBy(r => r.Ssid, StringComparer.Ordinal)
            .Select(r =>
            {
                var places = r.Places.OrderByDescending(p => p.At ?? DateTimeOffset.MinValue).ToList();
                var newest = places.Count > 0 ? places[0] : default;
                var removedWith = r.RemovedAt is { } ra && sameMinute.GetValueOrDefault(ra.UtcDateTime.Ticks / TimeSpan.TicksPerMinute) is > 1 and var n ? $"removed in the same minute as {n - 1:N0} other network(s)" : null;
                string? lossy = null;
                try { StrictUtf8.GetString(r.Bytes); }
                catch (DecoderFallbackException) { lossy = Convert.ToHexString(r.Bytes).ToLowerInvariant(); }
                return PhoneFacts.Make(moduleId, Sub, new Dictionary<string, string?>
                {
                    ["ssid"] = r.Ssid,
                    ["ssid_hex"] = lossy,
                    ["name_warning"] = IosParsers.HiddenCharWarning(r.Ssid),
                    ["status"] = r.Saved ? "Saved on the phone" : r.Removed ? "Removed from the phone's list" : "Private-address record only",
                    ["security_type"] = r.SavedSecurity is { } a && r.RemovedSecurity is { } b && a != b ? $"{a} (saved); {b} (when removed)" : r.SavedSecurity ?? r.RemovedSecurity,
                    ["bssid"] = r.Bssids.Count > 0 ? string.Join("; ", r.Bssids) : null,
                    ["first_seen_utc"] = Iso(r.History?.FirstSeenUtc),
                    ["last_connected_utc"] = Iso(r.History?.LastConnectedUtc),
                    ["connect_mode"] = r.History?.ConnectMode,
                    ["user_joined_utc"] = Iso(r.History?.UserJoinedUtc),
                    ["auto_joined_utc"] = Iso(r.History?.AutoJoinedUtc),
                    ["how_it_was_added"] = r.History?.AddReason,
                    ["hidden_network"] = r.Hidden ? "yes" : null,
                    ["password"] = r.Password,
                    ["captive_portal"] = r.Captive,
                    ["removed_utc"] = Iso(r.RemovedAt),
                    ["removed_with_others"] = removedWith,
                    ["gps_latitude"] = places.Count > 0 ? newest.Lat : null,
                    ["gps_longitude"] = places.Count > 0 ? newest.Lon : null,
                    ["location_utc"] = Iso(places.Count > 0 ? newest.At : null),
                    ["locations"] = places.Count > 0 ? string.Join("; ", places.Select(p => $"{p.Bssid ?? "unknown access point"} @ {p.Lat},{p.Lon}{(p.At is { } t ? $" ({PhoneFacts.Utc(t)})" : "")}")) : null,
                    ["private_mac_address"] = r.Mac,
                    ["record_count"] = r.Records.ToString(CultureInfo.InvariantCulture),
                    ["source"] = IosParsers.Source,
                });
            }).ToList();
        facts.AddRange(walletFacts);

        var line = $"iPhone Wi-Fi networks: {facts.Count - walletFacts.Count:N0} network{(facts.Count - walletFacts.Count == 1 ? "" : "s")} — {knownEntries:N0} saved, {removedEntries:N0} removed from the list, {privateJoined:N0} joined private-address record{(privateJoined == 1 ? "" : "s")} ({privateOnly:N0} naming no other list). " +
                   pwLine + " " + string.Join("; ", notes.Concat(gaps.Select(g => "Schema not recognised: " + g))) + ". " + walletLine;
        return (facts, line);
    }

    private static (string PwLine, List<Fact> WalletFacts, string WalletLine) ReadPasswords(IosBackup backup, string moduleId, Dictionary<string, Row> rows, CancellationToken ct)
    {
        const string who = "Wi-Fi passwords: ";
        const string walletWho = "iPhone wallet keychain: ";
        var noWallet = walletWho + "no backup keychain to read.";
        if (backup.Decryptor is not { } dec)
            return (who + "not read (the backup is not encrypted, so it holds no keychain).", new List<Fact>(), noWallet);
        if (backup.Extract("KeychainDomain", "keychain-backup.plist", "iPhone Wi-Fi passwords") is not { } file)
            return (who + "not read (keychain-backup.plist is not in the backup).", new List<Fact>(), noWallet);
        try
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
            var res = IosKeychainWifi.Read(BoundedFileReader.ReadAllBytesCapped(stream, KeychainCap), dec, ct);
            var matched = 0;
            foreach (var (key, pw) in res.Passwords)
                if (rows.TryGetValue(key, out var row)) { row.Password = pw; matched++; }
            var pwLine = $"{who}read in clear text from the encrypted backup's keychain: {matched:N0} network{(matched == 1 ? "" : "s")} with a password, {res.Passwords.Count - matched:N0} saved password{(res.Passwords.Count - matched == 1 ? "" : "s")} with no matching network, " +
                   $"{res.NotDecryptable:N0} of {res.Items:N0} keychain items not decryptable from a backup (this-device-only protection; what they hold, including any Wi-Fi password or wallet recovery phrase, is unknown){(res.Malformed > 0 ? $", {res.Malformed:N0} unreadable" : "")}.";
            var walletFacts = res.WalletSecrets.Select(w => WalletFact(moduleId, w)).ToList();
            var phrases = walletFacts.Count(f => f.Fields.GetValueOrDefault("seed_phrase") is not null);
            var walletLine = res.WalletItems == 0
                ? walletWho + "no wallet-app items found in the backup keychain (a wallet storing its recovery phrase with this-device-only protection is among the items not decryptable from a backup)."
                : $"{walletWho}{res.WalletItems:N0} wallet-app keychain item{(res.WalletItems == 1 ? "" : "s")} read from the backup, {phrases:N0} a recovery phrase; shown in full in Keys & Secrets. Items with this-device-only protection are not decryptable from a backup.";
            return (pwLine, walletFacts, walletLine);
        }
        catch (InvalidDataException)
        {
            return (who + $"not read (keychain-backup.plist is larger than the {KeychainCap / (1024 * 1024)} MiB size cap).", new List<Fact>(), walletWho + "not read (keychain over the size cap).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (who + $"not read (keychain unreadable: {ex.GetType().Name}).", new List<Fact>(), walletWho + $"not read ({ex.GetType().Name}).");
        }
    }

    // A wallet-app recovery phrase or private key found in the iPhone keychain, emitted as the same
    // Wallet Contents sub-artifact the laptop parse uses so Keys & Secrets renders it identically.
    private static Fact WalletFact(string moduleId, IosKeychainWifi.WalletSecret w)
    {
        var looksMnemonic = IosKeychainWifi.LooksLikeMnemonic(w.Secret);
        return PhoneFacts.Make(moduleId, "Wallet Contents", new Dictionary<string, string?>
        {
            ["app"] = w.App,
            ["path"] = "iPhone keychain (from the encrypted backup)",
            ["wallet_format"] = "ios_keychain",
            ["keychain_service"] = w.Service.Length > 0 ? w.Service : null,
            ["keychain_account"] = w.Account.Length > 0 ? w.Account : null,
            ["keychain_access_group"] = w.AccessGroup.Length > 0 ? w.AccessGroup : null,
            ["has_seed_phrase"] = looksMnemonic ? "True" : null,
            ["seed_phrase"] = looksMnemonic ? w.Secret : null,
            ["keychain_secret"] = looksMnemonic ? null : w.Secret,
            ["decryption_source"] = "ios_keychain",
            ["source"] = IosParsers.Source,
        });
    }

    private const long KeychainCap = 128 * 1024 * 1024;

    private static string Display(byte[] bytes) => Encoding.UTF8.GetString(bytes);

    private static string? Iso(DateTimeOffset? t) => t is { } v ? PhoneFacts.Utc(v) : null;

    private static double? Num(Dictionary<string, object?> d, string key) => d.GetValueOrDefault(key) switch { double v => v, long v => v, _ => null };

    private static string? MacText(byte[]? b) => b is { Length: 6 } ? string.Join(':', b.Select(x => x.ToString("x2", CultureInfo.InvariantCulture))) : null;
}
