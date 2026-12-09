using System.Globalization;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Bluetooth Devices the iPhone has paired with, from the system Bluetooth container of the backup: com.apple.MobileBluetooth.devices.plist (classic devices: headsets, car kits, speakers)
/// and ledevices.paired.db (paired Low Energy devices: watches, trackers, a Mac). The other-devices database (every LE device the phone merely heard, passers-by included) is ambient
/// noise and is never opened; the plist's capability stubs for unnamed addresses are dropped and counted. Field names match the Android Bluetooth Devices row.
/// </summary>
internal static class IosBluetooth
{
    public const string Sub = "Bluetooth Devices";
    private const string Domain = "SysSharedContainerDomain-systemgroup.com.apple.bluetooth";
    private const string Plist = "Library/Preferences/com.apple.MobileBluetooth.devices.plist";
    private const string Paired = "Library/Database/com.apple.MobileBluetooth.ledevices.paired.db";
    private const string Other = "Library/Database/com.apple.MobileBluetooth.ledevices.other.db";

    private sealed class Row
    {
        public string Address = "";
        public string? AddressType, Name, Type, Profiles, LastSeen, Detail;
        public bool Icloud;
        public SortedSet<string> Files = new(StringComparer.Ordinal);
    }

    private static readonly Dictionary<string, string> ServiceNames = new(StringComparer.Ordinal)
    {
        ["ServiceHandsfree"] = "Hands-Free", ["ServiceA2DP"] = "Audio streaming (A2DP)", ["ServiceAACP"] = "Apple accessory (AACP)", ["ServiceHID"] = "Keyboard or mouse (HID)",
        ["ServiceMAP"] = "Message access (MAP)", ["ServicePhoneBook"] = "Phone book access", ["ServiceRemote"] = "Remote control", ["ServiceWirelessCarPlay"] = "Wireless CarPlay",
        ["ServiceGaming"] = "Gaming", ["ServiceGATT"] = "Low Energy services (GATT)", ["ServiceNetSharingUser"] = "Internet sharing", ["ServiceWiAP"] = "Wireless accessory (WiAP)", ["ServiceBraille"] = "Braille",
    };

    /// <summary>Upper-case xx:xx:xx:xx:xx:xx from a bare or "Public "/"Random " prefixed address; null for any other shape.</summary>
    internal static string? Address(string? raw, out string? kind)
    {
        kind = null;
        var parts = (raw ?? "").Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 2 && parts[0] is "Public" or "Random")
            kind = parts[0];
        else if (parts.Length != 1)
            return null;
        var mac = IosWifi.NormBssid(parts[^1]);
        return mac?.ToUpperInvariant();
    }

    /// <summary>The Bluetooth class-of-device word (stored little-endian) as plain words, e.g. "Audio or video: wearable headset"; null when it is not 3 or 4 bytes.</summary>
    internal static string? DeviceType(byte[]? cod)
    {
        if (cod is not { Length: 3 or 4 })
            return null;
        var v = cod[0] | (cod[1] << 8) | (cod[2] << 16);
        var minor = (v >> 2) & 0x3F;
        return ((v >> 8) & 0x1F) switch
        {
            1 => "Computer" + minor switch { 1 => ": desktop", 2 => ": server", 3 => ": laptop", 4 or 5 => ": handheld", 6 => ": wearable", _ => "" },
            2 => "Phone" + (minor == 3 ? ": smartphone" : minor is 1 or 2 ? ": cellular or cordless" : ""),
            4 => "Audio or video" + minor switch
            {
                1 => ": wearable headset", 2 => ": hands-free", 4 => ": microphone", 5 => ": loudspeaker", 6 => ": headphones", 7 => ": portable audio", 8 => ": car audio",
                9 => ": set-top box", 10 => ": hi-fi", 12 or 13 => ": camera", 14 or 15 => ": display", _ => "",
            },
            5 => "Peripheral (keyboard, mouse or controller)", 6 => "Imaging", 7 => "Wearable", 8 => "Toy", 9 => "Health device", _ => null,
        };
    }

    public static (List<Fact> Facts, string Disclosure) Read(IosBackup backup, string moduleId, CancellationToken ct = default)
    {
        var rows = new Dictionary<string, Row>(StringComparer.Ordinal);
        var notes = new List<string>();
        Row Get(string a) => rows.TryGetValue(a, out var r) ? r : rows[a] = new Row { Address = a };
        long plistEntries = 0, plistStubs = 0, plistUnnamed = 0, badAddress = 0, dbRows = 0;

        if (IosOsFiles.Plist(backup, Domain, Plist, "Bluetooth devices (devices.plist)", notes) is { } root)
            foreach (var (key, value) in root)
            {
                ct.ThrowIfCancellationRequested();
                if (value is not Dictionary<string, object?> e)
                    continue;
                var name = IosOsFiles.Text(e.GetValueOrDefault("Name")) ?? IosOsFiles.Text(e.GetValueOrDefault("DefaultName"));
                var hasSeen = e.GetValueOrDefault("LastSeenTime") is long or double;
                var hasService = ServiceNames.Keys.Any(k => e.GetValueOrDefault(k) as string == "Supported");
                if (name is null && !hasSeen && !hasService)
                {
                    plistStubs++;
                    continue;
                }
                if (name is null)
                    plistUnnamed++;
                if (Address(key, out _) is not { } address)
                {
                    badAddress++;
                    continue;
                }
                plistEntries++;
                var row = Get(address);
                row.Files.Add("com.apple.MobileBluetooth.devices.plist");
                row.Name ??= name;  // an unnamed record keeps an empty name
                var profiles = ServiceNames.Where(s => e.GetValueOrDefault(s.Key) as string == "Supported").Select(s => s.Value).ToList();
                if (e.GetValueOrDefault("CarPlayType") is byte[] { Length: > 0 } cp && cp[0] != 0 && !profiles.Contains("Wireless CarPlay"))
                    profiles.Add("CarPlay");
                row.Profiles ??= profiles.Count > 0 ? string.Join("; ", profiles) : null;
                row.Type ??= profiles.Contains("Wireless CarPlay") ? "Car (CarPlay)" : DeviceType(e.GetValueOrDefault("DeviceClass") as byte[]) ?? "Bluetooth device";
                if (e.GetValueOrDefault("LastSeenTime") is long or double)
                    row.LastSeen ??= PhoneFacts.FromUnixSeconds(Convert.ToInt64(e.GetValueOrDefault("LastSeenTime"), CultureInfo.InvariantCulture));
            }

        if (IosOsFiles.Database(backup, Domain, Paired, "Bluetooth devices (ledevices.paired.db)", notes, ct) is { } conn)
            using (conn)
                try
                {
                    IosParsers.RequireTables(conn, "PairedDevices");
                    var cols = IosParsers.Columns(conn, "PairedDevices");
                    string C(string c) => cols.Contains(c) ? c : "NULL";
                    using var cmd = conn.CreateCommand();
                    cmd.CommandText = $"SELECT {C("Name")}, {C("Address")}, {C("LastSeenTime")}, {C("LastConnectionTime")}, {C("Tags")}, {C("iCloudIdentifier")} FROM PairedDevices";
                    using var r = cmd.ExecuteReader();
                    while (r.Read())
                    {
                        ct.ThrowIfCancellationRequested();
                        dbRows++;
                        if (Address(IosOsFiles.Cell(r, 1), out var kind) is not { } address)
                        {
                            badAddress++;
                            continue;
                        }
                        var row = Get(address);
                        row.Files.Add("com.apple.MobileBluetooth.ledevices.paired.db");
                        row.AddressType ??= kind;
                        row.Name = IosOsFiles.Cell(r, 0) ?? row.Name;
                        row.Type ??= "Bluetooth LE device";
                        row.Profiles ??= IosOsFiles.Cell(r, 4)?.Replace(",", "; ");
                        row.Icloud |= IosOsFiles.Cell(r, 5) is not null;
                        row.Detail = $"Low Energy last-seen and last-connection counters are Apple's own clock, not a date (not converted): {IosOsFiles.Cell(r, 2) ?? "none"} and {IosOsFiles.Cell(r, 3) ?? "none"}";
                    }
                    var missing = new[] { "Name", "Address" }.Where(c => !cols.Contains(c)).ToList();
                    if (missing.Count > 0)
                        notes.Add($"ledevices.paired.db: column(s) missing: {string.Join(", ", missing)} (those fields are empty)");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    notes.Add($"ledevices.paired.db: failed ({ex.GetType().Name}: {ex.Message})");
                }

        var otherNote = "ledevices.other.db was not opened";
        try { otherNote += backup.ListEntries(Domain, Other).FirstOrDefault(e => e.RelativePath == Other) is { Size: { } sz } ? $" ({sz:N0} bytes in the backup)" : " (not in the backup)"; }
        catch (Exception ex) when (ex is not OperationCanceledException) { otherNote += $" (its size could not be read: {ex.GetType().Name})"; }

        var facts = rows.Values.OrderByDescending(r => r.LastSeen ?? "").ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase).Select(r =>
            PhoneFacts.Make(moduleId, Sub, new Dictionary<string, string?>
            {
                ["address"] = r.Address,
                ["address_type"] = r.AddressType,
                ["name"] = r.Name,
                ["device_type"] = r.Type,
                ["profiles"] = r.Profiles,
                ["paired"] = "yes",
                ["last_seen_utc"] = r.LastSeen,
                ["icloud_synced"] = r.Icloud ? "yes" : null,
                ["detail"] = r.Detail,
                ["source"] = IosParsers.Source,
                ["sources"] = string.Join("; ", r.Files),
            })).ToList();
        var line = $"iPhone Bluetooth devices: {facts.Count:N0} paired device{(facts.Count == 1 ? "" : "s")} — devices.plist {plistEntries:N0} record{(plistEntries == 1 ? "" : "s")} kept ({plistUnnamed:N0} with no name but a last-seen time or a supported service) and {plistStubs:N0} bare capability stub{(plistStubs == 1 ? "" : "s")} dropped (an address the phone cached only a CarPlay or accessory flag for, not a paired device), " +
                   $"ledevices.paired.db {dbRows:N0} row{(dbRows == 1 ? "" : "s")}. {otherNote}: it lists every Bluetooth LE device the phone merely heard, passers-by included, which is ambient noise. " +
                   "The plist's named classic devices are treated as pairing records (as iLEAPP does); the classic list's last-seen time is Unix seconds, the LE counters are not dates." +
                   (badAddress > 0 ? $" {badAddress:N0} record{(badAddress == 1 ? "" : "s")} with an address not in xx:xx:xx:xx:xx:xx form left out." : "") +
                   (notes.Count > 0 ? " " + string.Join("; ", notes) + "." : "");
        return (facts, line);
    }
}
