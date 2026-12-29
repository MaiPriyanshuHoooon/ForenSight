using System.Globalization;
using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;
using Registry;

namespace ForenSight.Modules.Common;

/// <summary>Bluetooth devices a computer remembers, one row shape on every OS (same field names as the phone rows).</summary>
internal static class BluetoothDevices
{
    public const string Sub = "Bluetooth Devices";
    public const string LinuxRoot = "/var/lib/bluetooth";

    private static Fact Make(string moduleId, string? name, string? address, string? type, string? paired, string? connected, string? lastConnected, string? lastSeen, string? recordWritten, string source) =>
        new(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["name"] = name is null ? null : EncryptionScan.Sanitize(name),
            ["address"] = address,
            ["device_type"] = type is null ? null : EncryptionScan.Sanitize(type),
            ["paired"] = paired,
            ["connected_now"] = connected,
            ["last_connected_utc"] = lastConnected,
            ["last_seen_utc"] = lastSeen,
            ["record_written_utc"] = recordWritten,
            ["source"] = source,
        });

    internal static string? Address(string? hex12)
    {
        var h = (hex12 ?? "").Replace(":", "").Replace("-", "").ToUpperInvariant();
        return h.Length == 12 && h.All(Uri.IsHexDigit) ? string.Join(':', Enumerable.Range(0, 6).Select(i => h.Substring(i * 2, 2))) : null;
    }

    // ---- Windows: SYSTEM hive, Services\BTHPORT\Parameters\Devices (names, FILETIMEs) and \Keys (pairing keys; names only, never the key bytes) ----
    public static IReadOnlyList<Fact> FromWindowsHive(string moduleId, RegistryHive system, string controlSet)
    {
        var root = $@"{controlSet}\Services\BTHPORT\Parameters";
        var paired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var adapter in system.GetKey(root + @"\Keys")?.SubKeys ?? [])
        {
            foreach (var v in adapter.Values) if (Address(v.ValueName) is { } a) paired.Add(a);
            foreach (var k in adapter.SubKeys) if (Address(k.KeyName) is { } a) paired.Add(a);   // Low Energy bonds are subkeys
        }
        var facts = new List<Fact>();
        foreach (var d in system.GetKey(root + @"\Devices")?.SubKeys ?? [])
        {
            if (Address(d.KeyName) is not { } address) continue;
            byte[]? Raw(string n) => d.Values.FirstOrDefault(v => v.ValueName.Equals(n, StringComparison.OrdinalIgnoreCase))?.ValueDataRaw;
            string? Text(string n) => Raw(n) is { Length: > 0 } b && Encoding.UTF8.GetString(b).TrimEnd('\0').Trim() is { Length: > 0 } s ? s : null;
            facts.Add(Make(moduleId, Text("FriendlyName") ?? Text("Name"), address, IosBluetooth.DeviceType(Raw("COD")), paired.Contains(address) ? "yes" : "no", null,
                FileTime(Raw("LastConnected")), FileTime(Raw("LastSeen")), d.LastWriteTime?.UtcDateTime.ToString("O"), @"SYSTEM\Services\BTHPORT\Parameters\Devices"));
        }
        return facts;
    }

    private static string? FileTime(byte[]? b)
    {
        if (b is not { Length: >= 8 } || BitConverter.ToInt64(b) is not (> 0 and var ft)) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("O"); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    // ---- Linux: BlueZ keeps <adapter>/<device>/info for devices the user added; <adapter>/cache only lists devices heard nearby and is not read ----
    public static IReadOnlyList<Fact> FromLinux(string moduleId, CollectionContext context, string root = LinuxRoot)
    {
        var facts = new List<Fact>();
        if (!Directory.Exists(root)) return facts;
        try
        {
            foreach (var adapter in Directory.EnumerateDirectories(root))
                foreach (var dir in Directory.EnumerateDirectories(adapter))
                {
                    var info = Path.Combine(dir, "info");
                    if (Address(Path.GetFileName(dir)) is not { } address || !File.Exists(info)) continue;
                    string? name = null, cod = null, tech = null, section = "";
                    var bonded = false;
                    foreach (var line in ReadOnlyOpen.ReadLines(info).Take(2_000))
                    {
                        if (line.StartsWith('[')) { section = line.Trim('[', ']', ' '); bonded |= section.EndsWith("Key", StringComparison.Ordinal); continue; }
                        if (section != "General" || line.IndexOf('=') is not (> 0 and var i)) continue;
                        var value = line[(i + 1)..].Trim();
                        switch (line[..i].Trim()) { case "Alias": name = value; break; case "Name": name ??= value; break; case "Class": cod = value; break; case "SupportedTechnologies": tech = value.TrimEnd(';'); break; }
                    }
                    var type = cod is not null && uint.TryParse(cod.Replace("0x", ""), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var c) ? IosBluetooth.DeviceType(BitConverter.GetBytes(c)) : null;
                    facts.Add(Make(moduleId, name, address, type ?? tech, bonded ? "yes" : "no", null, null, null, File.GetLastWriteTimeUtc(info).ToString("O"), info));
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{root}' could not be fully read ({ex.GetType().Name}). It needs root access, so an empty list does not mean no device was paired.");
        }
        return facts;
    }

    // ---- macOS: system_profiler lists remembered devices; connection times are in the Unified Logs rows ----
    public static async Task<IReadOnlyList<Fact>> FromMacAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exit, stdout, _) = await ProcessRunner.RunAsync("/usr/sbin/system_profiler", new[] { "SPBluetoothDataType", "-json" }, moduleId, Sub, context.Footprint, ct, TimeSpan.FromSeconds(60));
        return exit == 0 && !string.IsNullOrWhiteSpace(stdout) ? ParseMac(moduleId, stdout) : Array.Empty<Fact>();
    }

    internal static IReadOnlyList<Fact> ParseMac(string moduleId, string json)
    {
        var facts = new List<Fact>();
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("SPBluetoothDataType", out var controllers)) return facts;
        foreach (var controller in controllers.EnumerateArray())
            foreach (var (list, connected) in new[] { ("device_connected", "yes"), ("device_not_connected", "no") })
            {
                if (!controller.TryGetProperty(list, out var devices) || devices.ValueKind != JsonValueKind.Array) continue;
                foreach (var device in devices.EnumerateArray().SelectMany(d => d.EnumerateObject()))
                {
                    string? S(string k) => device.Value.ValueKind == JsonValueKind.Object && device.Value.TryGetProperty(k, out var v) ? v.ToString() : null;
                    facts.Add(Make(moduleId, device.Name, Address(S("device_address")), S("device_minorType"), null, connected, null, null, null, "system_profiler SPBluetoothDataType"));
                }
            }
        return facts;
    }

    public static void Disclose(string moduleId, CollectionContext context, int count) =>
        context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: {count:N0} remembered device{(count == 1 ? " was" : "s were")} listed. " + context.HostOs switch
        {
            HostOs.Windows => "Source: the Bluetooth (BTHPORT) key of the SYSTEM registry file. Pairing keys were used only to mark a device as paired; their values are not recorded.",
            HostOs.MacOS => "Source: system_profiler. macOS gives no connection time here; dated connections are in Unified Logs, for as long as the log is kept.",
            _ => $"Source: '{LinuxRoot}'. Linux keeps no connection time, so the date is when the device record was last written. Devices only heard nearby are not listed.",
        });
}
