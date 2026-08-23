using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// USB device history sub-collector for Gateway #15 phase-1a: <c>SYSTEM</c> hive
/// <c>ControlSet00x\Enum\USBSTOR</c> (device serial, vendor/product, first/last-write-time-of-key
/// as an attach-recency proxy) and <c>SYSTEM\MountedDevices</c> (device → drive-letter mapping).
///
/// Deviation from the phase-1a brief, disclosed here rather than silently "fixed": the brief
/// describes MountedDevices as living under
/// <c>SOFTWARE\Microsoft\Windows NT\CurrentVersion\...\MountedDevices</c>. On a real Windows
/// install that key does not exist there — <c>MountedDevices</c> is a ROOT-LEVEL key of the SYSTEM
/// hive (<c>HKLM\SYSTEM\MountedDevices</c>, sibling to the ControlSetNNN keys), not something under
/// SOFTWARE\...\CurrentVersion. This collector reads the real location; the sub-artifact (device →
/// drive-letter mapping) is exactly what was asked for.
/// </summary>
internal static class UsbRegistryCollector
{
    private const string Sub = "USB Device History";
    private const string MountedSub = "Mounted Devices";
    private const int MaxDeviceKeys = 10_000; // defensive; real USBSTOR trees are dozens to low hundreds

    public static IReadOnlyList<Fact> Collect(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Windows)
            return Array.Empty<Fact>();

        var systemPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "config", "SYSTEM");
        var hive = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, systemPath, Sub);
        if (hive is null)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var controlSet = WindowsHiveAccess.ResolveCurrentControlSet(hive, moduleId, context);

        var usbstor = hive.GetKey($@"{controlSet}\Enum\USBSTOR");
        if (usbstor is not null)
        {
            var count = 0;
            foreach (var deviceClass in usbstor.SubKeys) // e.g. "Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00"
            {
                var (vendor, product, revision) = ParseDeviceClass(deviceClass.KeyName);
                foreach (var instance in deviceClass.SubKeys) // keyed by the device serial number
                {
                    ct.ThrowIfCancellationRequested();
                    if (++count > MaxDeviceKeys)
                        break;
                    var friendlyName = instance.Values
                        .FirstOrDefault(v => v.ValueName.Equals("FriendlyName", StringComparison.OrdinalIgnoreCase))
                        ?.ValueData;
                    // Column names are the cross-OS USB Device History schema (see
                    // docs/CROSS-OS-VERIFICATION-QUEUE.md §8) — macOS and Linux emit the same keys.
                    facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["name"] = friendlyName ?? product,
                            ["device_kind"] = "mass-storage",
                            ["vendor"] = vendor,
                            ["product"] = product,
                            ["revision"] = revision,
                            ["serial_number"] = instance.KeyName,
                            ["attached_now"] = "unknown",
                            ["last_seen_utc"] = instance.LastWriteTime?.UtcDateTime.ToString("o"),
                            ["device_class"] = deviceClass.KeyName,
                            ["source"] = $@"SYSTEM\{controlSet}\Enum\USBSTOR",
                            ["evidence"] =
                                "A USB MASS-STORAGE device that was attached to this machine at some point — " +
                                "USBSTOR records storage only, so a keyboard or dongle never appears here. " +
                                "'last_seen_utc' is an attach-recency PROXY, not a true first/last-attach " +
                                "timestamp: the device's USBSTOR key's last-write updates whenever Windows " +
                                "re-enumerates it, not only on first install.",
                        }));
                }
            }
        }
        else
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{controlSet}\\Enum\\USBSTOR' not found in this SYSTEM hive — skipped.");
        }

        // Root-level key of the SYSTEM hive — see the class doc for why this differs from the brief.
        var mounted = hive.GetKey("MountedDevices");
        if (mounted is not null)
        {
            foreach (var v in mounted.Values.Take(MaxDeviceKeys))
            {
                ct.ThrowIfCancellationRequested();
                facts.Add(new Fact(moduleId, MountedSub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["value_name"] = v.ValueName, // e.g. "\DosDevices\C:" or "\??\Volume{guid}"
                        ["value_data"] = v.ValueData, // library-formatted (hex for REG_BINARY device signatures)
                    }));
            }
        }
        else
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{MountedSub}: 'MountedDevices' not found at the root of this SYSTEM hive — skipped.");
        }

        return facts;
    }

    /// <summary>Splits a USBSTOR device-class key name like "Disk&amp;Ven_SanDisk&amp;Prod_Cruzer&amp;Rev_1.00"
    /// into vendor/product/revision. Defensive: an unexpected format yields nulls, never a throw.</summary>
    private static (string? Vendor, string? Product, string? Revision) ParseDeviceClass(string keyName)
    {
        string? Extract(string tag)
        {
            var start = keyName.IndexOf(tag, StringComparison.OrdinalIgnoreCase);
            if (start < 0)
                return null;
            start += tag.Length;
            var end = keyName.IndexOf('&', start);
            return end < 0 ? keyName[start..] : keyName[start..end];
        }

        return (Extract("Ven_"), Extract("Prod_"), Extract("Rev_"));
    }
}
