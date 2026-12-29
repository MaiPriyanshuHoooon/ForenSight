namespace ForenSight.Modules.Common;

/// <summary>The one column order for USB Device History on every OS; the report renders fields in this order.</summary>
internal static class UsbColumns
{
    private static readonly string[] Order =
    {
        "volume_name", "device_name", "attached_now", "physical_device", "possibly_same_device",
        "vendor", "product", "vendor_id", "product_id", "serial_number", "serial_is_unique", "revision",
        "capacity", "filesystem", "volume_guid", "volume_serial", "volume_created", "reformatted_between", "mount_point",
        "first_connected", "last_connected", "last_removed", "connection_count", "connect_times",
        "users", "is_examiner_media",
    };

    // Every canonical key in order (blank when absent, so column order is fixed; the report hides all-blank columns), then any extra key.
    public static Dictionary<string, string?> Ordered(IReadOnlyDictionary<string, string?> fields)
    {
        var result = new Dictionary<string, string?>(Order.Length + fields.Count, StringComparer.Ordinal);
        foreach (var key in Order)
            result[key] = fields.TryGetValue(key, out var value) ? value : "";
        foreach (var (key, value) in fields)
            result.TryAdd(key, value);
        return result;
    }
}
