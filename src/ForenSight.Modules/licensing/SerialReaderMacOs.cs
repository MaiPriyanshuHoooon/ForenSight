using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// macOS controller-serial reader (docs/gateways/licensing.md §7 Q1) — the ONLY runtime-verifiable
/// serial path on this dev host. Resolves the whole disk backing the tool binary's volume (via
/// <c>df</c>), then reads that device's hardware serial from <c>system_profiler</c> storage data
/// (NVMe/SATA/USB), matched by BSD name. All spawns are absolute-path arg-arrays (§0.2), read-only.
///
/// CEILING [TK, disclosed]: mapping a mount → physical controller serial is exact for a USB whole
/// disk (the field BYOD case — the tool USB's SPUSBDataType entry carries its own bsd_name + serial).
/// On an internal APFS volume the mount resolves to a SYNTHESISED container disk that does not match a
/// physical bsd_name, so we fall back to the sole physical storage serial (disclosed in the note).
/// Precise cross-bus (USB-SATA/NVMe bridge) mapping is §17-hardware work.
/// </summary>
internal static class SerialReaderMacOs
{
    private const string DfPath = "/bin/df";
    private const string SystemProfilerPath = "/usr/sbin/system_profiler";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    public static async Task<SerialReadResult> ReadAsync(string toolDir, FootprintLog footprint, CancellationToken ct)
    {
        string? wholeDisk = null;
        try
        {
            var (dfExit, dfOut, _) = await ProcessRunner.RunAsync(
                DfPath, new[] { toolDir }, "licensing", "Device Serial", footprint, ct, Timeout);
            if (dfExit == 0)
                wholeDisk = ParseWholeDiskFromDf(dfOut);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // df failed — we can still fall back to a sole-serial scan below.
        }

        string spOut;
        try
        {
            var (spExit, o, _) = await ProcessRunner.RunAsync(
                SystemProfilerPath, new[] { "-json", "SPNVMeDataType", "SPSerialATADataType", "SPUSBDataType" },
                "licensing", "Device Serial", footprint, ct, Timeout);
            if (spExit != 0 || string.IsNullOrWhiteSpace(o))
                return SerialReadResult.Unreadable("macOS system_profiler",
                    "system_profiler storage query returned no data — controller serial unreadable (Q5 hard fail).");
            spOut = o;
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return SerialReadResult.Unreadable("macOS system_profiler",
                $"system_profiler could not run ({ex.GetType().Name}) — controller serial unreadable (Q5 hard fail).");
        }

        var serials = ParseSerialsByBsdName(spOut);
        if (serials.Count == 0)
            return SerialReadResult.Unreadable("macOS system_profiler",
                "no storage-device serial present in system_profiler output (VM / cheap flash / bridge) — Q5 hard fail.");

        if (wholeDisk is not null && serials.TryGetValue(wholeDisk, out var matched) && !string.IsNullOrWhiteSpace(matched))
            return new SerialReadResult(matched, $"macOS system_profiler, bsd_name {wholeDisk}");

        // No exact bsd_name match (internal APFS synthesised container, or df failed). Fall back to the
        // sole physical serial if there is exactly one — disclosed, not silent.
        var distinct = serials.Values.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct().ToList();
        if (distinct.Count == 1)
            return new SerialReadResult(distinct[0], "macOS system_profiler (sole physical device)",
                $"tool volume's whole disk ('{wholeDisk ?? "unresolved"}') did not match a physical BSD name " +
                "(internal APFS synthesised container is the common cause); fell back to the host's sole storage " +
                "serial. Exact mount→controller mapping across a USB bridge is §17-hardware [TK].");

        return SerialReadResult.Unreadable("macOS system_profiler",
            $"tool volume ('{wholeDisk ?? "unresolved"}') matched no serial and {distinct.Count} distinct serials " +
            "exist — cannot unambiguously bind (Q5 hard fail; §17 provisioning bindability gate resolves this).");
    }

    /// <summary>Parse the device node ("/dev/disk3s5") from df's data row and reduce it to the whole disk
    /// ("disk3"). Public for fixture tests.</summary>
    internal static string? ParseWholeDiskFromDf(string dfOutput)
    {
        foreach (var line in dfOutput.Split('\n'))
        {
            var t = line.Trim();
            var idx = t.IndexOf("/dev/", StringComparison.Ordinal);
            if (idx < 0)
                continue;
            var dev = t[(idx + "/dev/".Length)..].Split(new[] { ' ', '\t' }, 2)[0]; // "disk3s5"
            if (!dev.StartsWith("disk", StringComparison.Ordinal))
                continue;
            var sIdx = dev.IndexOf('s', "disk".Length); // first slice/partition separator after the disk number
            return sIdx > 0 ? dev[..sIdx] : dev; // "disk3s5" -> "disk3"; "disk3" -> "disk3"
        }
        return null;
    }

    /// <summary>Recursively walk system_profiler JSON and build bsd_name → serial for every object that
    /// carries both. Public for fixture tests (no macOS host needed to exercise the parse).</summary>
    internal static Dictionary<string, string> ParseSerialsByBsdName(string json)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var doc = JsonDocument.Parse(json);
            Walk(doc.RootElement, map);
        }
        catch (JsonException)
        {
            // Unparseable output degrades to "no serials" → Q5 hard fail upstream, never a throw.
        }
        return map;
    }

    private static void Walk(JsonElement el, Dictionary<string, string> map)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                string? bsd = null, serial = null;
                foreach (var prop in el.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.String)
                    {
                        if (prop.NameEquals("bsd_name"))
                            bsd = prop.Value.GetString();
                        else if (prop.Name.Contains("serial", StringComparison.OrdinalIgnoreCase))
                            serial ??= prop.Value.GetString();
                    }
                    Walk(prop.Value, map);
                }
                if (!string.IsNullOrWhiteSpace(bsd) && !string.IsNullOrWhiteSpace(serial))
                    map[bsd!] = serial!.Trim();
                break;
            case JsonValueKind.Array:
                foreach (var item in el.EnumerateArray())
                    Walk(item, map);
                break;
        }
    }
}
