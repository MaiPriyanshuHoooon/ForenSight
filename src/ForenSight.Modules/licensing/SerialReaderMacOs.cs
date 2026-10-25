using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// macOS controller-serial reader (docs/gateways/licensing.md §7 Q1). Resolves the whole disk backing
/// the tool binary's volume (via <c>df</c>), then reads THAT disk's hardware serial out of the IO
/// Registry. All spawns are absolute-path arg-arrays (§0.2), read-only.
///
/// It used to read <c>system_profiler SPNVMeDataType SPSerialATADataType SPUSBDataType</c> and, when
/// the tool's disk did not appear there, fall back to "the host's sole storage serial". Both halves
/// were wrong, and together they reproduced the Windows lic-2 bug on macOS. Proved on real hardware
/// 2026-08-16: with the tool running from an external Samsung PSSD T7 (USB, <c>/dev/disk5</c>), the
/// reader resolved <c>disk5</c> correctly, found no serial for it — <c>SPUSBDataType</c> returns an
/// EMPTY array on this macOS, so no USB storage is discoverable there at all — and then silently
/// returned the INTERNAL APPLE SSD's serial. Identical fingerprint from the external SSD as from the
/// boot disk, so a licence "bound to the stick" was really bound to the Mac.
///
/// <c>ioreg</c> fixes both: rooting at <c>IOBlockStorageDevice</c> and at <c>IOUSBHostDevice</c> yields
/// each physical device's serial together with EVERY BSD name beneath it — which includes the APFS
/// synthesised container (<c>disk3</c> on the internal, <c>disk6</c> on the external), the case that
/// made the old bsd_name match miss in the first place. There is no fallback to another disk: Q5 says
/// an unreadable serial is a hard, disclosed failure, and substituting a different medium's serial is
/// exactly the defect above. One licence = one medium — USB stick, external SSD or internal disk.
/// </summary>
internal static class SerialReaderMacOs
{
    private const string DfPath = "/bin/df";
    private const string IoregPath = "/usr/sbin/ioreg";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    // USB first: a disk under a USB device binds to that device's iSerial (canonicalised), the one anchor
    // Windows and Linux can also read for the same stick. Only a disk under NO USB device falls through to
    // the storage-device serial — the unchanged path every internal NVMe/SATA licence was minted from.
    private const string UsbClass = "IOUSBHostDevice";
    private const string BlockClass = "IOBlockStorageDevice";

    /// <summary>One BSD name's answer: the serial that binds it, plus the descriptive vendor/model/size
    /// used only for the human-readable medium line in a licence request.</summary>
    internal sealed record MacMedium(string Serial, string? Model, long SizeBytes);

    public static async Task<SerialReadResult> ReadAsync(string toolDir, FootprintLog footprint, CancellationToken ct)
    {
        string? wholeDisk = null;
        var dfOut = await RunDfAsync(toolDir, footprint, ct);
        if (dfOut is not null)
        {
            wholeDisk = ParseWholeDiskFromDf(dfOut);
            // An unsigned, quarantined .app is run by Gatekeeper from an App Translocation nullfs mirror, whose
            // df "Filesystem" is the ORIGINAL bundle path, not a /dev node. Follow that one hop to the real
            // location, where the bytes actually live; any other non-device mount stays a hard fail below.
            if (wholeDisk is null && ParseTranslocationSource(dfOut) is { } original
                && await RunDfAsync(original, footprint, ct) is { } originalDf)
                wholeDisk = ParseWholeDiskFromDf(originalDf);
        }

        if (wholeDisk is null)
            return SerialReadResult.Unreadable("macOS df",
                $"the device node backing the tool binary ('{toolDir}') could not be resolved, so the medium the " +
                "licence binds to is unknown (hard fail).");

        var usbXml = await RunIoregAsync(UsbClass, footprint, ct);
        // A failed USB query must not fall through to the storage-layer serial: USB-ness is then undecidable.
        if (usbXml is null)
            return SerialReadResult.Unreadable("macOS ioreg IOUSBHostDevice",
                $"the USB device query failed, so whether '{wholeDisk}' is a USB medium (bound by its USB serial) cannot " +
                "be decided — hard fail, no storage-layer serial is substituted.");
        var (underUsb, usbSerial, um) = string.IsNullOrWhiteSpace(usbXml) ? (false, null, null) : SelectUsbSerial(usbXml, wholeDisk);
        if (underUsb)
        {
            return usbSerial is null
                ? SerialReadResult.Unreadable("macOS ioreg IOUSBHostDevice",
                    $"'{wholeDisk}' sits on a USB device that reports no USB serial number (iSerialNumber). A USB " +
                    "medium binds only to its USB serial, the one identifier every OS reads alike, so no storage-layer " +
                    "or other device's serial is substituted (hard fail).")
                : new SerialReadResult(usbSerial, $"macOS ioreg {UsbClass} USB serial number, bsd_name {wholeDisk}",
                    $"bound to the USB serial number of the medium holding the tool binary ('{toolDir}' → {wholeDisk}), " +
                    "the same anchor the Windows and Linux readers take for this stick. One licence = one medium.",
                    Describe(um!, "USB"));
        }

        var blockXml = await RunIoregAsync(BlockClass, footprint, ct);
        if (!string.IsNullOrWhiteSpace(blockXml) && ParseMediaByBsdName(blockXml).TryGetValue(wholeDisk, out var m) && !string.IsNullOrWhiteSpace(m.Serial))
            return new SerialReadResult(m.Serial, $"macOS ioreg {BlockClass}, bsd_name {wholeDisk}",
                $"bound to the physical medium holding the tool binary ('{toolDir}' → {wholeDisk}), never to " +
                "another disk. One licence = one medium: a USB stick, an external SSD or an internal disk all " +
                "bind the same way.",
                Describe(m, "internal or direct-attached"));

        return SerialReadResult.Unreadable("macOS ioreg",
            $"'{wholeDisk}' holds the tool binary but publishes no hardware serial in the IO Registry (a cheap " +
            "flash controller or a USB bridge that hides it). No other disk's serial is substituted — that silent " +
            "degrade to a weaker anchor is the defect this reader was rewritten to remove (hard fail).");
    }

    // One absolute-path arg-array df spawn; null on failure — there is nothing to bind to without it, the caller hard-fails.
    private static async Task<string?> RunDfAsync(string path, FootprintLog footprint, CancellationToken ct)
    {
        try
        {
            var (exit, o, _) = await ProcessRunner.RunAsync(
                DfPath, new[] { path }, "licensing", "Device Serial", footprint, ct, Timeout);
            return exit == 0 ? o : null;
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    // macOS df data row: <filesystem> <512-blocks> <used> <avail> <capacity%> [<iused> <ifree> <%iused>] <mounted on>.
    // The filesystem column of a translocation mirror is a path that may itself contain spaces, hence the anchored numbers.
    private static readonly System.Text.RegularExpressions.Regex DfRow = new(
        @"^(?<src>/.+?)\s+\d+\s+\d+\s+\d+\s+\d+%(?:\s+\d+\s+\d+\s+\d+%)?\s+(?<mnt>/.*)$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>The original bundle path behind an App Translocation mount, or null when df's row is not one.
    /// Only a mount whose mount point is an <c>/AppTranslocation/</c> directory qualifies, and only a plain
    /// absolute path source (never a device or another mirror). Public for fixture tests.</summary>
    internal static string? ParseTranslocationSource(string dfOutput)
    {
        foreach (var line in dfOutput.Split('\n'))
        {
            var m = DfRow.Match(line.TrimEnd('\r', ' '));
            if (!m.Success || !m.Groups["mnt"].Value.Contains("/AppTranslocation/", StringComparison.Ordinal))
                continue;
            var src = m.Groups["src"].Value.Trim();
            if (src.StartsWith("/dev/", StringComparison.Ordinal) || src.Contains("/AppTranslocation/", StringComparison.Ordinal))
                return null;
            return src;
        }
        return null;
    }

    // One absolute-path arg-array ioreg spawn; null on failure, "" when no node of the class exists (exit 0, no output).
    private static async Task<string?> RunIoregAsync(string ioClass, FootprintLog footprint, CancellationToken ct)
    {
        try
        {
            var (exit, o, _) = await ProcessRunner.RunAsync(
                IoregPath, new[] { "-a", "-l", "-r", "-c", ioClass }, "licensing", "Device Serial", footprint, ct, Timeout);
            return exit != 0 ? null : o ?? "";
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    /// <summary>Whether <paramref name="wholeDisk"/> sits under a USB device in an IOUSBHostDevice dump, and
    /// if so that device's canonical USB serial (null when it has none). Pure — fixture-tested.</summary>
    internal static (bool UnderUsb, string? Serial, MacMedium? Medium) SelectUsbSerial(string usbXml, string wholeDisk)
    {
        var underUsb = new HashSet<string>(StringComparer.Ordinal);
        var map = ParseMediaByBsdName(usbXml, underUsb);
        var m = map.GetValueOrDefault(wholeDisk);
        return (underUsb.Contains(wholeDisk), DeviceFingerprint.CanonicalUsbSerial(m?.Serial), m);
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

    /// <summary>
    /// Walk an <c>ioreg -a -l -r -c &lt;class&gt;</c> XML plist and map every BSD name to the serial of
    /// the device node it hangs beneath. A node's serial applies to its whole subtree, and a deeper node
    /// overrides a shallower one so the most specific device wins over a hub or a controller. Public for
    /// fixture tests (no macOS host needed to exercise the parse).
    /// </summary>
    internal static Dictionary<string, MacMedium> ParseMediaByBsdName(string ioregXml, HashSet<string>? allBsdNames = null)
    {
        var map = new Dictionary<string, MacMedium>(StringComparer.Ordinal);
        try
        {
            var root = PlistReader.ParseAny(Encoding.UTF8.GetBytes(ioregXml));
            foreach (var node in AsNodes(root))
                Walk(node, inheritedSerial: null, inheritedModel: null, map, allBsdNames);
        }
        catch (Exception ex) when (ex is InvalidDataException or System.Xml.XmlException or FormatException)
        {
            // Unparseable output degrades to "no serials" → Q5 hard fail upstream, never a throw.
        }
        return map;
    }

    /// <summary>"Samsung PSSD T7, 500.11 GB, USB" — descriptive only, for the vendor's eyeball check.</summary>
    internal static string Describe(MacMedium m, string bus) =>
        $"{m.Model ?? "unnamed device"}, {HardwareText.DescribeCapacity(m.SizeBytes)}, {bus}";

    private static void Walk(
        Dictionary<string, object?> node, string? inheritedSerial, string? inheritedModel,
        Dictionary<string, MacMedium> map, HashSet<string>? allBsdNames)
    {
        // A USB DEVICE node (device descriptor present) never inherits a hub's serial: a stick with no
        // iSerial behind a hub that has one must read as serial-less, not as the hub (Q5).
        var isUsbDevice = node.ContainsKey("idVendor") && node.ContainsKey("bDeviceClass");
        var serial = FindOwnSerial(node) ?? (isUsbDevice ? null : inheritedSerial);
        var model = FindOwnModel(node) ?? inheritedModel;
        if (node.TryGetValue("BSD Name", out var bsd) && bsd is string name && name.Length > 0)
        {
            allBsdNames?.Add(name);
            if (serial is not null)
                map[name] = new MacMedium(serial, model, AsLong(node.GetValueOrDefault("Size"))); // deeper wins
            else
                map.Remove(name); // a deeper serial-less device must not keep an outer device's serial
        }
        if (node.TryGetValue("IORegistryEntryChildren", out var kids))
            foreach (var child in AsNodes(kids))
                Walk(child, serial, model, map, allBsdNames);
    }

    private static long AsLong(object? v) => v switch
    {
        long l => l,
        int i => i,
        _ => 0,
    };

    /// <summary>Vendor + product as the device itself publishes them — "Vendor Name"/"Product Name" in a
    /// storage device's characteristics dict, "USB Vendor Name"/"USB Product Name" on a USB host device.
    /// Verified against real ioreg output on this host 2026-09-23. Descriptive only: a miss here is a
    /// blank medium line in a licence request, never a failed or substituted serial read.</summary>
    private static string? FindOwnModel(Dictionary<string, object?> node)
    {
        foreach (var dict in Scopes(node))
        {
            var vendor = Str(dict, "Vendor Name") ?? Str(dict, "USB Vendor Name");
            var product = Str(dict, "Product Name") ?? Str(dict, "USB Product Name");
            if (product is null && vendor is null)
                continue;
            return string.Join(' ', new[] { vendor, product }.Where(x => x is not null));
        }
        return null;
    }

    private static IEnumerable<Dictionary<string, object?>> Scopes(Dictionary<string, object?> node)
    {
        yield return node;
        foreach (var (key, value) in node)
            if (key != "IORegistryEntryChildren" && value is Dictionary<string, object?> nested)
                yield return nested;
    }

    private static string? Str(Dictionary<string, object?> d, string key) =>
        d.TryGetValue(key, out var v) && v is string s && !string.IsNullOrWhiteSpace(s) ? s.Trim() : null;

    /// <summary>The serial published by this node itself — either a top-level property or one inside a
    /// characteristics dict (<c>Device Characteristics</c> on storage devices). Children are never
    /// searched here; <see cref="Walk"/> owns the descent.</summary>
    private static string? FindOwnSerial(Dictionary<string, object?> node)
    {
        foreach (var (key, value) in node)
        {
            if (key == "IORegistryEntryChildren")
                continue;
            if (IsSerialKey(key) && value is string s && !string.IsNullOrWhiteSpace(s))
                return s.Trim();
            if (value is Dictionary<string, object?> nested)
                foreach (var (nk, nv) in nested)
                    if (IsSerialKey(nk) && nv is string ns && !string.IsNullOrWhiteSpace(ns))
                        return ns.Trim();
        }
        return null;
    }

    // "Serial Number" (IOBlockStorageDevice / Device Characteristics) and "USB Serial Number"
    // (IOUSBHostDevice). Deliberately NOT a loose Contains("serial"): 'sessionID'-style neighbours and
    // vendor debug keys would poison the anchor, and the fingerprint must be stable across runs.
    private static bool IsSerialKey(string key) =>
        key is "Serial Number" or "USB Serial Number";

    private static IEnumerable<Dictionary<string, object?>> AsNodes(object? o) => o switch
    {
        Dictionary<string, object?> d => new[] { d },
        List<object?> l => l.OfType<Dictionary<string, object?>>(),
        _ => Array.Empty<Dictionary<string, object?>>(),
    };
}
