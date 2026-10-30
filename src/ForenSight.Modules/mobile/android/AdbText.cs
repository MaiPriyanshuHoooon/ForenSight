namespace ForenSight.Modules.Mobile.Android;

/// <summary>Parsers for adb's own text output (no device data beyond identity lives here).</summary>
internal static class AdbText
{
    /// <summary>One line of <c>adb devices -l</c>: serial, state, and the key:value tail
    /// (<c>product:a54xnsxx model:SM_A546E device:a54x transport_id:1</c>).</summary>
    public sealed record DeviceLine(string Serial, string State, IReadOnlyDictionary<string, string> Props);

    public static IReadOnlyList<DeviceLine> ParseDevices(string text)
    {
        var list = new List<DeviceLine>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("List of devices", StringComparison.Ordinal) || line.StartsWith('*'))
                continue;
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
                continue;
            // "no permissions (…)" is a two-word state; everything after it is still key:value.
            var state = parts[1];
            var rest = 2;
            if (state == "no" && parts.Length > 2 && parts[2] == "permissions")
            {
                state = "no permissions";
                rest = 3;
            }
            var props = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var p in parts.Skip(rest))
            {
                var colon = p.IndexOf(':');
                if (colon > 0)
                    props[p[..colon]] = p[(colon + 1)..];
            }
            list.Add(new DeviceLine(parts[0], state, props));
        }
        return list;
    }

    /// <summary>How adb reaches a device. Only <see cref="AdbTransport.Usb"/> is read (Gateway #26 §5: the cable is the
    /// trust boundary); a phone on Wi-Fi/network adb, an emulator or an mDNS-discovered device is refused.</summary>
    public enum AdbTransport { Usb, Network }

    /// <summary><c>usb:</c> (the USB device path) marks a cable on Linux and macOS. Windows adb never prints it, so
    /// there a device counts as USB unless its serial has a network shape (<c>host:port</c>, an mDNS
    /// <c>._adb-tls-</c> name) or is an emulator.</summary>
    public static AdbTransport Transport(DeviceLine line, bool windows)
    {
        var s = line.Serial;
        if (s.Contains(':') || s.Contains("._adb-tls-", StringComparison.Ordinal) || s.StartsWith("emulator-", StringComparison.Ordinal))
            return AdbTransport.Network;
        if (line.Props.ContainsKey("usb"))
            return AdbTransport.Usb;
        return windows ? AdbTransport.Usb : AdbTransport.Network;
    }

    public const string NetworkRefusal =
        "Connected over the network (Wi-Fi / TCP adb), not USB — ForenSight reads phones over a USB cable only. " +
        "Turn off wireless debugging, connect the phone with a cable, and refresh";

    /// <summary><c>getprop</c> output: <c>[ro.product.model]: [SM-A546E]</c> per line.</summary>
    public static IReadOnlyDictionary<string, string> ParseGetprop(string text)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith('['))
                continue;
            var close = line.IndexOf("]: [", StringComparison.Ordinal);
            if (close < 0 || !line.EndsWith(']'))
                continue;
            map[line[1..close]] = line[(close + 4)..^1];
        }
        return map;
    }

    /// <summary>The name a person knows the phone by: the marketing name where the OEM sets one,
    /// otherwise manufacturer + model ("samsung SM-A546E").</summary>
    public static string? ModelName(IReadOnlyDictionary<string, string> props)
    {
        foreach (var key in new[] { "ro.product.marketname", "ro.product.vendor.marketname", "ro.config.marketing_name" })
            if (props.TryGetValue(key, out var v) && v.Length > 0)
                return v;
        props.TryGetValue("ro.product.manufacturer", out var maker);
        props.TryGetValue("ro.product.model", out var model);
        var joined = string.Join(' ', new[] { maker, model }.Where(s => !string.IsNullOrWhiteSpace(s)));
        return joined.Length > 0 ? joined : null;
    }

    public static string? OsVersion(IReadOnlyDictionary<string, string> props) =>
        props.TryGetValue("ro.build.version.release", out var v) && v.Length > 0 ? "Android " + v : null;

    /// <summary>adb's device state worded for an operator, and what to do about it.</summary>
    public static (string State, bool Ready, string? Action) DescribeState(string adbState) => adbState switch
    {
        "device" => ("Ready, USB debugging allowed", true, null),
        "unauthorized" => ("Waiting for USB debugging approval", false, "Unlock the phone, tick \"Always allow from this computer\" on the USB debugging prompt, then tap \"Allow\" (without the tick, the approval ends when adb restarts, which ForenSight does between commands)"),
        "offline" => ("Offline", false, "Reconnect the cable, then unlock the phone"),
        "no permissions" => ("No USB permission on this computer", false, "Give this user access to the USB device (udev rule), then refresh"),
        "recovery" or "sideload" or "bootloader" or "rescue" => ($"In {adbState} mode", false, "Boot the phone normally"),
        _ => (adbState, false, null),
    };
}
