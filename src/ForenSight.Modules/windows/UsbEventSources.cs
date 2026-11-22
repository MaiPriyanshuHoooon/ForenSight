using System.Buffers.Binary;
using System.Globalization;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.Windows;

/// <summary>One Microsoft-Windows-Partition/Diagnostic 1006 record (a disk arrival or removal).</summary>
internal sealed record UsbPartitionEvent(
    DateTime TimeUtc, ulong RecordId, string? ParentId, string? SerialNumber, string? Manufacturer, string? Model,
    string? Revision, long? Capacity, bool Connect, byte[]? PartitionTable, IReadOnlyList<byte[]> Vbrs);

/// <summary>One Microsoft-Windows-Kernel-PnP/Configuration 400/410/420 record for a device instance id.</summary>
internal sealed record UsbPnpEvent(DateTime TimeUtc, int EventId, string InstanceId);

/// <summary>One setupapi.dev.log "Device Install" section; the stamp is host LOCAL time with no offset recorded.</summary>
internal sealed record UsbSetupSection(string InstanceId, string LocalStamp, DateTime Local);

/// <summary>A filesystem identified from a volume boot record, with its 32-bit serial as XXXX-XXXX.</summary>
internal sealed record UsbVbrInfo(string Filesystem, string VolumeSerial);

/// <summary>Pure decoders for the USB event sources and the MountedDevices binary shapes. No I/O.</summary>
internal static class UsbEventSources
{
    private const int MaxHexChars = 16 * 1024; // a VBR/partition table is 512 B..a few KB; hostile fields are bounded
    private const int MaxSetupLineChars = 1024;

    public static UsbPartitionEvent? ToPartitionEvent(EvtxParser.EventRecord r)
    {
        if (r.EventId != 1006)
            return null;
        string? F(string name) => r.EventData.FirstOrDefault(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

        long? capacity = long.TryParse(F("Capacity"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var c) ? c : null;
        var table = HexToBytes(F("PartitionTable")); // NOT PartitionTableBytes, which is only the byte count
        var vbrs = r.EventData
            .Where(kv => kv.Key.StartsWith("Vbr", StringComparison.OrdinalIgnoreCase))
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => HexToBytes(kv.Value))
            .Where(b => b is { Length: > 0 } && b.Any(x => x != 0))
            .Select(b => b!).ToList();

        // A removal record carries a zero capacity and zeroed tables; anything with real bytes or size is an arrival.
        var hasBytes = (table is not null && table.Any(x => x != 0)) || vbrs.Count > 0;
        var connect = (capacity ?? 0) > 0 || hasBytes || capacity is null;
        if (r.TimeCreatedUtc is not { } at) return null; // undated record cannot be placed on the device timeline
        return new UsbPartitionEvent(at, r.RecordId, F("ParentId"), F("SerialNumber"),
            F("Manufacturer"), F("Model"), F("Revision"), capacity, connect, table, vbrs);
    }

    public static UsbPnpEvent? ToPnpEvent(EvtxParser.EventRecord r)
    {
        if (r.EventId is not (400 or 410 or 420))
            return null;
        var id = r.EventData.FirstOrDefault(kv => kv.Key.Equals("DeviceInstanceId", StringComparison.OrdinalIgnoreCase)).Value;
        return string.IsNullOrWhiteSpace(id) || r.TimeCreatedUtc is not { } at ? null : new UsbPnpEvent(at, r.EventId, id.Trim());
    }

    /// <summary>Tolerant hex decode ("EB5290..", "0xEB 52 ..", "EB-52"); null for empty, odd or over-long input.</summary>
    internal static byte[]? HexToBytes(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxHexChars * 3)
            return null;
        var sb = new System.Text.StringBuilder(text.Length);
        var s = text.AsSpan().Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            s = s[2..];
        foreach (var ch in s)
            if (Uri.IsHexDigit(ch))
                sb.Append(ch);
            else if (ch is not (' ' or '-' or ':' or ',' or '\r' or '\n' or '\t'))
                return null;
        if (sb.Length == 0 || sb.Length % 2 != 0 || sb.Length > MaxHexChars)
            return null;
        try { return Convert.FromHexString(sb.ToString()); }
        catch (FormatException) { return null; }
    }

    // ---- Volume boot record -> filesystem + volume serial ------------------------------------

    public static UsbVbrInfo? ParseVbr(byte[] v)
    {
        static string Fmt(uint s) => $"{s >> 16:X4}-{s & 0xFFFF:X4}";
        static bool At(byte[] b, int o, string tag) =>
            b.Length >= o + tag.Length && System.Text.Encoding.ASCII.GetString(b, o, tag.Length) == tag;

        if (At(v, 3, "NTFS    ") && v.Length >= 0x4C)
            return new UsbVbrInfo("NTFS", Fmt(BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(0x48, 4))));
        if (At(v, 3, "EXFAT   ") && v.Length >= 0x68)
            return new UsbVbrInfo("exFAT", Fmt(BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(0x64, 4))));
        if (At(v, 0x52, "FAT32   ") && v.Length >= 0x47)
            return new UsbVbrInfo("FAT32", Fmt(BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(0x43, 4))));
        if ((At(v, 0x36, "FAT16   ") || At(v, 0x36, "FAT12   ")) && v.Length >= 0x2B)
            return new UsbVbrInfo(At(v, 0x36, "FAT16   ") ? "FAT16" : "FAT12",
                Fmt(BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(0x27, 4))));
        return null;
    }

    // ---- Partition tables -> keys MountedDevices uses ----------------------------------------

    /// <summary>One partition from the 1006 PartitionTable field (a DRIVE_LAYOUT_INFORMATION_EX): GPT partition id or MBR signature + byte offset.</summary>
    public readonly record struct UsbPart(bool Gpt, uint Signature, ulong Offset, Guid Id);

    /// <summary>Decodes DRIVE_LAYOUT_INFORMATION_EX: style@0 count@4, MBR signature@8, 144-byte PARTITION_INFORMATION_EX entries from byte 48. Never throws.</summary>
    public static List<UsbPart> ParsePartitionTable(byte[]? t)
    {
        var result = new List<UsbPart>();
        if (t is null || t.Length < 48 + 144) return result;
        var style = BinaryPrimitives.ReadUInt32LittleEndian(t.AsSpan(0, 4));
        var count = Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(t.AsSpan(4, 4)), 128u);
        if (style > 1) return result;
        var sig = BinaryPrimitives.ReadUInt32LittleEndian(t.AsSpan(8, 4));
        for (var i = 0; i < count; i++)
        {
            var o = 48 + i * 144;
            if (o + 144 > t.Length) break;
            var offset = BinaryPrimitives.ReadUInt64LittleEndian(t.AsSpan(o + 8, 8));
            var length = BinaryPrimitives.ReadUInt64LittleEndian(t.AsSpan(o + 16, 8));
            if (length == 0) continue;
            if (style == 1) result.Add(new UsbPart(true, 0, offset, new Guid(t.AsSpan(o + 48, 16))));
            else result.Add(new UsbPart(false, sig, offset, Guid.Empty));
        }
        return result;
    }

    // ---- setupapi.dev.log ---------------------------------------------------------------------

    private static readonly Regex SectionHeader = new(
        @"^>>>\s+\[(?:[^\]\-]*Device Install[^\]\-]*)-\s*(?<id>[^\]]+)\]\s*$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly Regex SectionStart = new(
        @"^>>>\s+Section start\s+(?<d>\d{4}/\d{2}/\d{2})\s+(?<t>\d{2}:\d{2}:\d{2})(?:\.\d+)?",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>Install sections for USB\VID_ and USBSTOR\ devices only (setupapi covers every device on the machine).</summary>
    public static List<UsbSetupSection> ParseSetupApi(string text)
    {
        var result = new List<UsbSetupSection>();
        string? pendingId = null;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Length > MaxSetupLineChars ? rawLine[..MaxSetupLineChars] : rawLine;
            line = line.TrimEnd('\r');
            try
            {
                if (line.StartsWith(">>>  [", StringComparison.Ordinal) || line.StartsWith(">>> [", StringComparison.Ordinal))
                {
                    var m = SectionHeader.Match(line);
                    pendingId = m.Success ? m.Groups["id"].Value.Trim() : null;
                    if (pendingId is not null
                        && !(pendingId.StartsWith("USB\\VID_", StringComparison.OrdinalIgnoreCase)
                             || pendingId.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase))
                        || pendingId?.Contains("&MI_", StringComparison.OrdinalIgnoreCase) == true)
                        pendingId = null;
                }
                else if (pendingId is not null && line.StartsWith(">>>", StringComparison.Ordinal))
                {
                    var m = SectionStart.Match(line);
                    if (m.Success && DateTime.TryParseExact($"{m.Groups["d"].Value} {m.Groups["t"].Value}", "yyyy/MM/dd HH:mm:ss",
                            CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
                    {
                        result.Add(new UsbSetupSection(pendingId, $"{local:yyyy-MM-dd HH:mm:ss}", local));
                        pendingId = null;
                    }
                }
            }
            catch (RegexMatchTimeoutException) { pendingId = null; }
        }
        return result;
    }
}
