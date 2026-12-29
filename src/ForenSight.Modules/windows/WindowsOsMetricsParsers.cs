using System.Globalization;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// PURE parsers/decoders for the Gateway #1 OS Artifacts Windows sub-collector — registry value
/// blobs (NetworkList SYSTEMTIME, TimeZoneInformation Bias) and `netsh wlan` text output. Split out
/// of <see cref="WindowsOsMetricsCollector"/> for the same reason <see cref="WindowsLiveIocParsers"/>
/// is split out of its collector: the collector carries <c>[SupportedOSPlatform("windows")]</c> (it
/// reads the live registry), while none of this needs a Windows host at all — keeping it here means
/// it stays directly unit-testable on the macOS dev box with no CA1416 suppression.
/// </summary>
internal static class WindowsOsMetricsParsers
{
    /// <summary>$STANDARD_INFORMATION creation time of an MFT record (record 0 = the $MFT itself), or null.</summary>
    /// <summary>A volume cannot be formatted after Windows was installed on it, so a later date means the clock was changed.</summary>
    internal static string? FormatDateNote(string? formattedUtc, string? installedUtc) =>
        DateTimeOffset.TryParse(formattedUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var f)
        && DateTimeOffset.TryParse(installedUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var i) && f > i
            ? "This date is later than the Windows install date. The computer's clock was probably changed during setup, so the exact time is not reliable."
            : null;

    internal static string? MftCreatedUtc(ReadOnlySpan<byte> record)
    {
        if (record.Length < 0x30 || !record[..4].SequenceEqual("FILE"u8)) return null;
        var attr = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(record[0x14..]);
        if (attr + 0x18 > record.Length || System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(record[attr..]) != 0x10) return null;
        var content = attr + System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(record[(attr + 0x14)..]);
        if (content + 8 > record.Length) return null;
        var ft = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(record[content..]);
        try { return ft > 0 ? DateTime.FromFileTimeUtc(ft).ToString("O") : null; }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    /// <summary>
    /// Decodes the 16-byte SYSTEMTIME the NetworkList keys store. Windows writes these in the
    /// machine's LOCAL time, so the value is rendered as recorded with no zone suffix and no
    /// conversion — stamping a 'Z' on it would assert a UTC provenance the registry never claimed.
    /// Returns null on any out-of-range field rather than fabricating a date from a malformed value.
    /// </summary>
    public static string? SystemTimeToLocalString(byte[]? raw)
    {
        if (raw is not { Length: 16 })
            return null;
        try
        {
            var year = BitConverter.ToUInt16(raw, 0);
            var month = BitConverter.ToUInt16(raw, 2);
            var day = BitConverter.ToUInt16(raw, 6);
            var hour = BitConverter.ToUInt16(raw, 8);
            var minute = BitConverter.ToUInt16(raw, 10);
            var second = BitConverter.ToUInt16(raw, 12);
            var ms = BitConverter.ToUInt16(raw, 14);
            return new DateTime(year, month, day, hour, minute, second, ms, DateTimeKind.Unspecified)
                .ToString("yyyy-MM-ddTHH:mm:ss.fff") + " (machine local time)";
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>
    /// TimeZoneInformation's Bias is a SIGNED minute count stored in a REG_DWORD, and the hive
    /// parser hands it over as an unsigned decimal string — so India (UTC+5:30, bias -330) arrives
    /// as "4294966966". Reading it unsigned put exactly that number in the first real Windows run's
    /// report. Returns (bias, offset) where offset is the human-readable UTC offset: Windows defines
    /// UTC = local + bias, so the offset is the NEGATION of the bias.
    /// </summary>
    public static (string? BiasMinutes, string? UtcOffset) DecodeTimeZoneBias(string? rawDword)
    {
        if (!uint.TryParse(rawDword, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unsigned))
            return (null, null);

        // Real-world UTC offsets span UTC-12:00 to UTC+14:00, i.e. a bias of +720 to -840. Anything
        // outside that is a malformed/garbage value: report the raw number but claim NO offset,
        // rather than rendering a confident "UTC+20:00" that no place on earth uses.
        var bias = unchecked((int)unsigned);
        if (bias > 12 * 60 || bias < -14 * 60)
            return (bias.ToString(CultureInfo.InvariantCulture), null);

        var offset = TimeSpan.FromMinutes(-bias);
        return (bias.ToString(CultureInfo.InvariantCulture),
            $"UTC{(offset < TimeSpan.Zero ? "-" : "+")}{offset.Duration():hh\\:mm}");
    }

    /// <summary>
    /// The same SYSTEMTIME as an ISO-8601 UTC instant, using the machine's OWN recorded time-zone bias
    /// (Windows defines UTC = local + bias). Emitted ALONGSIDE the local string, never instead of it:
    /// the local reading is what the OS actually recorded and stays authoritative, while the derived
    /// UTC is what lets the report sort these rows chronologically against every other artifact and
    /// re-render them in the examiner's zone.
    ///
    /// KNOWN IMPRECISION, disclosed rather than hidden: the bias in the registry is the CURRENT one.
    /// An event recorded under the opposite DST state converts one hour out, and a machine whose time
    /// zone was changed after the event converts by the wrong offset entirely. Where the two disagree,
    /// the local column is the record.
    /// </summary>
    public static string? SystemTimeToUtc(byte[]? raw, string? biasMinutes)
    {
        if (raw is not { Length: 16 } || !int.TryParse(biasMinutes, NumberStyles.Integer, CultureInfo.InvariantCulture, out var bias))
            return null;
        try
        {
            var local = new DateTime(
                BitConverter.ToUInt16(raw, 0), BitConverter.ToUInt16(raw, 2), BitConverter.ToUInt16(raw, 6),
                BitConverter.ToUInt16(raw, 8), BitConverter.ToUInt16(raw, 10), BitConverter.ToUInt16(raw, 12),
                BitConverter.ToUInt16(raw, 14), DateTimeKind.Utc);
            return local.AddMinutes(bias).ToString("o");
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>Unix-epoch REG_DWORD (CurrentVersion InstallDate) to an ISO-8601 UTC stamp. D3: the
    /// value is long.TryParse'd off a string, not bounded by REG_DWORD's 32-bit width — an
    /// out-of-range value degrades to null rather than throwing.</summary>
    public static string? UnixSecondsToUtc(string? value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
            ? EpochTime.FromUnixSeconds(seconds)?.UtcDateTime.ToString("o")
            : null;

    /// <summary>NetworkList NameType: the OS's own network-category code.</summary>
    public static string? DecodeNameType(string? value) => value switch
    {
        "6" => "wired",
        "23" => "broadband (mobile)",
        "71" => "wireless (Wi-Fi)",
        null => null,
        _ => $"unrecognised NameType {value} (not decoded rather than guessed)",
    };

    /// <summary>Parses `netsh wlan show profiles` rows: "    All User Profile     : MyNetwork".</summary>
    public static IReadOnlyList<string> ParseProfileNames(string stdOut)
    {
        var names = new List<string>();
        foreach (var line in stdOut.Split('\n'))
            if (ParseLabelledLine(line, "All User Profile") is { } value)
                names.Add(value);
        return names;
    }

    /// <summary>First "&lt;label&gt; : value" match in a netsh block, English labels only (disclosed
    /// by the caller — a localized Windows yields null here, never a wrong value).</summary>
    public static string? ParseLabelled(string stdOut, string label)
    {
        foreach (var line in stdOut.Split('\n'))
            if (ParseLabelledLine(line, label) is { } value)
                return value;
        return null;
    }

    private static string? ParseLabelledLine(string line, string label)
    {
        var idx = line.IndexOf(label, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            return null;
        var colon = line.IndexOf(':', idx + label.Length);
        if (colon < 0)
            return null;
        var value = line[(colon + 1)..].Trim();
        return value.Length == 0 ? null : value;
    }
}
