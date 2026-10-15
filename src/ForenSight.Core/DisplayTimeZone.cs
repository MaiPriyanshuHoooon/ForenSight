using System.Globalization;

namespace ForenSight.Core;

/// <summary>The system time zone as resolved for the report default: the IANA id, whether it was actually resolved, and how.</summary>
public sealed record SystemZoneResult(string Id, bool Resolved, string Detail);

/// <summary>The zone the report DISPLAYS instants in (converted by the report's Intl, never in C#). Zone list, Windows map and
/// offsets are embedded (timezones.tsv) so nothing here opens a host zone file; InvariantGlobalization also means no ICU.</summary>
public static class DisplayTimeZone
{
    public const string Utc = "UTC";
    public const string India = "Asia/Kolkata";

    // AliasOf set = a tzdata link (Asia/Calcutta -> Asia/Kolkata), accepted but never listed. Offsets in minutes, 2026.
    private sealed record Row(string Iana, string? WindowsId, bool Primary, string? AliasOf, int? StandardMinutes, int? SummerMinutes);

    private static readonly Lazy<List<Row>> Rows = new(Load);

    private static List<Row> Load()
    {
        using var stream = typeof(DisplayTimeZone).Assembly.GetManifestResourceStream("ForenSight.Core.Resources.timezones.tsv")
            ?? throw new InvalidOperationException("Embedded resource timezones.tsv is missing.");
        using var reader = new StreamReader(stream);
        var rows = new List<Row>();
        static int? Minutes(string[] cols, int i) =>
            cols.Length > i && int.TryParse(cols[i], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var m) ? m : null;
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;
            var cols = line.Split('\t');
            var flag = cols.Length > 2 ? cols[2] : "";
            rows.Add(new Row(cols[0], cols.Length > 1 && cols[1].Length > 0 ? cols[1] : null, flag == "*",
                flag.StartsWith('=') ? flag[1..] : null, Minutes(cols, 3), Minutes(cols, 4)));
        }
        return rows;
    }

    /// <summary>Every IANA id offered, sorted ordinally (tzdata zone.tab, the CLDR-mapped zones, and UTC).</summary>
    public static IReadOnlyList<string> AllIds { get; } = Rows.Value.Where(r => r.AliasOf is null).Select(r => r.Iana).ToList();

    /// <summary>Set once this process has read a host path to resolve the system zone; ScanRunner discloses it in the footprint.</summary>
    public static string? HostReadDisclosure { get; private set; }

    /// <summary>IANA id of this machine's zone, or UTC when unresolved (see <see cref="SystemZone"/> for whether it was).</summary>
    public static string SystemId() => SystemZone().Id;

    /// <summary>Unix: the TZ variable, then the /etc/localtime link NAME (readlink only). Windows: the configured Windows id through CLDR.
    /// No zone file is ever opened; an unresolvable setting defaults to UTC and says so.</summary>
    public static SystemZoneResult SystemZone()
    {
        if (OperatingSystem.IsWindows())
        {
            // TimeZoneInfo.Local on Windows reads the registry setting, not a zone file.
            var windowsId = TimeZoneInfo.Local.Id;
            HostReadDisclosure = "The Windows time-zone setting (registry TimeZoneInformation, read through TimeZoneInfo.Local) was read to name the system time zone.";
            return FromHostId(windowsId, windows: true) is { } mapped
                ? new(mapped, true, $"the Windows time-zone setting '{windowsId}', mapped through CLDR windowsZones")
                : Unresolved($"Windows time-zone id '{windowsId}' is not in the embedded CLDR map");
        }

        var tz = Environment.GetEnvironmentVariable("TZ");
        if (FromTzVariable(tz) is { } fromTz)
            return new(fromTz, true, $"the TZ environment variable ('{tz}')");

        string? link = null;
        try
        {
            link = new FileInfo("/etc/localtime").LinkTarget; // readlink(2) on the link; the target file is not opened
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        HostReadDisclosure = "Host path read to name the system time zone: '/etc/localtime' — readlink only (the link's name was read; the zone " +
            "file it points to was not opened). Reading a symbolic link can update the link's own access time on relatime/strictatime mounts.";
        if (link is not null && FromZoneinfoPath(link) is { } fromLink)
            return new(fromLink, true, $"the /etc/localtime symbolic link ('{link}')");

        return Unresolved($"TZ is {(string.IsNullOrEmpty(tz) ? "unset" : $"'{tz}' (not an IANA zone name)")}, and /etc/localtime " +
            (link is null ? "is not a symbolic link or could not be read" : $"points to '{link}', which names no known zone"));
    }

    private static SystemZoneResult Unresolved(string why) =>
        new(Utc, false, $"could not resolve the system time zone; defaulted to UTC ({why})");

    /// <summary>Parses a TZ value: ':' prefix, a zone name, or a zoneinfo file path. POSIX rule strings and empty values give null.</summary>
    internal static string? FromTzVariable(string? tz)
    {
        if (string.IsNullOrWhiteSpace(tz))
            return null;
        tz = tz.Trim().TrimStart(':');
        return tz.StartsWith('/') ? FromZoneinfoPath(tz) : FromHostId(StripTreePrefix(tz), windows: false);
    }

    /// <summary>The zone named by a path ending in ".../zoneinfo/[posix/|right/]Area/City", else null.</summary>
    internal static string? FromZoneinfoPath(string path)
    {
        var at = path.LastIndexOf("zoneinfo/", StringComparison.Ordinal);
        return at < 0 ? null : FromHostId(StripTreePrefix(path[(at + "zoneinfo/".Length)..]), windows: false);
    }

    private static string StripTreePrefix(string name) =>
        name.StartsWith("posix/", StringComparison.Ordinal) ? name["posix/".Length..]
        : name.StartsWith("right/", StringComparison.Ordinal) ? name["right/".Length..]
        : name;

    /// <summary>Maps a host zone id to IANA: a Windows id through CLDR, an IANA id (macOS/Linux) canonicalised. Null when unmappable.</summary>
    internal static string? FromHostId(string hostId, bool windows) =>
        windows
            ? Rows.Value.FirstOrDefault(r => r.Primary && string.Equals(r.WindowsId, hostId, StringComparison.OrdinalIgnoreCase))?.Iana
            : Normalize(hostId);

    /// <summary>Canonical spelling of an accepted zone (case-insensitive; a tzdata alias maps to its target), else null.</summary>
    public static string? Normalize(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
            return null;
        id = id.Trim();
        var row = Rows.Value.FirstOrDefault(r => string.Equals(r.Iana, id, StringComparison.OrdinalIgnoreCase));
        return row?.AliasOf ?? row?.Iana;
    }

    /// <summary>Null when <paramref name="id"/> is acceptable, otherwise the operator-facing reason.</summary>
    public static string? Validate(string? id) =>
        Normalize(id) is not null
            ? null
            : $"'{id}' is not a recognised IANA time zone id. Use a name such as 'Asia/Kolkata', 'Europe/London' or 'UTC'.";

    /// <summary>"Asia/Kolkata (UTC+05:30)", "Europe/London (UTC+00:00 / +01:00 summer)", or "UTC" — from embedded offsets only.</summary>
    public static string Describe(string id)
    {
        var canonical = Normalize(id) ?? id;
        if (canonical == Utc)
            return Utc;
        var row = Rows.Value.FirstOrDefault(r => r.Iana == canonical);
        if (row?.StandardMinutes is not { } standard)
            return canonical;
        return row.SummerMinutes is { } summer
            ? $"{canonical} (UTC{Offset(standard)} / {Offset(summer)} summer)"
            : $"{canonical} (UTC{Offset(standard)})";
    }

    private static string Offset(int minutes) =>
        $"{(minutes < 0 ? "-" : "+")}{Math.Abs(minutes) / 60:00}:{Math.Abs(minutes) % 60:00}";
}
