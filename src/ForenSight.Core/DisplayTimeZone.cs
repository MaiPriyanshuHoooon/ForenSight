using System.Globalization;

namespace ForenSight.Core;

/// <summary>The zone the report DISPLAYS instants in (converted by the report's Intl, never in C#); IANA list + CLDR Windows map embedded because InvariantGlobalization means no ICU.</summary>
public static class DisplayTimeZone
{
    public const string Utc = "UTC";
    public const string India = "Asia/Kolkata";

    // AliasOf set = a tzdata link (Asia/Calcutta -> Asia/Kolkata); such rows are accepted but never listed.
    private sealed record Row(string Iana, string? WindowsId, bool Primary, string? AliasOf);

    private static readonly Lazy<List<Row>> Rows = new(Load);

    private static List<Row> Load()
    {
        using var stream = typeof(DisplayTimeZone).Assembly.GetManifestResourceStream("ForenSight.Core.Resources.timezones.tsv")
            ?? throw new InvalidOperationException("Embedded resource timezones.tsv is missing.");
        using var reader = new StreamReader(stream);
        var rows = new List<Row>();
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;
            var cols = line.Split('\t');
            var flag = cols.Length > 2 ? cols[2] : "";
            rows.Add(new Row(cols[0], cols.Length > 1 && cols[1].Length > 0 ? cols[1] : null, flag == "*",
                flag.StartsWith('=') ? flag[1..] : null));
        }
        return rows;
    }

    /// <summary>Every IANA id offered, sorted ordinally (tzdata zone.tab, the CLDR-mapped zones, and UTC).</summary>
    public static IReadOnlyList<string> AllIds { get; } = Rows.Value.Where(r => r.AliasOf is null).Select(r => r.Iana).ToList();

    /// <summary>IANA id of this machine's zone; on Unix TZ and the /etc/localtime link name win, since .NET guesses macOS ids by content (Asia/Calcutta).</summary>
    public static string SystemId()
    {
        if (OperatingSystem.IsWindows())
            return FromHostId(TimeZoneInfo.Local.Id, windows: true) ?? Utc;
        return FromHostId(Environment.GetEnvironmentVariable("TZ")?.TrimStart(':') ?? "", windows: false)
            ?? FromHostId(LocaltimeLinkZone() ?? "", windows: false)
            ?? FromHostId(TimeZoneInfo.Local.Id, windows: false)
            ?? Utc;
    }

    // readlink only (the same call the runtime's own TimeZoneInfo.Local makes); never opens the file.
    private static string? LocaltimeLinkZone()
    {
        try
        {
            var target = new FileInfo("/etc/localtime").LinkTarget;
            var at = target?.LastIndexOf("zoneinfo/", StringComparison.Ordinal) ?? -1;
            return at < 0 ? null : target![(at + "zoneinfo/".Length)..];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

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

    /// <summary>The zone's UTC offset right now, or null when this host cannot resolve it (never throws).</summary>
    public static TimeSpan? CurrentOffset(string id)
    {
        if (id == Utc)
            return TimeSpan.Zero;
        try
        {
            // Windows resolves only its own ids without ICU, so go through the CLDR mapping there.
            var hostId = OperatingSystem.IsWindows() ? Rows.Value.FirstOrDefault(r => r.Iana == id)?.WindowsId : id;
            return hostId is not null && TimeZoneInfo.TryFindSystemTimeZoneById(hostId, out var tz)
                ? tz.GetUtcOffset(DateTimeOffset.UtcNow)
                : null;
        }
        catch (Exception ex) when (ex is InvalidTimeZoneException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }

    /// <summary>"Asia/Kolkata (UTC+05:30)" — the id alone when the offset cannot be resolved here.</summary>
    public static string Describe(string id) =>
        CurrentOffset(id) is { } offset
            ? $"{id} (UTC{(offset < TimeSpan.Zero ? "-" : "+")}{offset.Duration().ToString(@"hh\:mm", CultureInfo.InvariantCulture)})"
            : id;
}
