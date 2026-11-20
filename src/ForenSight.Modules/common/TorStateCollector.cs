using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Dark-Web Apps intelligence. "Tor Browser is installed" is a fact a defence can explain away as
/// a bundled download that was never opened. Tor's own state file carries the timestamp it last
/// wrote, and torrc carries whether the user configured BRIDGES — pluggable transports nobody
/// enables by accident. Together those turn presence into deliberate, dated use.
///
/// Configuration and state files only. No browsing history is read here (that is the Browser Data
/// module's job) and no circuit or network activity is touched.
/// </summary>
internal static class TorStateCollector
{
    public const string SubArtifact = "Dark-Web Apps";

    private const long MaxConfigBytes = 2 * 1024 * 1024;

    // Tor's data directory, per platform and per install shape (bundle vs portable).
    private static readonly (string Relative, HostOs Os)[] DataDirectories =
    {
        ("Library/Application Support/TorBrowser-Data/Tor",                                    HostOs.MacOS),
        ("Library/Application Support/TorBrowser-Data/Browser/TorBrowser/Data/Tor",            HostOs.MacOS),
        (".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Tor",         HostOs.Linux),
        (".local/share/torbrowser/tbb/aarch64/tor-browser/Browser/TorBrowser/Data/Tor",        HostOs.Linux),
        (".tor-browser/app/Browser/TorBrowser/Data/Tor",                                       HostOs.Linux),
        (".config/tor",                                                                        HostOs.Linux),
        ("Desktop/Tor Browser/Browser/TorBrowser/Data/Tor",                                    HostOs.Windows),
        ("AppData/Roaming/tor",                                                                HostOs.Windows),
    };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var found = new List<string>();

        foreach (var home in homes)
        foreach (var (relative, os) in DataDirectories.Where(d => d.Os == context.HostOs))
        {
            var directory = Path.Combine(home, relative.Replace('/', Path.DirectorySeparatorChar));
            if (!Directory.Exists(directory))
                continue;
            found.Add(directory);

            var state = ReadLines(Path.Combine(directory, "state"), moduleId, context);
            var torrc = ReadLines(Path.Combine(directory, "torrc"), moduleId, context);
            if (state is null && torrc is null)
                continue;

            // "Bridge" lines name the transport and, for obfs4/snowflake/meek, the relay itself.
            // The transport NAME is intelligence; the bridge fingerprint is recorded because it
            // identifies which relay was used, which is subpoena-relevant.
            var bridges = torrc?
                .Where(l => l.StartsWith("Bridge ", StringComparison.OrdinalIgnoreCase))
                .Select(l => l["Bridge ".Length..].Trim())
                .ToList() ?? new List<string>();

            var useBridges = torrc?.Any(l =>
                l.Replace(" ", "").StartsWith("UseBridges1", StringComparison.OrdinalIgnoreCase)) ?? false;

            facts.Add(new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "tor configuration",
                    ["data_directory"] = directory,
                    // Tor writes this line itself, so it dates Tor's own execution rather than the
                    // file's mtime, which any copy operation would disturb.
                    // Tor writes "YYYY-MM-DD HH:MM:SS" local time; normalised so it sorts with the ISO
                    // siblings in the same fact, with the raw value kept beside it.
                    ["tor_last_written_utc"] = NormalizeTorTimestamp(Value(state, "LastWritten")),
                    ["tor_last_written_raw"] = Value(state, "LastWritten"),
                    ["tor_version"] = Value(state, "TorVersion"),
                    ["state_file_mtime_utc"] = FileTimestamps.LastWriteUtc(Path.Combine(directory, "state")),
                    ["torrc_present"] = (torrc is not null).ToString(),
                    ["uses_bridges"] = (useBridges || bridges.Count > 0).ToString(),
                    ["bridge_count"] = bridges.Count.ToString(),
                    ["bridge_transports"] = bridges.Count > 0
                        ? string.Join(", ", bridges.Select(b => b.Split(' ').FirstOrDefault() ?? "unknown").Distinct())
                        : null,
                    ["bridge_lines"] = bridges.Count > 0 ? SuspectText.Clean(string.Join(" | ", bridges.Take(20))) : null,
                    ["client_transport_plugins"] = Joined(torrc, "ClientTransportPlugin"),
                    ["socks_port"] = Value(torrc, "SocksPort"),
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId, found.Count == 0
            ? $"{SubArtifact}: no Tor data directory was found at any known location for this host, so no Tor " +
              "configuration or last-use timestamp could be read. That is 'no data directory present', not 'Tor was " +
              "never used' — a portable Tor Browser carries its own data directory with it on removable media, and " +
              "leaves nothing at these paths."
            : $"{SubArtifact}: read Tor configuration/state from {found.Count} data director{(found.Count == 1 ? "y" : "ies")} — " +
              string.Join(", ", found) + ". Configuration and state files only: no browsing history, no circuit " +
              "information, and no network activity was touched. 'tor_last_written' is a timestamp Tor writes into " +
              "its own state file, so it dates Tor's execution rather than the file being copied.");

        return facts;
    }

    private static List<string>? ReadLines(string path, string moduleId, CollectionContext context)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
            return System.Text.Encoding.UTF8.GetString(bytes)
                .Split('\n')
                .Select(l => l.Trim())
                .Where(l => l.Length > 0 && !l.StartsWith('#'))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }
    }

    /// <summary>Tor's own "YYYY-MM-DD HH:MM:SS" (local time, no zone) to round-trip UTC.</summary>
    private static string? NormalizeTorTimestamp(string? raw) =>
        DateTime.TryParseExact(raw, "yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeLocal | System.Globalization.DateTimeStyles.AdjustToUniversal,
            out var parsed)
            ? parsed.ToString("O")
            : null;

    private static string? Value(List<string>? lines, string key) => lines?
        .FirstOrDefault(l => l.StartsWith(key + " ", StringComparison.OrdinalIgnoreCase))?[(key.Length + 1)..].Trim();

    private static string? Joined(List<string>? lines, string key)
    {
        var matches = lines?
            .Where(l => l.StartsWith(key + " ", StringComparison.OrdinalIgnoreCase))
            .Select(l => l[(key.Length + 1)..].Trim())
            .ToList();
        return matches is { Count: > 0 } ? string.Join(" | ", matches) : null;
    }

}
