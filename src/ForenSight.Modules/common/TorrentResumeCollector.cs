using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// P2P intelligence for the File Category module: the torrent client's own resume store, which
/// records what was actually downloaded and shared rather than merely that a client is installed.
///
/// Presence of qBittorrent says nothing about conduct. Its BT_backup store names every torrent,
/// where it was saved, when it completed, and how many bytes went OUT — and bytes out is the
/// difference between possession and distribution. Same for Transmission's Resume folder and
/// uTorrent/BitTorrent's resume.dat.
///
/// Metadata only: the resume store is parsed, the downloaded content is never opened.
/// </summary>
internal static class TorrentResumeCollector
{
    public const string SubArtifact = "P2P Apps";

    // A resume entry is small structured metadata; anything larger is not one.
    private const long MaxResumeBytes = 8 * 1024 * 1024;

    // A store with thousands of entries is real (long-running seedbox). Bound the work anyway so a
    // planted directory of a million files cannot stall an on-scene pass.
    private const int MaxEntriesPerStore = 5000;

    private sealed record Store(string Client, string RelativePath, HostOs Os, string Pattern);

    // Resolved under each real home directory — never a hardcoded absolute path (§4).
    private static readonly Store[] Stores =
    {
        new("qBittorrent", "Library/Application Support/qBittorrent/BT_backup", HostOs.MacOS,   "*.fastresume"),
        new("qBittorrent", ".local/share/qBittorrent/BT_backup",                HostOs.Linux,   "*.fastresume"),
        new("qBittorrent", ".local/share/data/qBittorrent/BT_backup",           HostOs.Linux,   "*.fastresume"),
        new("qBittorrent", "AppData/Local/qBittorrent/BT_backup",               HostOs.Windows, "*.fastresume"),
        new("qBittorrent", "AppData/Roaming/qBittorrent/BT_backup",             HostOs.Windows, "*.fastresume"),
        new("Transmission", "Library/Application Support/Transmission/Resume",  HostOs.MacOS,   "*.resume"),
        new("Transmission", ".config/transmission/resume",                      HostOs.Linux,   "*.resume"),
        new("Transmission", ".config/transmission-daemon/resume",               HostOs.Linux,   "*.resume"),
        new("Transmission", "AppData/Local/transmission/resume",                HostOs.Windows, "*.resume"),
        new("uTorrent",     "AppData/Roaming/uTorrent",                         HostOs.Windows, "resume.dat"),
        new("BitTorrent",   "AppData/Roaming/BitTorrent",                       HostOs.Windows, "resume.dat"),
    };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var searched = new List<string>();

        foreach (var store in Stores.Where(s => s.Os == context.HostOs))
        foreach (var home in homes)
        {
            var directory = Path.Combine(home, store.RelativePath.Replace('/', Path.DirectorySeparatorChar));
            if (!Directory.Exists(directory))
                continue;
            searched.Add(directory);

            string[] entries;
            // Sorted: an unordered truncated subset would differ between runs of the same evidence.
            try { entries = Directory.GetFiles(directory, store.Pattern).OrderBy(f => f, StringComparer.Ordinal).ToArray(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubArtifact}: '{directory}' could not be enumerated — {ex.GetType().Name}: {ex.Message}. No {store.Client} torrent was read from it.");
                continue;
            }

            if (entries.Length > MaxEntriesPerStore)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubArtifact}: '{directory}' holds {entries.Length:N0} entries, above the {MaxEntriesPerStore:N0} " +
                    "per-store cap — the first entries were parsed and the remainder was not read. The torrent list " +
                    "below is therefore incomplete for this client.");
                entries = entries.Take(MaxEntriesPerStore).ToArray();
            }

            foreach (var entry in entries)
                facts.AddRange(ParseEntry(moduleId, store.Client, entry, context));
        }

        // Scope disclosure: an empty result must be readable as "no store existed" rather than
        // "no torrents", which are opposite findings.
        context.Footprint.Record(FootprintKind.Other, moduleId, searched.Count == 0
            ? $"{SubArtifact}: no torrent-client resume store exists at any known location for this host, so no torrent " +
              "activity could be read. This is 'no store was found', not 'nothing was downloaded or shared' — a client " +
              "whose store was deleted, or one storing its state elsewhere, is indistinguishable from a machine with no torrent client here."
            : $"{SubArtifact}: read {facts.Count} torrent record{(facts.Count == 1 ? "" : "s")} from {searched.Count} resume store{(searched.Count == 1 ? "" : "s")} — " +
              string.Join(", ", searched) + ". Resume metadata only: no downloaded file body was opened, and the " +
              "recorded save paths were not walked to confirm the content is still present on disk.");

        return facts;
    }

    private static IEnumerable<Fact> ParseEntry(string moduleId, string client, string path, CollectionContext context)
    {
        byte[] bytes;
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxResumeBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
            yield break;
        }

        Dictionary<string, object> root;
        try { root = Bencode.DecodeDictionary(bytes); }
        catch (InvalidDataException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: '{path}' is not valid bencode — {ex.Message}. Skipped.");
            yield break;
        }

        // uTorrent/BitTorrent keep every torrent in ONE resume.dat keyed by .torrent filename;
        // qBittorrent and Transmission use one file per torrent.
        if (client is "uTorrent" or "BitTorrent")
        {
            foreach (var (key, value) in root)
            {
                if (key is ".fileguard" or "rec") continue;
                if (value is Dictionary<string, object> entry)
                    yield return UtorrentFact(moduleId, client, path, key, entry);
            }
            yield break;
        }

        yield return client == "Transmission"
            ? TransmissionFact(moduleId, client, path, root)
            : QbittorrentFact(moduleId, client, path, root);
    }

    private static Fact QbittorrentFact(string moduleId, string client, string path, Dictionary<string, object> d)
    {
        var uploaded = d.Number("total_uploaded");
        var downloaded = d.Number("total_downloaded");
        // qBittorrent names the file after the info-hash, which is the identifier a known-bad
        // torrent list is keyed on — prefer it over re-deriving anything from the resume blob.
        var infoHash = Path.GetFileNameWithoutExtension(path);

        return new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["record_type"] = "torrent activity",
            ["client"] = client,
            ["torrent_name"] = SuspectText.Clean(d.Text("qBt-name") ?? d.Text("name")),
            ["info_hash"] = infoHash,
            ["save_path"] = SuspectText.Clean(d.Text("qBt-savePath") ?? d.Text("save_path")),
            ["added_utc"] = Epoch(d.Number("added_time")),
            ["completed_utc"] = Epoch(d.Number("completed_time")),
            ["last_seen_complete_utc"] = Epoch(d.Number("last_seen_complete")),
            ["bytes_downloaded"] = downloaded?.ToString(),
            ["bytes_uploaded"] = uploaded?.ToString(),
            ["share_ratio"] = Ratio(uploaded, downloaded),
            ["seeding_time_seconds"] = d.Number("seeding_time")?.ToString(),
            ["resume_source"] = path,
        });
    }

    private static Fact TransmissionFact(string moduleId, string client, string path, Dictionary<string, object> d)
    {
        var uploaded = d.Number("uploaded");
        var downloaded = d.Number("downloaded");
        // Transmission's filename is "<name>.<16-hex-prefix>.resume" — the prefix is a truncated
        // info-hash, so it is labelled as a prefix rather than passed off as the full hash.
        var parts = Path.GetFileNameWithoutExtension(path).Split('.');
        // "MyFile.bar.resume" would otherwise report "bar" as an info-hash prefix.
        var candidate = parts.Length > 1 ? parts[^1] : null;
        var hashPrefix = candidate is { Length: 16 } && candidate.All(Uri.IsHexDigit) ? candidate : null;

        return new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["record_type"] = "torrent activity",
            ["client"] = client,
            ["torrent_name"] = SuspectText.Clean(d.Text("name")),
            ["info_hash_prefix"] = hashPrefix,
            ["save_path"] = SuspectText.Clean(d.Text("destination")),
            ["added_utc"] = Epoch(d.Number("added-date")),
            ["completed_utc"] = Epoch(d.Number("done-date")),
            ["last_activity_utc"] = Epoch(d.Number("activity-date")),
            ["bytes_downloaded"] = downloaded?.ToString(),
            ["bytes_uploaded"] = uploaded?.ToString(),
            ["share_ratio"] = Ratio(uploaded, downloaded),
            ["resume_source"] = path,
        });
    }

    private static Fact UtorrentFact(string moduleId, string client, string path, string torrentFile, Dictionary<string, object> d)
    {
        var uploaded = d.Number("uploaded");
        var downloaded = d.Number("downloaded");
        return new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["record_type"] = "torrent activity",
            ["client"] = client,
            ["torrent_name"] = SuspectText.Clean(d.Text("caption") ?? torrentFile),
            ["torrent_file"] = SuspectText.Clean(torrentFile),
            ["save_path"] = SuspectText.Clean(d.Text("path")),
            ["added_utc"] = Epoch(d.Number("added_on")),
            ["completed_utc"] = Epoch(d.Number("completed_on")),
            ["bytes_downloaded"] = downloaded?.ToString(),
            ["bytes_uploaded"] = uploaded?.ToString(),
            ["share_ratio"] = Ratio(uploaded, downloaded),
            ["resume_source"] = path,
        });
    }

    // A zero/absent epoch means "never completed", which must not render as 1970.
    private static string? Epoch(long? seconds) =>
        seconds is > 0 and < 253402300799
            ? DateTimeOffset.FromUnixTimeSeconds(seconds.Value).UtcDateTime.ToString("O")
            : null;

    /// <summary>Share ratio the collector emits when bytes went out but none came in.</summary>
    internal const string UploadedWithNoDownload = "uploaded with no recorded download";

    /// <summary>Upload:download ratio. Above 1.0 means more was sent than received — the
    /// distinction between possessing content and distributing it.</summary>
    private static string? Ratio(long? uploaded, long? downloaded)
    {
        if (uploaded is null)
            return null;
        // Nothing downloaded but bytes sent = content seeded from local files. Reporting null here
        // discarded the strongest distribution signal there is, so it gets an explicit sentinel.
        if (downloaded is null or 0)
            return uploaded > 0 ? UploadedWithNoDownload : null;
        return ((double)uploaded.Value / downloaded.Value).ToString("F3", System.Globalization.CultureInfo.InvariantCulture);
    }
}
