using System.Xml.Linq;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Encryption &amp; Anti-Forensics intelligence. Presence is the weakest possible signal for this
/// category: VeraCrypt being installed says nothing, but VeraCrypt's own history of which
/// containers were MOUNTED names volumes — routinely including ones on media that is not in the
/// room. That turns a report line into a seizure instruction.
///
/// Likewise a wiper: BleachBit existing is unremarkable, while BleachBit configured to overwrite
/// free space, with its configuration last written minutes after a warrant was announced, is not.
///
/// Configuration files only. No container is opened, no password is touched, nothing is mounted.
/// </summary>
internal static class AntiForensicsCollector
{
    public const string ContainerHistorySubArtifact = "Encryption & Anti-Forensics";
    public const string WiperSubArtifact = ContainerHistorySubArtifact;

    private const long MaxConfigBytes = 4 * 1024 * 1024;

    private sealed record ContainerConfig(string Tool, string RelativePath, HostOs Os);

    private static readonly ContainerConfig[] ContainerConfigs =
    {
        new("VeraCrypt", "Library/Application Support/VeraCrypt", HostOs.MacOS),
        new("VeraCrypt", ".VeraCrypt",                            HostOs.Linux),
        new("VeraCrypt", "AppData/Roaming/VeraCrypt",             HostOs.Windows),
        new("TrueCrypt", "Library/Application Support/TrueCrypt", HostOs.MacOS),
        new("TrueCrypt", ".TrueCrypt",                            HostOs.Linux),
        new("TrueCrypt", "AppData/Roaming/TrueCrypt",             HostOs.Windows),
    };

    private sealed record WiperConfig(string Tool, string RelativePath, string FileName, HostOs Os);

    private static readonly WiperConfig[] WiperConfigs =
    {
        new("BleachBit", "Library/Application Support/BleachBit", "bleachbit.ini", HostOs.MacOS),
        new("BleachBit", ".config/bleachbit",                     "bleachbit.ini", HostOs.Linux),
        new("BleachBit", "AppData/Roaming/BleachBit",             "bleachbit.ini", HostOs.Windows),
        new("CCleaner",  "Library/Application Support/CCleaner",  "ccleaner.ini",  HostOs.MacOS),
        new("CCleaner",  "AppData/Roaming/CCleaner",              "ccleaner.ini",  HostOs.Windows),
    };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var containerVolumes = 0;
        var wiperConfigs = 0;

        foreach (var home in homes)
        {
            foreach (var config in ContainerConfigs.Where(c => c.Os == context.HostOs))
            {
                var directory = Path.Combine(home, config.RelativePath.Replace('/', Path.DirectorySeparatorChar));
                if (!Directory.Exists(directory))
                    continue;

                foreach (var fact in ContainerHistory(moduleId, config.Tool, directory, context))
                {
                    containerVolumes++;
                    facts.Add(fact);
                }
            }

            foreach (var config in WiperConfigs.Where(c => c.Os == context.HostOs))
            {
                var path = Path.Combine(home, config.RelativePath.Replace('/', Path.DirectorySeparatorChar), config.FileName);
                if (!File.Exists(path))
                    continue;
                foreach (var fact in WiperConfiguration(moduleId, config.Tool, path, context))
                {
                    wiperConfigs++;
                    facts.Add(fact);
                }
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId, containerVolumes == 0
            ? $"{ContainerHistorySubArtifact}: no VeraCrypt or TrueCrypt volume history was found. No volume history or favourites list exists. " +
              "That is 'no history file present', not 'no container was ever mounted' — the history list is " +
              "user-clearable from inside VeraCrypt itself, and clearing it is a single menu item."
            : $"{ContainerHistorySubArtifact}: recovered {containerVolumes} previously-referenced container volume " +
              "path(s) from tool configuration. A path here means ForenSight recorded that volume, not that the volume " +
              "is present now — a path resolving to absent media shows a container on a device that is not " +
              "attached to this machine. No container was opened and nothing was mounted.");

        context.Footprint.Record(FootprintKind.Other, moduleId, wiperConfigs == 0
            ? $"{WiperSubArtifact}: no BleachBit or CCleaner settings file was found. So no anti-forensic tool " +
              "settings or last-interaction timestamp could be read. That is 'no config present', not 'no wiping " +
              "took place' — a portable build, a tool run once and uninstalled, or a manually cleared config all " +
              "leave nothing at these paths."
            : $"{WiperSubArtifact}: read {wiperConfigs} anti-forensic tool configuration{(wiperConfigs == 1 ? "" : "s")}. Settings and file " +
              "timestamps only — these tools keep no run log by default, so nothing here confirms that a wipe " +
              "actually executed.");

        return facts;
    }

    private static IEnumerable<Fact> ContainerHistory(string moduleId, string tool, string directory, CollectionContext context)
    {
        // VeraCrypt/TrueCrypt persist two separate lists: History.xml (volumes previously opened)
        // and Favorite Volumes.xml (volumes deliberately pinned). Both are evidence; they differ in
        // what they imply about intent, so the source is recorded per fact rather than merged away.
        foreach (var (fileName, listKind) in new[]
                 {
                     ("History.xml", "recent volume history"),
                     ("Favorite Volumes.xml", "pinned favourite volumes"),
                 })
        {
            var path = Path.Combine(directory, fileName);
            if (!File.Exists(path))
                continue;

            XDocument document;
            try
            {
                using var stream = UnlockedFileReader.OpenRegular(path);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
                using var reader = System.Xml.XmlReader.Create(new MemoryStream(bytes),
                    new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null });
                document = XDocument.Load(reader);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Xml.XmlException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{ContainerHistorySubArtifact}: could not read '{path}' ({ex.GetType().Name}: {ex.Message}).");
                continue;
            }

            var lastWritten = FileTimestamps.LastWriteUtc(path);

            foreach (var element in document.Descendants("volume"))
            {
                var volumePath = element.Value.Trim();
                if (volumePath.Length == 0)
                    continue;

                yield return new Fact(moduleId, ContainerHistorySubArtifact, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "container history",
                        ["tool"] = tool,
                        ["volume_path"] = SuspectText.Clean(volumePath),
                        ["list_kind"] = listKind,
                        ["mount_point"] = SuspectText.Clean(element.Attribute("mountpoint")?.Value),
                        ["read_only"] = element.Attribute("readonly")?.Value,
                        // Whether the referenced volume is reachable right now is the seizure-scope
                        // question: a recorded container whose media is absent is a device to find.
                        ["currently_present"] = PathLocality.ExistsLocally(volumePath, moduleId, ContainerHistorySubArtifact, context.Footprint)?.ToString(),
                        ["remote_path"] = PathLocality.IsRemote(volumePath) ? "True" : null,
                        ["config_last_written_utc"] = lastWritten,
                        ["config_source"] = path,
                    });
            }
        }
    }

    private static IEnumerable<Fact> WiperConfiguration(string moduleId, string tool, string path, CollectionContext context)
    {
        List<string> lines;
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
            lines = System.Text.Encoding.UTF8.GetString(bytes)
                .Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{WiperSubArtifact}: could not read '{path}' ({ex.GetType().Name}: {ex.Message}).");
            yield break;
        }

        // Enabled cleaners are the "what was targeted" half. Free-space overwrite is called out
        // separately because it is the option that destroys previously-deleted evidence rather
        // than merely tidying an application's own history.
        var enabled = lines
            .Where(l => l.Contains('=') && l.Split('=', 2)[1].Trim().Equals("True", StringComparison.OrdinalIgnoreCase))
            .Select(l => l.Split('=', 2)[0].Trim())
            .Where(k => k.Contains('.', StringComparison.Ordinal))
            .ToList();

        var freeSpace = enabled.Any(e => e.Contains("free_disk_space", StringComparison.OrdinalIgnoreCase)
                                      || e.Contains("freespace", StringComparison.OrdinalIgnoreCase));
        var shred = lines.Any(l => l.StartsWith("shred", StringComparison.OrdinalIgnoreCase)
                                && l.EndsWith("True", StringComparison.OrdinalIgnoreCase));

        yield return new Fact(moduleId, WiperSubArtifact, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["record_type"] = "anti-forensic tool config",
                ["tool"] = tool,
                ["enabled_cleaners"] = enabled.Count > 0 ? string.Join(", ", enabled.Take(60)) : null,
                ["enabled_cleaner_count"] = enabled.Count.ToString(),
                ["free_space_overwrite_enabled"] = freeSpace.ToString(),
                ["secure_shred_enabled"] = shred.ToString(),
                // Named for what it actually is. These tools keep no run log by default, so the
                // config's own mtime is the closest available proxy and must not be presented as
                // a confirmed execution time.
                ["config_last_written_utc"] = FileTimestamps.LastWriteUtc(path),
                ["config_source"] = path,
                ["timestamp_meaning"] = "Last modification of ForenSight's configuration file. This is a PROXY for when " +
                                        "ForenSight was last interacted with, not a record that a wipe ran — these tools " +
                                        "keep no run log by default. A wipe may have run without changing this file, " +
                                        "and this file may have changed without a wipe running.",
            });
    }

}
