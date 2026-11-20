using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Messaging Apps intelligence. The walk reports that Signal is installed; what an examiner
/// actually needs to plan the case is whether a local message store EXISTS, how big it is, when it
/// last changed, and whether its contents are encrypted at rest.
///
/// That combination sets expectations honestly. A 340MB encrypted Signal database means
/// substantial history exists and recovering it needs the keychain and a Lab pass — worth
/// prioritising over a dozen other exhibits. An installed client with no store means the account
/// was never used on this machine, which is the opposite finding and equally worth knowing.
///
/// DELIBERATELY NOT COLLECTED: the SQLCipher key in Signal's config.json, Discord's auth token, and
/// Telegram's tdata key material. Those are recognised so they can be counted and skipped — this
/// module says what exists, never hands over the means to open it or impersonate the account.
/// No message body is read at any point.
/// </summary>
internal static class MessagingStoreCollector
{
    public const string SubArtifact = "Messaging Apps";

    private sealed record App(string Name, string Relative, HostOs Os, string StoreRelative, bool EncryptedAtRest, string Note);

    private static readonly App[] Apps =
    {
        new("Signal", "Library/Application Support/Signal", HostOs.MacOS, "sql/db.sqlite", true,
            "SQLCipher-encrypted. The key is held in the OS keychain and in this app's own config.json; recovering message content is a Lab-Mode task requiring that key."),
        new("Signal", ".config/Signal", HostOs.Linux, "sql/db.sqlite", true,
            "SQLCipher-encrypted. The key is held in the OS keyring and in this app's own config.json; recovering message content is a Lab-Mode task requiring that key."),
        new("Signal", "AppData/Roaming/Signal", HostOs.Windows, "sql/db.sqlite", true,
            "SQLCipher-encrypted. The key is DPAPI-protected and also present in this app's own config.json; recovering message content is a Lab-Mode task requiring that key."),

        new("Telegram Desktop", "Library/Application Support/Telegram Desktop", HostOs.MacOS, "tdata", true,
            "tdata is encrypted with a key derived from the local passcode (empty by default). Content recovery is a Lab-Mode task."),
        new("Telegram Desktop", ".local/share/TelegramDesktop", HostOs.Linux, "tdata", true,
            "tdata is encrypted with a key derived from the local passcode (empty by default). Content recovery is a Lab-Mode task."),
        new("Telegram Desktop", "AppData/Roaming/Telegram Desktop", HostOs.Windows, "tdata", true,
            "tdata is encrypted with a key derived from the local passcode (empty by default). Content recovery is a Lab-Mode task."),

        new("WhatsApp", "Library/Group Containers/group.net.whatsapp.WhatsApp.shared", HostOs.MacOS, "ChatStorage.sqlite", false,
            "ChatStorage.sqlite is ordinary SQLite on this platform — message content is readable in Lab Mode without a key."),
        new("WhatsApp", "AppData/Roaming/WhatsApp", HostOs.Windows, "Databases", false,
            "Local databases present; readability varies by client version."),

        new("Discord", "Library/Application Support/discord", HostOs.MacOS, "Local Storage/leveldb", false,
            "Discord keeps no local message archive — messages live server-side. The LevelDB store holds session state and an auth token, which this module does not read."),
        new("Discord", ".config/discord", HostOs.Linux, "Local Storage/leveldb", false,
            "Discord keeps no local message archive — messages live server-side. The LevelDB store holds session state and an auth token, which this module does not read."),
        new("Discord", "AppData/Roaming/discord", HostOs.Windows, "Local Storage/leveldb", false,
            "Discord keeps no local message archive — messages live server-side. The LevelDB store holds session state and an auth token, which this module does not read."),

        new("Session", "Library/Application Support/Session", HostOs.MacOS, "sql/db.sqlite", true,
            "SQLCipher-encrypted, same shape as Signal. Content recovery is a Lab-Mode task requiring the key."),
    };

    // Files whose CONTENT is key/token material. Named so they can be counted and skipped.
    private static readonly string[] SecretBearingFiles = { "config.json", "key_datas", "leveldb" };

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var secretsSkipped = 0;

        foreach (var home in homes)
        foreach (var app in Apps.Where(a => a.Os == context.HostOs))
        {
            var appRoot = Path.Combine(home, app.Relative.Replace('/', Path.DirectorySeparatorChar));
            if (!Directory.Exists(appRoot))
                continue;

            var storePath = Path.Combine(appRoot, app.StoreRelative.Replace('/', Path.DirectorySeparatorChar));
            var isDirectory = Directory.Exists(storePath);
            var isFile = File.Exists(storePath);

            long size = 0;
            string? modified = null;
            if (isFile)
            {
                size = SafeLength(storePath);
                modified = FileTimestamps.LastWriteUtc(storePath);
            }
            else if (isDirectory)
            {
                (size, modified) = DirectorySizeAndNewest(storePath, moduleId, context);
            }

            // Counted, never opened. Their presence is worth reporting; their contents are not ours.
            // Searched at BOTH the app root and inside the store, because Telegram keeps key_datas
            // under tdata/ — counting only the root under-reports against a disclosure that names it.
            secretsSkipped += SecretBearingRoots(appRoot, storePath)
                .SelectMany(root => SecretBearingFiles.Select(name => Path.Combine(root, name)))
                // The store PATH itself can be the secret-bearing item — Discord's is
                // "Local Storage/leveldb", so combining roots with names produced
                // ".../leveldb/leveldb" and the store went uncounted while the disclosure named it.
                .Append(SecretBearingFiles.Contains(Path.GetFileName(storePath), StringComparer.OrdinalIgnoreCase)
                    ? storePath : null)
                .Where(candidate => candidate is not null)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count(candidate => File.Exists(candidate!) || Directory.Exists(candidate!));

            facts.Add(new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "messaging store",
                    ["app"] = app.Name,
                    ["app_data_root"] = appRoot,
                    ["store_path"] = isFile || isDirectory ? storePath : null,
                    // Installed-with-no-store is a real and distinct finding from installed-and-used.
                    ["store_present"] = (isFile || isDirectory).ToString(),
                    ["store_bytes"] = isFile || isDirectory ? size.ToString() : null,
                    ["store_last_modified_utc"] = modified,
                    ["encrypted_at_rest"] = app.EncryptedAtRest.ToString(),
                    ["content_read"] = "False",
                    ["recovery_note"] = app.Note,
                }));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId, facts.Count == 0
            ? $"{SubArtifact}: no messaging app data folder was found on this host. That is 'no client data " +
              "present', not 'no messaging took place' — a web client, a phone, or a client whose data was removed all " +
              "leave nothing at these paths."
            : $"{SubArtifact}: inventoried {facts.Count} messaging client data director{(facts.Count == 1 ? "y" : "ies")}. Store size and " +
              "timestamps only — no message body was read and no database was opened. " +
              $"{secretsSkipped} key/token-bearing file{(secretsSkipped == 1 ? "" : "s")} (Signal/Session config.json, Telegram key_datas, Discord " +
              "LevelDB session store) were recognised and not read: this module reports what exists, " +
              "never the material needed to decrypt it or impersonate the account. Where a store is marked encrypted " +
              "at rest, its content is not recoverable from this scan and needs a Lab-Mode pass with the key.");

        return facts;
    }

    /// <summary>Directories a key/token file could sit in for a given client.</summary>
    private static IEnumerable<string> SecretBearingRoots(string appRoot, string storePath)
    {
        yield return appRoot;
        var storeDirectory = Directory.Exists(storePath) ? storePath : Path.GetDirectoryName(storePath);
        if (!string.IsNullOrEmpty(storeDirectory) &&
            !string.Equals(storeDirectory, appRoot, StringComparison.OrdinalIgnoreCase))
            yield return storeDirectory;
    }

    private static (long Bytes, string? NewestUtc) DirectorySizeAndNewest(
        string path, string moduleId, CollectionContext context)
    {
        long total = 0;
        DateTime newest = DateTime.MinValue;
        try
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", new EnumerationOptions
                     {
                         RecurseSubdirectories = true,
                         IgnoreInaccessible = true,
                         AttributesToSkip = FileAttributes.ReparsePoint,
                         MaxRecursionDepth = 6,
                     }))
            {
                try
                {
                    var info = new FileInfo(file);
                    total += info.Length;
                    if (info.LastWriteTimeUtc > newest)
                        newest = info.LastWriteTimeUtc;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: the size of '{path}' could not be fully measured ({ex.GetType().Name}: {ex.Message}). The reported size is a lower bound.");
        }

        return (total, newest == DateTime.MinValue ? null : newest.ToString("O"));
    }

    private static long SafeLength(string path)
    {
        try { return new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

}
