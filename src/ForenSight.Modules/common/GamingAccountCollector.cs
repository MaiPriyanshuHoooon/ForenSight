using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Gaming Apps intelligence. On its own "Steam is installed" is close to noise, which is why this
/// category is easy to dismiss — but game platforms carry voice and text chat, and in child
/// exploitation cases a platform handle is frequently the ONLY identifier a victim can give.
///
/// Steam's loginusers.vdf maps that handle to a SteamID64 and a last-login timestamp. A SteamID64
/// is directly actionable: it is the identifier legal process to Valve is addressed to, and it
/// links the account a victim names to this specific machine.
///
/// Account metadata only. No chat log is read here.
/// </summary>
internal static class GamingAccountCollector
{
    public const string SubArtifact = "Gaming Apps";

    private const long MaxConfigBytes = 4 * 1024 * 1024;

    private static readonly (string Relative, HostOs Os)[] SteamConfigs =
    {
        ("Library/Application Support/Steam/config/loginusers.vdf", HostOs.MacOS),
        (".steam/steam/config/loginusers.vdf",                      HostOs.Linux),
        (".local/share/Steam/config/loginusers.vdf",                HostOs.Linux),
        (".var/app/com.valvesoftware.Steam/data/Steam/config/loginusers.vdf", HostOs.Linux),
        ("AppData/Local/Steam/config/loginusers.vdf",               HostOs.Windows),
    };

    // Steam on Windows installs outside the profile, so the home-relative list alone would miss
    // the common case entirely.
    private static IEnumerable<string> MachineWideSteamConfigs()
    {
        if (!OperatingSystem.IsWindows())
            yield break;
        foreach (var folder in new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles })
        {
            var root = Environment.GetFolderPath(folder);
            if (!string.IsNullOrEmpty(root))
                yield return Path.Combine(root, "Steam", "config", "loginusers.vdf");
        }
    }

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);

        var candidates = homes
            .SelectMany(home => SteamConfigs
                .Where(c => c.Os == context.HostOs)
                .Select(c => Path.Combine(home, c.Relative.Replace('/', Path.DirectorySeparatorChar))))
            .Concat(MachineWideSteamConfigs())
            .Distinct(StringComparer.OrdinalIgnoreCase);

        var read = 0;
        foreach (var path in candidates.Where(File.Exists))
        {
            read++;
            facts.AddRange(SteamAccounts(moduleId, path, context));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId, read == 0
            ? $"{SubArtifact}: no Steam login file (loginusers.vdf) was found on this host. So no gaming " +
              "account identifier could be recovered. That is 'no login config present', not 'no gaming account was " +
              "used' — an account signed in through a browser, a console, or another machine leaves nothing here."
            : $"{SubArtifact}: recovered {facts.Count} account identifier{(facts.Count == 1 ? "" : "s")} from {read} Steam login config{(read == 1 ? "" : "s")}. " +
              "Account metadata only — no chat log, friends list or game content was read. A SteamID64 is the " +
              "identifier legal process to the platform operator is addressed to.");

        return facts;
    }

    private static IEnumerable<Fact> SteamAccounts(string moduleId, string path, CollectionContext context)
    {
        Vdf.Node root;
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
            root = Vdf.Parse(System.Text.Encoding.UTF8.GetString(bytes));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubArtifact}: could not read '{path}' ({ex.GetType().Name}: {ex.Message}).");
            yield break;
        }

        if (!root.Children.TryGetValue("users", out var users))
            yield break;

        foreach (var (steamId, account) in users.Children)
        {
            yield return new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["record_type"] = "gaming account",
                    ["platform"] = "Steam",
                    // The subpoena handle, and the link between a victim-supplied handle and this machine.
                    ["steam_id64"] = steamId,
                    ["account_name"] = SuspectText.Clean(account["AccountName"]),
                    ["persona_name"] = SuspectText.Clean(account["PersonaName"]),
                    ["last_login_utc"] = Epoch(account["Timestamp"]),
                    ["most_recent_account"] = account["MostRecent"] == "1" ? "True" : "False",
                    // Credentials cached on the box mean the account opens without a password —
                    // relevant to whether an examiner can expect an authenticated session.
                    ["password_remembered"] = account["RememberPassword"] == "1" ? "True" : "False",
                    ["config_source"] = path,
                });
        }
    }

    private static string? Epoch(string? seconds) =>
        long.TryParse(seconds, out var value) && value > 0
            ? DateTimeOffset.FromUnixTimeSeconds(value).UtcDateTime.ToString("O")
            : null;
}
