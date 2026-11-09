using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;

namespace ForenSight.Modules.Mobile;

/// <summary>What the backup holds: file count per domain (null when the file list could not be counted), the bundle ids Manifest.plist lists,
/// and what each parser did with its database (app id → coverage text: parsed with its row count, failed, or not in the backup).</summary>
internal sealed record BackupInventory(IReadOnlyDictionary<string, int>? DomainFiles, IReadOnlyList<string> BackedUpApplications, IReadOnlyDictionary<string, string> ParserResults);

/// <summary>
/// Per-app answer to "what did this scan read of this app?" so an empty chat tab is never mistaken for an empty app.
/// A decoded fact on every Installed Applications row (<c>data_coverage</c>), plus one footprint line naming the chat apps found.
/// </summary>
internal static class PhoneCoverage
{
    public const string Field = "data_coverage";

    // Chat apps worth naming (bundle id → name); curated, so an unlisted messenger gets a row state but no footprint line.
    private static readonly Dictionary<string, string> IosChatApps = new(StringComparer.OrdinalIgnoreCase)
    {
        ["net.whatsapp.WhatsApp"] = "WhatsApp", ["net.whatsapp.WhatsAppSMB"] = "WhatsApp Business", ["ph.telegra.Telegraph"] = "Telegram",
        ["org.whispersystems.signal"] = "Signal", ["com.facebook.Messenger"] = "Messenger", ["com.burbn.instagram"] = "Instagram",
        ["com.viber"] = "Viber", ["com.skype.skype"] = "Skype", ["com.toyopagroup.picaboo"] = "Snapchat", ["com.tencent.xin"] = "WeChat",
        ["jp.naver.line"] = "LINE", ["com.hammerandchisel.discord"] = "Discord", ["ch.threema.iapp"] = "Threema",
    };

    private static readonly Dictionary<string, string> AndroidChatApps = new(StringComparer.OrdinalIgnoreCase)
    {
        ["com.whatsapp"] = "WhatsApp", ["com.whatsapp.w4b"] = "WhatsApp Business", ["org.telegram.messenger"] = "Telegram",
        ["org.thoughtcrime.securesms"] = "Signal", ["com.facebook.orca"] = "Messenger", ["com.instagram.android"] = "Instagram",
        ["com.viber.voip"] = "Viber", ["com.skype.raider"] = "Skype", ["com.snapchat.android"] = "Snapchat", ["com.tencent.mm"] = "WeChat",
        ["jp.naver.line.android"] = "LINE", ["com.discord"] = "Discord", ["ch.threema.app"] = "Threema",
    };

    // Apps that keep their data out of an iOS backup on purpose.
    private static readonly Dictionary<string, string> NotInBackupReason = new(StringComparer.OrdinalIgnoreCase)
    {
        ["org.whispersystems.signal"] = "Signal excludes its data from backups by design",
    };

    public const string AndroidSandbox = "app data not read — each app's private files sit in a sandbox Android does not open to a non-root USB reader; " +
        "only what the system exposes was read: its SMS, call, contact and app lists, the Collector app's stream and logcat";

    /// <summary>The state of one iOS app: parsed / in the backup but unparsed (with its file count) / not in the backup.</summary>
    public static string Ios(string bundleId, BackupInventory? backup, bool backupNotSelected = false)
    {
        if (backup is null)
            return backupNotSelected ? "not selected — no category the operator selected needs the backup, so it was not taken" : "backup not read — this app's data was not collected";
        if (backup.ParserResults.TryGetValue(bundleId, out var result))
            return result;
        if (backup.DomainFiles is null)
            return "backup read, but its file list could not be counted — this app's files were not checked";
        var files = AppFiles(bundleId, backup);
        if (files > 0 && IosParsers.Registry.Any(x => string.Equals(x.AppId, bundleId, StringComparison.OrdinalIgnoreCase)))
            return $"parser ready, but the database(s) it reads are not in the backup ({files.ToString("N0", CultureInfo.InvariantCulture)} other files of the app are); nothing was read";
        if (files > 0)
            return $"in the backup, no parser yet ({files.ToString("N0", CultureInfo.InvariantCulture)} files)";
        return "not in the backup" + (NotInBackupReason.TryGetValue(bundleId, out var why) ? " — " + why : "");
    }

    // The app's own container, its extensions and its shared group container ("AppDomainGroup-group.<id>.shared").
    private static int AppFiles(string bundleId, BackupInventory backup) =>
        backup.DomainFiles!.Where(d => d.Key == "AppDomain-" + bundleId || d.Key.StartsWith("AppDomain-" + bundleId + ".", StringComparison.Ordinal)
            || d.Key == "AppDomainPlugin-" + bundleId || d.Key.StartsWith("AppDomainPlugin-" + bundleId + ".", StringComparison.Ordinal)
            || d.Key == "AppDomainGroup-group." + bundleId || d.Key.StartsWith("AppDomainGroup-group." + bundleId + ".", StringComparison.Ordinal)).Sum(d => d.Value);

    /// <summary>Stamps <c>data_coverage</c> on every iOS Installed Applications row and returns the footprint line naming the chat apps found.</summary>
    public static string ApplyIos(List<Fact> facts, BackupInventory? backup, bool backupNotSelected = false)
    {
        var installed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < facts.Count; i++)
        {
            if (facts[i].SubArtifact != PhoneFacts.InstalledApplications)
                continue;
            var id = facts[i].Fields.GetValueOrDefault("package") ?? "";
            installed.Add(id);
            facts[i] = facts[i] with { Fields = new Dictionary<string, string?>(facts[i].Fields) { [Field] = Ios(id, backup, backupNotSelected) } };
        }
        var found = installed.Concat(backup?.BackedUpApplications ?? Array.Empty<string>()).Where(IosChatApps.ContainsKey)
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(id => IosChatApps[id], StringComparer.Ordinal).ToList();
        return found.Count == 0
            ? "iPhone chat apps: none of the known messengers is in the installed list or the backup's application list."
            : "iPhone chat apps found (installed list plus the backup's application list) — " +
              string.Join("; ", found.Select(id => $"{IosChatApps[id]} ({id}): {Ios(id, backup, backupNotSelected)}")) +
              ". An app with no parser yet is a limit of this scan, not evidence that its chats are empty.";
    }

    /// <summary>Stamps the sandbox constant on every Android Installed Applications row and returns the footprint line naming the chat apps found.</summary>
    public static string ApplyAndroid(List<Fact> facts)
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < facts.Count; i++)
        {
            if (facts[i].SubArtifact != PhoneFacts.InstalledApplications)
                continue;
            var id = facts[i].Fields.GetValueOrDefault("package") ?? "";
            if (AndroidChatApps.TryGetValue(id, out var name))
                found.Add($"{name} ({id})");
            facts[i] = facts[i] with { Fields = new Dictionary<string, string?>(facts[i].Fields) { [Field] = AndroidSandbox } };
        }
        return found.Count == 0
            ? "Android Phone chat apps: none of the known messengers is in the installed list."
            : "Android Phone chat apps found — " + string.Join("; ", found) + ": " + AndroidSandbox + ".";
    }
}
