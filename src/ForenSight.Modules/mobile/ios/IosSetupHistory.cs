using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Setup and Reset History from two backup property lists: com.apple.MobileBackup.plist (a RestoreInfo record when the phone was restored from a backup, and the date iCloud Backup
/// was turned on) and com.apple.purplebuddy.plist (Setup Assistant: whether setup finished and when it last exited). One row per event. Answers "was this phone recently wiped or
/// restored": a factory reset restarts Setup Assistant and a restore writes RestoreInfo. A phone that never restored carries no RestoreInfo, and the footprint says so.
/// </summary>
internal static class IosSetupHistory
{
    public const string Sub = "Setup and Reset History";
    private const string Backup = "Library/Preferences/com.apple.MobileBackup.plist";
    private const string Buddy = "Library/Preferences/com.apple.purplebuddy.plist";

    // RestoreInfo's key names are taken from public references and have not been seen on a real phone; the first key present wins.
    private static readonly string[] RestoreDate = { "RestoreDate", "date", "Date", "RestoreTimestamp" };
    private static readonly string[] RestoreCloud = { "RestoredFromCloud", "IsCloud", "isCloud", "Cloud", "FromCloud" };
    private static readonly string[] BackupOs = { "BackupProductVersion", "BackupSystemVersion", "BackupVersion", "SourceProductVersion", "BackupBuildVersion", "SourceBuildVersion" };
    private static readonly string[] DeviceOs = { "RestoreProductVersion", "RestoreSystemVersion", "RestoreBuildVersion", "ProductVersion", "BuildVersion" };

    private static object? First(Dictionary<string, object?> d, string[] keys) => keys.Select(k => d.GetValueOrDefault(k)).FirstOrDefault(v => v is not null);

    private static string? When(object? v) => v is DateTimeOffset t ? PhoneFacts.Utc(t) : null;

    public static (List<Fact> Facts, string Disclosure) Read(IosBackup backup, string moduleId)
    {
        var facts = new List<Fact>();
        var notes = new List<string>();
        Fact Row(string ev, string? at, string? source, string? backupOs, string? deviceOs, string? detail) => PhoneFacts.Make(moduleId, Sub, new Dictionary<string, string?>
        {
            ["event"] = ev, ["timestamp_utc"] = at, ["restore_source"] = source, ["backup_os_version"] = backupOs, ["device_os_version"] = deviceOs, ["detail"] = detail, ["source"] = IosParsers.Source,
        });
        string? restoreNote = null;

        if (IosOsFiles.Plist(backup, "HomeDomain", Backup, "setup and reset history (MobileBackup.plist)", notes) is { } mb)
        {
            if (mb.GetValueOrDefault("RestoreInfo") is Dictionary<string, object?> ri)
            {
                var used = new HashSet<string>(RestoreDate.Concat(RestoreCloud).Concat(BackupOs).Concat(DeviceOs), StringComparer.Ordinal);
                var cloud = First(ri, RestoreCloud) as bool?;
                var rest = ri.Where(kv => !used.Contains(kv.Key) && kv.Value is string or long or bool or DateTimeOffset)
                    .Select(kv => $"{kv.Key}: {(kv.Value is DateTimeOffset t ? PhoneFacts.Utc(t) : kv.Value)}").ToList();
                facts.Add(Row("Restored from backup", When(First(ri, RestoreDate)), cloud is null ? null : cloud.Value ? "iCloud" : "computer",
                    IosOsFiles.Text(First(ri, BackupOs)), IosOsFiles.Text(First(ri, DeviceOs)), rest.Count > 0 ? string.Join("; ", rest) : null));
                restoreNote = "a RestoreInfo record was present (its key names are unverified on a real phone)";
            }
            else
                restoreNote = "no RestoreInfo record: this phone shows no restore from a backup in this file";
            if (When(mb.GetValueOrDefault("AccountEnabledDate")) is { } enabled)
                facts.Add(Row("iCloud Backup turned on", enabled, null, null, null, "The date iCloud Backup was enabled for the signed-in Apple Account on this phone; a wipe and re-setup starts it again"));
        }

        if (IosOsFiles.Plist(backup, "HomeDomain", Buddy, "setup and reset history (purplebuddy.plist)", notes) is { } pb)
        {
            var done = pb.GetValueOrDefault("SetupDone") as bool?;
            var all = pb.GetValueOrDefault("SetupFinishedAllSteps") as bool?;
            var detail = string.Join("; ", new[]
            {
                IosOsFiles.Text(pb.GetValueOrDefault("SetupState")) is { } st ? "Setup state: " + st : null,
                all is null ? null : "All setup steps finished: " + (all.Value ? "yes" : "no"),
                pb.GetValueOrDefault("RestoreChoice") is bool rc ? "Restore step in Setup Assistant answered: " + (rc ? "yes" : "no") : null,
                IosOsFiles.Text(pb.GetValueOrDefault("Locale")) is { } loc ? "Setup locale: " + loc : null,
            }.Where(x => x is not null));
            if (done is not null)
                facts.Add(Row(done.Value ? "Setup completed" : "Setup not completed", When(pb.GetValueOrDefault("SetupLastExit")), null, null, null, detail.Length > 0 ? detail : null));
            else
                notes.Add("purplebuddy.plist: no SetupDone key, no setup row");
        }

        var line = $"iPhone setup and reset history: {facts.Count:N0} event{(facts.Count == 1 ? "" : "s")} from MobileBackup.plist and purplebuddy.plist" +
                   (restoreNote is null ? "" : "; " + restoreNote) + "; the Setup completed time is when Setup Assistant last exited, which an iOS update that re-runs setup screens also writes" +
                   (notes.Count > 0 ? "; " + string.Join("; ", notes) : "") + ".";
        return (facts, line);
    }
}
