using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

// OS-category SQLite parsers: TCC.db (App Permissions) and Calendar.sqlitedb (Calendar).
internal static partial class IosParsers
{
    public const string AppPermissionsSub = "App Permissions";

    // Plain words for the kTCCService names a person meets in Settings > Privacy; an unlisted service keeps its own name without the prefix.
    private static readonly Dictionary<string, string> TccServices = new(StringComparer.Ordinal)
    {
        ["kTCCServiceCamera"] = "Camera", ["kTCCServiceMicrophone"] = "Microphone", ["kTCCServicePhotos"] = "Photos", ["kTCCServicePhotosAdd"] = "Photos (add only)",
        ["kTCCServiceAddressBook"] = "Contacts", ["kTCCServiceCalendar"] = "Calendar", ["kTCCServiceReminders"] = "Reminders", ["kTCCServiceBluetoothAlways"] = "Bluetooth",
        ["kTCCServiceBluetoothPeripheral"] = "Bluetooth", ["kTCCServiceMotion"] = "Motion and Fitness", ["kTCCServiceMediaLibrary"] = "Media Library",
        ["kTCCServiceSpeechRecognition"] = "Speech Recognition", ["kTCCServiceFaceID"] = "Face ID", ["kTCCServiceFocusStatus"] = "Focus", ["kTCCServiceSiri"] = "Siri",
        ["kTCCServicePasteboard"] = "Paste from Other Apps", ["kTCCServiceUserTracking"] = "Tracking Across Apps", ["kTCCServiceLocation"] = "Location",
        ["kTCCServiceWillow"] = "Home Data", ["kTCCServiceLiverpool"] = "Liverpool (system)", ["kTCCServiceUbiquity"] = "iCloud Drive",
        ["kTCCServiceWebKitIntelligentTrackingPrevention"] = "Website Tracking Prevention", ["kTCCServiceKeyboardNetwork"] = "Local Network",
        ["kTCCServiceExposureNotification"] = "Exposure Notifications", ["kTCCServiceSensorKitMotion"] = "Research Sensor Data", ["kTCCServiceFSKit"] = "Files and Folders",
    };

    // Services whose "allowed, by default or by policy" rows are the system's own bookkeeping; a denied or prompt-answered row of the same service is still kept.
    private static readonly string[] TccMachinery = { "kTCCServiceUbiquity", "kTCCServiceLiverpool", "kTCCServiceWebKitIntelligentTrackingPrevention" };

    // The permissions that let an app watch or read a person's surroundings, contacts or pictures; used only to name what one app was allowed together.
    private static readonly string[] TccSensitive = { "Camera", "Microphone", "Contacts", "Photos", "Calendar", "Reminders", "Bluetooth" };

    internal static string TccSetting(long? authValue, long? legacyAllowed) => authValue switch
    {
        0 => "Denied", 1 => "Ask", 2 => "Allowed", 3 => "Limited",
        { } n => $"Other (value {n})",
        null => legacyAllowed switch { 1 => "Allowed", 0 => "Denied", _ => "Not recorded" },
    };

    internal static string TccSetBy(long? reason) => reason switch
    {
        0 => "Not recorded", 1 => "Error", 2 => "User answered the app's prompt", 3 => "User changed it in Settings", 4 => "System (Settings or an OS default)",
        5 => "System policy for the service", 6 => "MDM policy", 7 => "Override policy", 8 => "App has no usage description", 9 => "Prompt timed out",
        10 => "Preflight unknown", 11 => "Granted by entitlement", 12 => "App-type policy", null => "Not recorded", { } n => $"Other (value {n})",
    };

    /// <summary>One row per (app, permission) from TCC.db. Allowed-by-default rows of three system services are dropped and counted; everything a person denied or answered stays.</summary>
    public static (List<Fact> Rows, string? Removed) AppPermissions(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "access");
        var cols = Columns(conn, "access");
        if (!cols.Contains("service") || !cols.Contains("client"))
            throw new InvalidDataException("access has no service or client column.");
        string C(string c) => cols.Contains(c) ? c : "NULL";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT service, client, {C("client_type")}, {C("auth_value")}, {C("allowed")}, {C("auth_reason")}, {C("last_modified")} FROM access";
        var rows = new Dictionary<(string Client, string Service), (long? Value, long? Allowed, long? Reason, double? Modified, int Count)>();
        var dropped = new Dictionary<string, int>(StringComparer.Ordinal);
        var total = 0;
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                total++;
                var service = Str(r, 0) ?? "";
                var client = Str(r, 1) ?? "";
                var value = Long(r, 3);
                var reason = Long(r, 5);
                if (TccMachinery.Contains(service) && value == 2 && reason is 4 or 5)
                {
                    dropped[service] = dropped.GetValueOrDefault(service) + 1;
                    continue;
                }
                var modified = Double(r, 6);
                var key = (client, service);
                var had = rows.TryGetValue(key, out var old);
                var count = old.Count + 1;
                // the same (app, service) can recur with a different indirect object; the newest row is the current setting
                rows[key] = had && (old.Modified ?? 0) > (modified ?? 0) ? old with { Count = count } : (value, Long(r, 4), reason, modified, count);
            }
        string Perm(string service) => TccServices.GetValueOrDefault(service) ?? service.Replace("kTCCService", "", StringComparison.Ordinal);
        var risk = rows.Where(kv => TccSetting(kv.Value.Value, kv.Value.Allowed) is "Allowed" or "Limited" && TccSensitive.Contains(Perm(kv.Key.Service)))
            .GroupBy(kv => kv.Key.Client).ToDictionary(g => g.Key, g => g.Select(kv => Perm(kv.Key.Service)).Distinct().OrderBy(p => Array.IndexOf(TccSensitive, p)).ToList());
        var facts = rows.OrderBy(kv => BundleIdNames.FriendlyName(kv.Key.Client) ?? kv.Key.Client, StringComparer.OrdinalIgnoreCase).ThenBy(kv => Perm(kv.Key.Service), StringComparer.Ordinal).Select(kv =>
        {
            var (client, service) = kv.Key;
            var set = risk.GetValueOrDefault(client);
            var perm = Perm(service);
            var flagged = set is { Count: >= 3 } && set.Contains(perm);
            return Make(moduleId, AppPermissionsSub, new()
            {
                ["application"] = BundleIdNames.FriendlyName(client) ?? client,
                ["package"] = client,
                ["permission"] = perm,
                ["current_setting"] = TccSetting(kv.Value.Value, kv.Value.Allowed),
                ["set_by"] = TccSetBy(kv.Value.Reason),
                ["last_modified_utc"] = PhoneFacts.FromUnixSeconds(kv.Value.Modified is { } m ? (long)m : null),
                ["risk_indicator"] = flagged ? string.Join(", ", set!.Take(set.Count - 1)) + " and " + set[^1] + " all allowed to this app" : null,
                ["record_count"] = kv.Value.Count > 1 ? kv.Value.Count.ToString(CultureInfo.InvariantCulture) : null,
            });
        }).ToList();
        var removed = dropped.Count == 0 ? null
            : $"{dropped.Values.Sum():N0} of {total:N0} access row{(total == 1 ? "" : "s")} removed: allowed-by-default rows of system services ({string.Join(", ", dropped.Select(d => $"{Perm(d.Key)} {d.Value:N0}"))}); denied and prompt-answered rows of those services are kept. Location is not in TCC.db on iOS (locationd keeps it), so it is not listed";
        return (facts, removed ?? "no rows removed. Location is not in TCC.db on iOS (locationd keeps it), so it is not listed");
    }
}
