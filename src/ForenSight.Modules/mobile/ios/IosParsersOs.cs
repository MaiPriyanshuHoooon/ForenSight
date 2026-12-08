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

    // ---- Calendar: HomeDomain Library/Calendar/Calendar.sqlitedb ------------------------------------

    private static string? CalendarTime(double? v) =>
        v is { } x && !double.IsNaN(x) && Math.Abs(x) < 3.2e10 ? PhoneFacts.Utc(PhoneFacts.AppleEpoch.AddSeconds(x)) : null;

    private static string? Mailbox(string? address) => address is null ? null : address.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ? address[7..] : address;

    /// <summary>The person as "Name &lt;address&gt;", or whichever of the two exists.</summary>
    private static string? Person(string? name, string? address)
    {
        var mail = Mailbox(address);
        return name is { Length: > 0 } && mail is { Length: > 0 } && !string.Equals(name, mail, StringComparison.OrdinalIgnoreCase) ? $"{name} <{mail}>" : name ?? mail;
    }

    /// <summary>One row per event the person's calendars hold. Built-in holiday and Google-generated holiday and birthday calendars (read-only subscriptions) are dropped and counted.</summary>
    public static (List<Fact> Rows, string? Removed) CalendarDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "CalendarItem", "Calendar", "Store");
        var item = Columns(conn, "CalendarItem");
        var cal = Columns(conn, "Calendar");
        var tables = Tables(conn);
        string I(string c) => item.Contains(c) ? "i." + c : "NULL";
        string C(string c) => cal.Contains(c) ? "c." + c : "NULL";
        var hasLoc = tables.Contains("Location");
        var hasPeople = tables.Contains("Participant") && tables.Contains("Identity");
        var kindFilter = item.Contains("entity_type") ? "WHERE i.entity_type = 2" : "";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT i.ROWID, {I("summary")}, {I("start_date")}, {I("end_date")}, {I("all_day")}, {I("description")}, {I("status")}, {I("start_tz")}, {I("organizer_id")},
                   {C("title")}, {C("external_id")}, {C("owner_identity_email")}, {C("self_identity_email")}, s.name, s.type,
                   {(hasLoc ? "l.title, l.address" : "NULL, NULL")}
            FROM CalendarItem i LEFT JOIN Calendar c ON c.ROWID = i.calendar_id LEFT JOIN Store s ON s.ROWID = c.store_id
            {(hasLoc ? "LEFT JOIN Location l ON l.ROWID = i.location_id" : "")} {kindFilter} ORDER BY i.start_date DESC
            """;
        var events = new List<(long Id, string?[] T, double?[] N, long? Allday, long? Status, string? Tz, long? Org, string?[] Cal, string?[] Loc)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                events.Add((r.GetInt64(0), new[] { Str(r, 1), Str(r, 5) }, new[] { Double(r, 2), Double(r, 3) }, Long(r, 4), Long(r, 6), Str(r, 7), Long(r, 8),
                    new[] { Str(r, 9), Str(r, 10), Str(r, 11), Str(r, 12), Str(r, 13), Str(r, 14) }, new[] { Str(r, 15), Str(r, 16) }));

        var people = new Dictionary<long, (string? Organizer, List<string> Attendees)>();
        var organizers = new Dictionary<long, string?>();
        if (hasPeople)
        {
            var part = Columns(conn, "Participant");
            string P(string c) => part.Contains(c) ? "p." + c : "NULL";
            using var pc = conn.CreateCommand();
            pc.CommandText = $"SELECT p.ROWID, {P("owner_id")}, {P("entity_type")}, {P("email")}, id.display_name, id.address FROM Participant p LEFT JOIN Identity id ON id.ROWID = p.identity_id";
            using var pr = pc.ExecuteReader();
            while (pr.Read())
            {
                var who = Person(Str(pr, 4), Str(pr, 5) ?? Str(pr, 3));
                if (Long(pr, 2) == 8)
                    organizers[pr.GetInt64(0)] = who;
                else if (Long(pr, 1) is { } owner && who is not null)
                {
                    if (!people.TryGetValue(owner, out var entry))
                        people[owner] = entry = (null, new List<string>());
                    entry.Attendees.Add(who);
                }
            }
        }

        var dropped = new Dictionary<string, int>(StringComparer.Ordinal);
        var facts = new List<Fact>();
        foreach (var e in events)
        {
            var (title, externalId, ownerMail, selfMail, store, storeType) = (e.Cal[0], e.Cal[1], e.Cal[2], e.Cal[3], e.Cal[4], e.Cal[5]);
            var rule = externalId == "__HolidayCalendar__" ? "built-in holiday calendar"
                : externalId is not null && externalId.EndsWith("%40virtual/events/", StringComparison.Ordinal) ? "Google-generated holiday or birthday calendar"
                : storeType == "5" && title is "Birthdays" or "Facebook Birthdays" ? "birthday calendar built from Contacts or Facebook" : null;
            if (rule is not null)
            {
                dropped[rule] = dropped.GetValueOrDefault(rule) + 1;
                continue;
            }
            var allDay = e.Allday == 1;
            var location = e.Loc[0] is { Length: > 0 } lt && e.Loc[1] is { Length: > 0 } la && !la.Contains(lt, StringComparison.Ordinal) ? $"{lt}; {la}" : e.Loc[1] is { Length: > 0 } ? e.Loc[1] : e.Loc[0];
            people.TryGetValue(e.Id, out var who);
            facts.Add(Make(moduleId, PhoneFacts.Calendar, new()
            {
                ["title"] = e.T[0],
                ["start_utc"] = CalendarTime(e.N[0]),
                ["end_utc"] = CalendarTime(e.N[1]),
                ["all_day"] = PhoneFacts.Bool(allDay),
                ["location"] = location,
                ["description"] = e.T[1],
                ["organizer"] = e.Org is { } o ? organizers.GetValueOrDefault(o) : null,
                ["attendees"] = who.Attendees is { Count: > 0 } a ? string.Join("; ", a) : null,
                ["account_name"] = ownerMail ?? selfMail ?? store,
                ["account_type"] = store,
                ["calendar_name"] = title,
                ["status"] = e.Status switch { 0 => null, 1 => "Confirmed", 2 => "Tentative", 3 => "Cancelled", { } n => $"Other (value {n})", null => null },
                ["deleted"] = PhoneFacts.Bool(e.Status == 3),
                ["record_id"] = e.Id.ToString(CultureInfo.InvariantCulture),
            }));
        }
        var removed = $"{dropped.Values.Sum():N0} of {events.Count:N0} event{(events.Count == 1 ? "" : "s")} removed as non-user subscription noise" +
                      (dropped.Count > 0 ? $" ({string.Join("; ", dropped.Select(d => $"{d.Value:N0} from a {d.Key}"))})" : "") +
                      "; iOS erases a deleted event, so deleted is true only for a cancelled one; reminders are not read";
        return (facts, removed);
    }
}
