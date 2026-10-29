using System.Collections.Concurrent;
using System.Globalization;
using ForenSight.Core;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

// RFU d3/d4 parsers: Accounts3.sqlite, interactionC.db, NoteStore.sqlite (Gateway #27 section 6 amendment).
internal static partial class IosParsers
{
    /// <summary>What a parser removed as noise, by sub-artifact; the module reads and clears it into the footprint line.</summary>
    internal static readonly ConcurrentDictionary<string, string> Removed = new();

    // ---- Accounts: HomeDomain Library/Accounts/Accounts3.sqlite -------------------------------------

    /// <summary>One row per account the person signed in to. Child service bindings (CalDAV, CardDAV, CloudKit, Find My...) hang off a parent
    /// sign-in and become its <c>services</c>; inactive/unauthenticated/hidden or username-less rows are placeholders, not sign-ins.</summary>
    public static List<Fact> AccountsDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZACCOUNT", "ZACCOUNTTYPE");
        var a = Columns(conn, "ZACCOUNT");
        string A(string c) => a.Contains(c) ? "a." + c : "NULL";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT a.Z_PK, {A("ZPARENTACCOUNT")}, {A("ZUSERNAME")}, t.ZIDENTIFIER, t.ZACCOUNTTYPEDESCRIPTION, {A("ZOWNINGBUNDLEID")}, {A("ZDATE")},
                   {A("ZACTIVE")}, {A("ZAUTHENTICATED")}, {A("ZVISIBLE")}
            FROM ZACCOUNT a LEFT JOIN ZACCOUNTTYPE t ON t.Z_PK = a.ZACCOUNTTYPE ORDER BY a.Z_PK
            """;
        var rows = new List<(long Id, long? Parent, string? User, string? Type, string? Service, string? Owner, double? Date, bool Real)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var user = Str(r, 2);
                // Null flags (a drifted column) pass; only an explicit 0 marks a placeholder.
                var real = Long(r, 1) is null && !string.IsNullOrWhiteSpace(user) && Long(r, 7) != 0 && Long(r, 8) != 0 && Long(r, 9) != 0;
                rows.Add((r.GetInt64(0), Long(r, 1), user, Str(r, 3), Str(r, 4), Str(r, 5), Double(r, 6), real));
            }
        var services = rows.Where(x => x.Parent is not null).GroupBy(x => x.Parent!.Value).ToDictionary(g => g.Key, g => PhoneFacts.Join(g.Select(x => x.Service)));
        var kept = rows.Where(x => x.Real).Select(x => Make(moduleId, PhoneFacts.Accounts, new()
        {
            ["account_name"] = x.User,
            ["account_type"] = x.Type,
            ["application"] = x.Service ?? x.Type,
            ["owning_app"] = x.Owner,
            ["created_utc"] = PhoneFacts.FromAppleTime(x.Date),
            ["services"] = services.GetValueOrDefault(x.Id),
        })).ToList();
        Removed[PhoneFacts.Accounts] = $"{rows.Count - kept.Count} of {rows.Count:N0} account row(s) removed: service bindings under a parent sign-in, and inactive, unauthenticated, hidden or username-less placeholders";
        return kept;
    }

    // ---- Contact Interactions: HomeDomain Library/CoreDuet/People/interactionC.db -------------------

    private static string InteractionApp(string bundle) => bundle switch
    {
        "com.apple.MobileSMS" => "Messages",
        "com.apple.mobilephone" or "com.apple.InCallService" => "Phone",
        "com.toyopagroup.picaboo" => "Snapchat",
        "com.google.Gmail" => "Gmail",
        _ => CallApp(bundle),
    };

    /// <summary>The system keeps one row per message, call or share it sees. One row here per (app, kind, direction, person or group) with first/last
    /// time and a count (§2c: a conversation is not 40,000 rows). A group message is counted once, under the group, not once per member.</summary>
    public static List<Fact> InteractionsDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZINTERACTIONS", "ZCONTACTS", "Z_2INTERACTIONRECIPIENT");
        var cols = Columns(conn, "ZINTERACTIONS");
        string I(string c) => cols.Contains(c) ? "i." + c : "NULL";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT i.Z_PK, {I("ZBUNDLEID")}, {I("ZMECHANISM")}, {I("ZDIRECTION")}, {I("ZGROUPNAME")}, {I("ZSTARTDATE")}, {I("ZENDDATE")}, c.ZIDENTIFIER, c.ZDISPLAYNAME
            FROM ZINTERACTIONS i
            LEFT JOIN Z_2INTERACTIONRECIPIENT r ON r.Z_3INTERACTIONRECIPIENT = i.Z_PK AND {I("ZDIRECTION")} <> 0
            LEFT JOIN ZCONTACTS c ON c.Z_PK = CASE WHEN {I("ZDIRECTION")} = 0 THEN {I("ZSENDER")} ELSE r.Z_2RECIPIENTS END
            ORDER BY i.Z_PK
            """;
        var groups = new Dictionary<(string, long?, long?, string), (string? Ident, string? Name, string? Group, double First, double Last, int Count)>();
        long lastId = -1, dropped = 0, total = 0;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var id = r.GetInt64(0);
            var group = Str(r, 4) is { Length: > 0 } g ? g : null;
            if (group is not null && id == lastId)
                continue; // a group message fans out to every member; it is one act
            if (id != lastId)
                total++;
            lastId = id;
            var (ident, name) = group is not null ? (null, null) : (Str(r, 7), Str(r, 8));
            if (group is null && string.IsNullOrWhiteSpace(ident) && string.IsNullOrWhiteSpace(name))
            {
                dropped++; // no sender or recipient to name: nothing to say about who
                continue;
            }
            var start = Double(r, 5) ?? 0;
            var end = Math.Max(start, Double(r, 6) ?? 0);
            var key = (Str(r, 1) ?? "", Long(r, 2), Long(r, 3), group ?? ident ?? name!);
            groups[key] = groups.TryGetValue(key, out var v)
                ? (v.Ident, v.Name ?? name, v.Group, start > 0 && start < v.First ? start : v.First, Math.Max(v.Last, end), v.Count + 1)
                : (ident, name, group, start, end, 1);
        }
        Removed[PhoneFacts.Interactions] = $"{dropped:N0} of {total:N0} interaction(s) removed: no sender or recipient recorded; {total - dropped:N0} merged into one row per app, kind, direction and person or group";
        return groups.OrderByDescending(x => x.Value.Last).Select(x => Make(moduleId, PhoneFacts.Interactions, new()
        {
            ["app"] = InteractionApp(x.Key.Item1),
            ["bundle_id"] = x.Key.Item1,
            ["kind"] = x.Key.Item2 switch { 4 => "message", 16 => "call", var m => $"other (mechanism {m?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})" },
            ["direction"] = x.Key.Item3 switch { 0 => "incoming", 1 => "outgoing", _ => "other" },
            ["counterpart"] = x.Value.Ident,
            ["counterpart_name"] = x.Value.Name,
            ["chat_name"] = x.Value.Group,
            ["first_utc"] = PhoneFacts.FromAppleTime(x.Value.First),
            ["last_utc"] = PhoneFacts.FromAppleTime(x.Value.Last),
            ["record_count"] = x.Value.Count.ToString(CultureInfo.InvariantCulture),
        })).ToList();
    }
}
