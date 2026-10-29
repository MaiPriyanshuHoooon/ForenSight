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
}
