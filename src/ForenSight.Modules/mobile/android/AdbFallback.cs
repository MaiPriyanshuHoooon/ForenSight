using System.Text.RegularExpressions;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Gateway #26 §4: when the Collector app cannot read a provider (not installed, blocked by Play Protect,
/// or it reported an <c>error</c> for that artifact), the host reads the same provider with
/// <c>adb shell content query</c>. Each row is re-encoded as the agent's own NDJSON record and fed through
/// <see cref="AgentStreamParser"/>, so the fallback and the agent share ONE mapping to facts — the only
/// difference in the output is <c>source = adb</c>.
///
/// Some OEM builds refuse these providers to the <c>shell</c> user; that refusal is disclosed per artifact.
/// MMS, App Usage and Media have no ADB equivalent here and need the app.
/// </summary>
internal static class AdbFallback
{
    public const string Source = "adb";

    /// <summary>Artifact name (PROTOCOL.md) → its content query. The single free-text column is LAST.</summary>
    public static readonly IReadOnlyDictionary<string, (string Uri, string[] Projection)> Queries =
        new Dictionary<string, (string, string[])>(StringComparer.Ordinal)
        {
            ["sms"] = ("content://sms", new[] { "_id", "thread_id", "address", "date", "date_sent", "read", "type", "sub_id", "body" }),
            ["calls"] = ("content://call_log/calls", new[] { "_id", "number", "date", "duration", "type", "subscription_id", "subscription_component_name", "name" }),
            ["contacts"] = ("content://com.android.contacts/data", new[] { "contact_id", "mimetype", "account_type", "data1" }),
            ["calendar"] = ("content://com.android.calendar/events", new[] { "_id", "dtstart", "dtend", "allDay", "deleted", "title" }),
        };

    /// <summary>Converts parsed provider rows of one artifact into agent NDJSON lines.</summary>
    public static IEnumerable<string> ToAgentLines(string artifact, IReadOnlyList<Dictionary<string, string?>> rows)
    {
        switch (artifact)
        {
            case "sms":
                foreach (var r in rows)
                    yield return Line("sms", w =>
                    {
                        Num(w, "id", r, "_id"); Num(w, "thread_id", r, "thread_id"); Str(w, "address", r, "address");
                        Num(w, "date", r, "date"); Num(w, "date_sent", r, "date_sent"); Num(w, "read", r, "read");
                        Num(w, "type", r, "type"); Num(w, "sub_id", r, "sub_id"); Str(w, "body", r, "body");
                    });
                break;
            case "calls":
                foreach (var r in rows)
                    yield return Line("call", w =>
                    {
                        Num(w, "id", r, "_id"); Str(w, "number", r, "number"); Num(w, "date", r, "date");
                        Num(w, "duration_s", r, "duration"); Num(w, "type", r, "type"); Num(w, "sub_id", r, "subscription_id");
                        Str(w, "phone_account", r, "subscription_component_name"); Str(w, "name", r, "name");
                    });
                break;
            case "contacts":
                // ContactsContract.Data is one row per datum; one contact = one record (§2c).
                foreach (var g in rows.Where(r => r.GetValueOrDefault("contact_id") is not null).GroupBy(r => r["contact_id"]!))
                {
                    string? Data(string mime) => g.FirstOrDefault(r => r.GetValueOrDefault("mimetype") == mime)?.GetValueOrDefault("data1");
                    IEnumerable<string?> All(string mime) => g.Where(r => r.GetValueOrDefault("mimetype") == mime).Select(r => r.GetValueOrDefault("data1"));
                    yield return Line("contact", w =>
                    {
                        if (long.TryParse(g.Key, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id)) w.WriteNumber("id", id);
                        WriteOpt(w, "name", Data("vnd.android.cursor.item/name"));
                        WriteArray(w, "numbers", All("vnd.android.cursor.item/phone_v2"));
                        WriteArray(w, "emails", All("vnd.android.cursor.item/email_v2"));
                        WriteOpt(w, "organisation", Data("vnd.android.cursor.item/organization"));
                        WriteArray(w, "account_types", g.Select(r => r.GetValueOrDefault("account_type")).Distinct());
                    });
                }
                break;
            case "calendar":
                foreach (var r in rows)
                    yield return Line("calendar", w =>
                    {
                        Num(w, "id", r, "_id"); Num(w, "dtstart", r, "dtstart"); Num(w, "dtend", r, "dtend");
                        Num(w, "all_day", r, "allDay"); Num(w, "deleted", r, "deleted"); Str(w, "title", r, "title");
                    });
                break;
        }
    }

    /// <summary><c>dumpsys account</c>: <c>Account {name=raj.k@gmail.com, type=com.google}</c> lines.</summary>
    public static IEnumerable<string> AccountsToAgentLines(string dumpsys)
    {
        var seen = new HashSet<(string, string)>();
        foreach (var raw in dumpsys.Split('\n'))
        {
            var line = raw.Trim();
            var at = line.IndexOf("Account {name=", StringComparison.Ordinal);
            if (at < 0)
                continue;
            var body = line[(at + "Account {name=".Length)..];
            var typeAt = body.LastIndexOf(", type=", StringComparison.Ordinal);
            var close = body.LastIndexOf('}');
            if (typeAt < 0 || close < typeAt)
                continue;
            var name = body[..typeAt];
            var type = body[(typeAt + ", type=".Length)..close];
            if (seen.Add((name, type)))
                yield return Line("account", w => { w.WriteString("name", name); w.WriteString("type", type); });
        }
    }

    /// <summary><c>dumpsys bluetooth_manager</c>'s "Bonded devices:" block: <c>  AA:BB:CC:DD:EE:FF [ BR/EDR ] Name</c>.</summary>
    public static IEnumerable<string> BluetoothToAgentLines(string dumpsys)
    {
        var inBonded = false;
        foreach (var raw in dumpsys.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Trim().StartsWith("Bonded devices:", StringComparison.Ordinal))
            {
                inBonded = true;
                continue;
            }
            if (!inBonded)
                continue;
            var t = line.Trim();
            if (t.Length < 17 || !IsMac(t[..17]))
            {
                if (t.Length == 0 || !char.IsWhiteSpace(line.FirstOrDefault()))
                    inBonded = false;
                continue;
            }
            var rest = t[17..].Trim();
            string? type = null;
            if (rest.StartsWith('[') && rest.IndexOf(']') is var close and > 0)
            {
                type = rest[1..close].Trim();
                rest = rest[(close + 1)..].Trim();
            }
            var mac = t[..17];
            // Samsung appends the profiles, some as raw UUIDs: "Name (AudioSink,0000112e-0000-1000-8000-00805f9b34fb)".
            var prof = Regex.Match(rest, @"\s*\(([A-Za-z0-9_-]+(?:,[A-Za-z0-9_-]+)*)\)$");
            var profiles = prof.Success ? prof.Groups[1].Value.Replace(",", ", ") : null;
            if (prof.Success) rest = rest[..prof.Index];
            yield return Line("bluetooth", w =>
            {
                w.WriteString("address", mac);
                WriteOpt(w, "name", rest.Length > 0 ? rest : null);
                WriteOpt(w, "type", type);
                WriteOpt(w, "profiles", profiles);
            });
        }
    }

    private static bool IsMac(string s) =>
        s.Length == 17 && s.Select((c, i) => i % 3 == 2 ? c == ':' : Uri.IsHexDigit(c)).All(ok => ok);

    // ---- writer helpers ------------------------------------------------------------------------------

    internal static string Line(string type, Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("t", type);
            body(w);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void Str(Utf8JsonWriter w, string name, IReadOnlyDictionary<string, string?> r, string column) =>
        WriteOpt(w, name, r.GetValueOrDefault(column));

    private static void Num(Utf8JsonWriter w, string name, IReadOnlyDictionary<string, string?> r, string column)
    {
        if (ContentQueryParser.Long(r, column) is { } n)
            w.WriteNumber(name, n);
    }

    private static void WriteOpt(Utf8JsonWriter w, string name, string? value)
    {
        if (value is not null)
            w.WriteString(name, value);
    }

    private static void WriteArray(Utf8JsonWriter w, string name, IEnumerable<string?> values)
    {
        w.WriteStartArray(name);
        foreach (var v in values.Where(v => !string.IsNullOrEmpty(v)).Distinct())
            w.WriteStringValue(v);
        w.WriteEndArray();
    }
}
