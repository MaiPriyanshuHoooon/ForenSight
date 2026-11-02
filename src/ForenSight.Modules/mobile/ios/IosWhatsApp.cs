using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using ForenSight.Core;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

// WhatsApp for iPhone from the backup's shared group container (Gateway #27 Phase 4): chats into the shared Messages vocabulary, calls into Call Log.
internal static partial class IosParsers
{
    internal const string WhatsAppDomain = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared";

    /// <summary>Who a WhatsApp address is: ContactsV2 and LID.sqlite turn the app's privacy ids (<c>…@lid</c>) back into phone numbers and names. Loaded once per backup (the parsers run side by side and must not extract the same file twice).</summary>
    internal sealed class WaIdentity
    {
        private static readonly ConditionalWeakTable<IosBackup, Lazy<WaIdentity>> Cache = new();
        public static readonly WaIdentity Empty = new();
        private readonly Dictionary<string, string> _phone = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _name = new(StringComparer.Ordinal);
        public readonly List<string> Gaps = new();

        public static WaIdentity For(IosBackup backup, CancellationToken ct) => Cache.GetValue(backup, b => new Lazy<WaIdentity>(() => Load(b, ct))).Value;

        private static WaIdentity Load(IosBackup backup, CancellationToken ct)
        {
            var id = new WaIdentity();
            // LID.sqlite first, the address book second: a saved contact's own name wins.
            foreach (var (file, read) in new (string, Action<SqliteConnection>)[] { ("LID.sqlite", id.ReadLid), ("ContactsV2.sqlite", id.ReadContacts) })
                try
                {
                    if (backup.Extract(WhatsAppDomain, file, "WhatsApp number and name map", false, ct) is not { } plain)
                        continue;
                    using var conn = IosBackup.OpenReadOnly(plain);
                    read(conn);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    id.Gaps.Add($"{file} could not be read ({ex.GetType().Name}); numbers and names it holds are not resolved");
                }
            return id;
        }

        private void ReadLid(SqliteConnection c)
        {
            foreach (var r in WaRows(c, "ZWAZACCOUNT", "ZIDENTIFIER", "ZPHONENUMBER", "ZDISPLAYNAME"))
                Learn(r[0], Digits(r[1]), r[2]);
            foreach (var r in WaRows(c, "ZWAPHONENUMBERLIDPAIR", "ZLID", "ZPHONENUMBER"))
                Learn(r[0] is { } l && !l.Contains('@') ? l + "@lid" : r[0], Digits(r[1]), null);
        }

        private void ReadContacts(SqliteConnection c)
        {
            foreach (var r in WaRows(c, "ZWAADDRESSBOOKCONTACT", "ZLID", "ZPHONENUMBER", "ZWHATSAPPID", "ZFULLNAME"))
            {
                // the contact's own WhatsApp id carries the full international number; a typed phone number counts only with its '+'
                var number = r[2] is { } w && w.EndsWith("@s.whatsapp.net", StringComparison.Ordinal) ? Digits(w[..w.IndexOf('@')]) : r[1] is { } p && p.TrimStart().StartsWith('+') ? Digits(p) : null;
                Learn(r[0], number, r[3]);
                if (number is not null)
                    Learn(number[1..] + "@s.whatsapp.net", null, r[3]);
            }
        }

        private void Learn(string? lid, string? number, string? name)
        {
            if (string.IsNullOrWhiteSpace(lid))
                return;
            if (number is not null && lid.EndsWith("@lid", StringComparison.Ordinal))
                _phone.TryAdd(lid, number);
            if (!string.IsNullOrWhiteSpace(name) && !LooksLikeNumber(name))
                _name[lid] = name.Trim();
        }

        /// <summary>The international number of a WhatsApp address ("+" and digits), or null for a group, channel, broadcast list or a privacy id this backup cannot resolve.</summary>
        public string? Number(string? jid)
        {
            if (string.IsNullOrEmpty(jid))
                return null;
            if (jid.EndsWith("@lid", StringComparison.Ordinal))
                return _phone.GetValueOrDefault(jid);
            if (!jid.EndsWith("@s.whatsapp.net", StringComparison.Ordinal))
                return null;
            var user = jid[..jid.IndexOf('@')];
            return user.Length >= 6 && user.All(char.IsAsciiDigit) ? "+" + user : null;
        }

        private static string? Digits(string? raw)
        {
            var digits = raw is null ? "" : new string(raw.Where(char.IsAsciiDigit).ToArray());
            return digits.Length >= 6 ? "+" + digits : null;
        }

        public string? Name(string? jid) => jid is null ? null : _name.GetValueOrDefault(jid) ?? (Number(jid) is { } n ? _name.GetValueOrDefault(n[1..] + "@s.whatsapp.net") : null);
    }

    private static bool LooksLikeNumber(string s) => s.Count(char.IsAsciiDigit) >= 5 && s.All(c => char.IsAsciiDigit(c) || c is '+' or ' ' or '-' or '(' or ')' or ' ');

    /// <summary>The columns of a table as rows of text; empty when the table or any column is absent (a drifted schema loses the map, never the read).</summary>
    private static IEnumerable<string?[]> WaRows(SqliteConnection c, string table, params string[] cols)
    {
        if (!Tables(c).Contains(table) || !Columns(c, table).IsSupersetOf(cols))
            yield break;
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"SELECT {string.Join(", ", cols.Select(Quote))} FROM {Quote(table)}";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var row = new string?[cols.Length];
            for (var i = 0; i < row.Length; i++)
                row[i] = Str(r, i);
            yield return row;
        }
    }

    // ---- Messages: ChatStorage.sqlite ---------------------------------------------------------------

    // ZMESSAGETYPE codes read on a real backup (iOS 26.3.1, WhatsApp 2.26): each carries what its name says (a mime and file for 1/2/3/8/11/15, a URL and page title for 7, coordinates for 5, a vCard for 4).
    private static string? WaMessageType(long? t) => t switch
    {
        0 => "Text", 1 => "Image", 2 => "Video", 3 => "Voice or audio", 4 => "Contact card", 5 => "Location", 7 => "Link", 8 => "Document",
        11 => "GIF", 14 => "Deleted for everyone", 15 => "Sticker", null => null, var o => $"other (type {o})",
    };

    private static string? WaChatType(long? t) => t switch
    {
        0 => "one-to-one", 1 or 4 => "group", 2 => "broadcast list", 3 => "status", 5 => "channel", null => null, var o => $"other (chat type {o})",
    };

    private static readonly Regex VCardTel = new(@"^\s*(?:item\d+\.)?TEL[^:\r\n]*:([^\r\n]+)", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    private static string? VCardNumbers(string? vcard)
    {
        if (string.IsNullOrEmpty(vcard) || vcard.Length > 16 * 1024)
            return null;
        try { return PhoneFacts.Join(VCardTel.Matches(vcard).Take(8).Select(m => m.Groups[1].Value.Trim())); }
        catch (RegexMatchTimeoutException) { return null; }
    }

    private static string? NonEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    /// <summary>One row per WhatsApp message, in the Messages vocabulary with <c>app = WhatsApp</c> (so chats line up with iMessage and SMS in the Communications view and the correlation engine). Media is referenced from the
    /// message row only (stored name, path, size, type): no media bytes are opened. Group notices (joins, leaves, subject changes, encryption notices), channel posts and protocol rows with no text and no media are not messages and are removed with counts;
    /// Deleted-for-everyone rows are kept and flagged.</summary>
    public static (List<Fact> Rows, string? Removed) WhatsAppChats(string moduleId, string db, WaIdentity? identity = null)
    {
        identity ??= WaIdentity.Empty;
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZWAMESSAGE", "ZWACHATSESSION");
        var tables = Tables(conn);
        var m = Columns(conn, "ZWAMESSAGE");
        var s = Columns(conn, "ZWACHATSESSION");
        var hasMember = tables.Contains("ZWAGROUPMEMBER");
        var hasMedia = tables.Contains("ZWAMEDIAITEM");
        var g = hasMember ? Columns(conn, "ZWAGROUPMEMBER") : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var x = hasMedia ? Columns(conn, "ZWAMEDIAITEM") : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var push = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var p in WaRows(conn, "ZWAPROFILEPUSHNAME", "ZJID", "ZPUSHNAME"))
            if (p[0] is { } j && NonEmpty(p[1]) is { } n && !LooksLikeNumber(n))
                push[j] = n;
        string M(string c) => Pick(m, "m", c);
        string S(string c) => Pick(s, "s", c);
        string G(string c) => Pick(g, "g", c);
        string X(string c) => Pick(x, "x", c);
        using var cmd = conn.CreateCommand();
        // 0 Z_PK · 1 type · 2 text · 3 date · 4 sent date · 5 from me · 6 starred | 7 session pk · 8 session jid · 9 partner name · 10 session type · 11 hidden · 12 archived
        // 13 member jid · 14 member name | 15 path · 16 size · 17 duration · 18 lat · 19 lon · 20 title · 21 vcard name · 22 mime or vcard
        cmd.CommandText = $"""
            SELECT m.Z_PK, {M("ZMESSAGETYPE")}, {M("ZTEXT")}, {M("ZMESSAGEDATE")}, {M("ZSENTDATE")}, {M("ZISFROMME")}, {M("ZSTARRED")},
                   s.Z_PK, {S("ZCONTACTJID")}, {S("ZPARTNERNAME")}, {S("ZSESSIONTYPE")}, {S("ZHIDDEN")}, {S("ZARCHIVED")},
                   {G("ZMEMBERJID")}, {G("ZCONTACTNAME")},
                   {X("ZMEDIALOCALPATH")}, {X("ZFILESIZE")}, {X("ZMOVIEDURATION")}, {X("ZLATITUDE")}, {X("ZLONGITUDE")}, {X("ZTITLE")}, {X("ZVCARDNAME")}, {X("ZVCARDSTRING")}
            FROM ZWAMESSAGE m
            LEFT JOIN ZWACHATSESSION s ON s.Z_PK = {M("ZCHATSESSION")}
            LEFT JOIN {(hasMember ? "ZWAGROUPMEMBER" : "(SELECT 1 AS Z_PK WHERE 0)")} g ON g.Z_PK = {M("ZGROUPMEMBER")}
            LEFT JOIN {(hasMedia ? "ZWAMEDIAITEM" : "(SELECT 1 AS Z_PK WHERE 0)")} x ON x.Z_PK = {M("ZMEDIAITEM")}
            ORDER BY m.Z_PK
            """;
        var facts = new List<Fact>();
        var bookkeeping = new SortedDictionary<long, int>();
        long total = 0, notices = 0, channelPosts = 0, revoked = 0;
        var chats = new HashSet<long>();
        var resolved = new Dictionary<string, (string? Number, string? Name)>(StringComparer.Ordinal);
        (string? Number, string? Name) Who(string? jid, string? savedName)
        {
            if (jid is null)
                return (null, null);
            if (!resolved.TryGetValue(jid, out var v))
                resolved[jid] = v = (identity.Number(jid), identity.Name(jid) ?? (NonEmpty(savedName) is { } sn && !LooksLikeNumber(sn) ? sn.Trim() : null) ?? push.GetValueOrDefault(jid));
            return v;
        }
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            total++;
            var type = Long(r, 1);
            var text = Str(r, 2);
            var sessionJid = Str(r, 8);
            if (type is 6 or 10)
            {
                notices++;
                continue;
            }
            if (sessionJid is not null && sessionJid.EndsWith("@newsletter", StringComparison.Ordinal))
            {
                channelPosts++;
                continue;
            }
            var path = Str(r, 15);
            var title = NonEmpty(Str(r, 20));
            var size = Long(r, 16);
            var vcard = Str(r, 22);
            var known = type is 0 or 1 or 2 or 3 or 4 or 5 or 7 or 8 or 11 or 14 or 15;
            if (!known && string.IsNullOrEmpty(text) && path is null && title is null && size is not > 0 && string.IsNullOrEmpty(vcard))
            {
                bookkeeping[type ?? -1] = bookkeeping.GetValueOrDefault(type ?? -1) + 1;
                continue;
            }
            var fromMe = Long(r, 5) == 1;
            var sessionType = Long(r, 10);
            var group = WaChatType(sessionType) == "group" || (sessionJid?.EndsWith("@g.us", StringComparison.Ordinal) ?? false);
            var memberJid = Str(r, 13);
            // a one-to-one chat names the other person; a group names the sender of an incoming message (an outgoing group message names no one person)
            var otherJid = group ? (fromMe ? null : memberJid) : sessionType == 0 ? sessionJid : null;
            var (number, name) = Who(otherJid, group ? Str(r, 14) : Str(r, 9));
            var chatName = sessionType is 1 or 2 or 4 ? NonEmpty(Str(r, 9)) : null;
            chats.Add(Long(r, 7) ?? -1);
            var isMedia = type is not (0 or 14 or 5 or 4) && (path is not null || size > 0 || type is 1 or 2 or 3 or 8 or 11 or 15);
            var deleted = type == 14;
            revoked += deleted ? 1 : 0;
            var (lat, lon) = type == 5 ? PhotoCoordinates(Double(r, 18), Double(r, 19)) : (null, null);
            var mime = type is 4 ? null : NonEmpty(vcard) is { Length: < 100 } mt && mt.Contains('/') ? mt : null;
            var duration = type is 2 or 3 && Double(r, 17) is > 0 and var d ? ((long)Math.Round(d)).ToString(CultureInfo.InvariantCulture) : null;
            facts.Add(Make(moduleId, PhoneFacts.Messages, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromAppleTime(Double(r, 3)),
                ["direction"] = fromMe ? "outgoing" : "incoming",
                ["counterpart"] = number,
                ["counterpart_name"] = name,
                ["chat_name"] = chatName,
                ["chat_type"] = WaChatType(sessionType),
                ["body"] = NonEmpty(text),
                ["app"] = "WhatsApp",
                ["thread_id"] = Long(r, 7)?.ToString(CultureInfo.InvariantCulture),
                ["message_type"] = WaMessageType(type),
                ["sent_by_sender_utc"] = fromMe ? null : PhoneFacts.FromAppleTime(Double(r, 4)),
                ["attachment_count"] = isMedia ? "1" : null,
                ["attachment_names"] = isMedia ? NonEmpty(Path.GetFileName(path)) : null,
                ["attachment_path"] = isMedia ? path : null,
                ["attachment_type"] = isMedia ? mime : null,
                ["attachment_size_bytes"] = isMedia && size > 0 ? size?.ToString(CultureInfo.InvariantCulture) : null,
                ["duration_seconds"] = duration,
                ["media_title"] = type is 0 or 14 or 15 or 5 or 4 ? null : title,
                ["gps_latitude"] = lat,
                ["gps_longitude"] = lon,
                ["shared_contact"] = type == 4 ? NonEmpty(Str(r, 21)) : null,
                ["shared_contact_numbers"] = type == 4 ? VCardNumbers(vcard) : null,
                ["starred"] = Long(r, 6) == 1 ? "true" : null,
                ["deleted"] = deleted ? "true" : null,
                ["chat_hidden"] = Long(r, 11) == 1 ? "true" : null,
                ["chat_archived"] = Long(r, 12) == 1 ? "true" : null,
                // an address that is not a number (an unresolved privacy id) is kept so two people stay two people
                ["whatsapp_id"] = number is null && otherJid is not null ? otherJid : null,
                ["name_warning"] = HiddenCharWarning(chatName, name),
                ["record_id"] = r.GetInt64(0).ToString(CultureInfo.InvariantCulture),
            }));
        }
        var parts = new[]
        {
            $"{total - facts.Count:N0} of {total:N0} message row(s) removed",
            notices > 0 ? $"{notices:N0} group and system notice(s) (joins, leaves, subject changes, encryption notices; not messages)" : null,
            channelPosts > 0 ? $"{channelPosts:N0} channel post(s) (delivered to subscribers, not conversation)" : null,
            bookkeeping.Count > 0 ? $"{bookkeeping.Values.Sum():N0} protocol row(s) with no text or media (types {string.Join(", ", bookkeeping.Keys)})" : null,
        }.Where(p => p is not null).ToList();
        var note = $"{facts.Count:N0} message(s) in {chats.Count:N0} chat(s); {revoked:N0} deleted for everyone (kept, flagged); delivery receipts, reactions and edits are not read";
        if (identity.Gaps.Count > 0)
            note += "; " + string.Join("; ", identity.Gaps);
        return (facts, parts.Count > 1 ? string.Join("; ", parts[..1]) + ": " + string.Join("; ", parts[1..]) + ". " + note : note);
    }

    // ---- Call Log: CallHistory.sqlite ---------------------------------------------------------------

    /// <summary>One row per call event (the app's own list groups repeats with one person into an aggregate; each event is one call). Direction, video and the participants belong to the aggregate; a group call
    /// lists every participant and names none as the counterpart.</summary>
    public static (List<Fact> Rows, string? Removed) WhatsAppCalls(string moduleId, string db, WaIdentity? identity = null)
    {
        identity ??= WaIdentity.Empty;
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZWACDCALLEVENT");
        var tables = Tables(conn);
        var e = Columns(conn, "ZWACDCALLEVENT");
        var aggKey = e.FirstOrDefault(c => c.EndsWith("CALLEVENTS", StringComparison.OrdinalIgnoreCase) && !c.StartsWith("Z_FOK", StringComparison.OrdinalIgnoreCase));
        var aggregates = new Dictionary<long, (bool Incoming, bool Missed, bool Video)>();
        foreach (var a in WaRows(conn, "ZWAAGGREGATECALLEVENT", "Z_PK", "ZINCOMING", "ZMISSED", "ZVIDEO"))
            aggregates[long.Parse(a[0]!, CultureInfo.InvariantCulture)] = (a[1] == "1", a[2] == "1", a[3] == "1");
        var participants = new Dictionary<long, List<string>>();
        if (tables.Contains("ZWACDCALLEVENTPARTICIPANT") && Columns(conn, "ZWACDCALLEVENTPARTICIPANT") is var pc
            && pc.FirstOrDefault(c => c.EndsWith("PARTICIPANTS", StringComparison.OrdinalIgnoreCase) && !c.StartsWith("Z_FOK", StringComparison.OrdinalIgnoreCase)) is { } pk && pc.Contains("ZJIDSTRING"))
            foreach (var p in WaRows(conn, "ZWACDCALLEVENTPARTICIPANT", pk, "ZJIDSTRING"))
                // the participant rows point at the aggregate, not at a single event
                if (long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var ev) && p[1] is { } jid)
                {
                    if (!participants.TryGetValue(ev, out var list))
                        participants[ev] = list = new List<string>();
                    list.Add(jid);
                }
        var rows = new List<(long Pk, double? Date, double? Duration, long? Agg, bool Group)>();
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT Z_PK, {Pick(e, "e", "ZDATE")}, {Pick(e, "e", "ZDURATION")}, {(aggKey is null ? "NULL" : "e." + Quote(aggKey))}, {Pick(e, "e", "ZGROUPJIDSTRING")} FROM ZWACDCALLEVENT e ORDER BY 2";
            using var r = cmd.ExecuteReader();
            while (r.Read())
                rows.Add((r.GetInt64(0), Double(r, 1), Double(r, 2), Long(r, 3), !string.IsNullOrEmpty(Str(r, 4))));
        }
                var facts = new List<Fact>();
        foreach (var x in rows)
        {
            var people = (x.Agg is { } k ? participants.GetValueOrDefault(k) : null)?.Distinct(StringComparer.Ordinal).ToList() ?? new List<string>();
            var one = !x.Group && people.Count == 1 ? people[0] : null;
            (bool Incoming, bool Missed, bool Video) agg = default;
            var haveAgg = x.Agg is { } ak && aggregates.TryGetValue(ak, out agg);
            var number = identity.Number(one);
            var duration = x.Duration is { } d ? (long)Math.Round(d) : (long?)null;
            facts.Add(Make(moduleId, PhoneFacts.CallLog, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromAppleTime(x.Date),
                ["direction"] = !haveAgg ? "unknown" : agg.Incoming ? (agg.Missed ? "missed" : "incoming") : "outgoing",
                ["counterpart"] = number,
                ["counterpart_name"] = identity.Name(one),
                ["duration_seconds"] = duration?.ToString(CultureInfo.InvariantCulture),
                ["answered"] = PhoneFacts.Bool(duration > 0),
                ["app"] = "WhatsApp",
                ["call_type"] = haveAgg ? (agg.Video ? "video" : "voice") : null,
                ["group_call"] = x.Group ? "true" : null,
                ["participants"] = x.Group || people.Count > 1 ? PhoneFacts.Join(people.Select(p => identity.Number(p) ?? p)) : null,
                ["whatsapp_id"] = number is null ? one : null,
                ["record_id"] = x.Pk.ToString(CultureInfo.InvariantCulture),
            }));
        }
        var note = $"{facts.Count:N0} call event(s)";
        if (identity.Gaps.Count > 0)
            note += "; " + string.Join("; ", identity.Gaps);
        return (facts, note);
    }
}
