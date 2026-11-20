using System.Globalization;
using System.Text.RegularExpressions;
using ForenSight.Core;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

// WhatsApp for iPhone from the backup's shared group container (Gateway #27 Phase 4): chats into the shared Messages vocabulary, calls into Call Log.
internal static partial class IosParsers
{
    internal const string WhatsAppDomain = "AppDomainGroup-group.net.whatsapp.WhatsApp.shared";
    internal const string WhatsAppEvents = "WhatsApp Group Events", WhatsAppGroupSummary = "WhatsApp Group Summary";

    /// <summary>Who a WhatsApp address is: ContactsV2 and LID.sqlite turn the app's privacy ids (<c>…@lid</c>) back into phone numbers and names. Built once per run (a Lazy in ParseBackup), so the side-by-side parsers never extract the same file twice.</summary>
    internal sealed class WaIdentity
    {
        public static readonly WaIdentity Empty = new();
        private readonly Dictionary<string, string> _phone = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _name = new(StringComparer.Ordinal);
        public readonly List<string> Gaps = new();

        public static WaIdentity Load(IosBackup backup, CancellationToken ct)
        {
            var id = new WaIdentity();
            // LID.sqlite first, the address book second: a saved contact's own name wins.
            foreach (var (file, read) in new (string, Action<SqliteConnection>)[] { ("LID.sqlite", id.ReadLid), ("ContactsV2.sqlite", id.ReadContacts) })
                try
                {
                    if (backup.Extract(WhatsAppDomain, file, "WhatsApp number and name map", true, ct) is not { } plain)
                    {
                        id.Gaps.Add($"{file} is not in the backup; the numbers and names it would hold are not resolved");
                        continue;
                    }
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
                _name[lid] = Trunc(name.Trim(), MaxNameChars)!;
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

    // Hard ceilings on what one parser may emit and hold: a hostile database cannot exhaust memory, and the disclosure says when one was hit.
    private const int MaxWhatsAppRows = 2_000_000, MaxCallParticipants = 256, MaxListedPeople = 50, MaxKeptPeople = 200, MaxRoster = 1_100, MaxNameChars = 256, MaxSideRows = 1_000_000, MaxSessionRows = 200_000, MaxJidChars = 128;

    // ZMESSAGETYPE codes read on a real backup (iOS 26.3.1, WhatsApp 2.26): each carries what its name says (a mime and file for 1/2/3/8/11/15, a URL and page title for 7, coordinates for 5, a vCard for 4).
    private static string? WaMessageType(long? t) => t switch
    {
        0 => "Text", 1 => "Image", 2 => "Video", 3 => "Voice or audio", 4 => "Contact card", 5 => "Location", 7 => "Link", 8 => "Document",
        11 => "GIF", 14 => "Deleted for everyone", 15 => "Sticker", null => null, var o => $"other (type {o})",
    };

    private static bool WaIsGroup(WaSession? s) => s is not null && (WaChatType(s.Type) == "group" || (s.Jid?.EndsWith("@g.us", StringComparison.Ordinal) ?? false));

    // the Status session (type 3, status@broadcast) is not a broadcast list
    private static bool WaIsBroadcast(WaSession? s) => s is not null && !WaIsGroup(s) && (s.Type == 2 || (s.Type is null && s.Jid is { } j && j.EndsWith("@broadcast", StringComparison.Ordinal) && j != "status@broadcast"));

    /// <summary>The chat kind off the group flag first, so a group whose type code is unfamiliar still reads as a group.</summary>
    private static string? WaKind(WaSession? s) => WaIsGroup(s) ? "group" : WaIsBroadcast(s) ? "broadcast list" : WaChatType(s?.Type);

    private static string? WaChatType(long? t) => t switch
    {
        0 => "one-to-one", 1 or 4 => "group", 2 => "broadcast list", 3 => "status", 5 => "channel", null => null, var o => $"other (chat type {o})",
    };

    private static readonly Regex VCardTel = new(@"^\s*(?:item\d+\.)?TEL[^:\r\n]*:([^\r\n]+)", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    /// <summary>The numbers in a vCard; <paramref name="skipped"/> is set when the card was not searched (over 16 KB or the pattern timed out) so the disclosure can count it.</summary>
    private static string? VCardNumbers(string? vcard, bool tooBig, out bool skipped)
    {
        skipped = tooBig;
        if (string.IsNullOrEmpty(vcard))
            return null;
        try { return PhoneFacts.Join(VCardTel.Matches(vcard).Take(8).Select(m => m.Groups[1].Value.Trim())); }
        catch (RegexMatchTimeoutException) { skipped = true; return null; }
    }

    private static string? Trunc(string? s, int n) => s is null || s.Length <= n ? s : s[..n];

    /// <summary>Hidden-character warning over the full values; only the rendered warning is capped.</summary>
    private static string? Warn(params string?[] values)
    {
        // Only a bidi override (U+202D/U+202E) can make a name read as something else; WhatsApp's own LRE/PDF marks, newlines and emoji joiners are ordinary.
        if (!values.Any(Override)) return null;
        var j = HiddenCharWarning(values);
        return j is { Length: > 2_000 } ? j[..2_000] + " (truncated)" : j;
    }

    private static string? NonEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    private static string? Cap(string? s, int n) => s is null || s.Length <= n ? s : s[..n] + " (truncated)";

    /// <summary>Flags a body only when it carries a bidi override, the one control that makes text read as something it is not.</summary>
    private static string? BodyWarning(string? body) => Override(body) ? HiddenCharWarning(body) : null;

    private static bool Override(string? v) => v is not null && v.Any(c => c is '\u202D' or '\u202E');

    /// <summary>Drops empty fields: a WhatsApp history is hundreds of thousands of rows and most of the ~30 columns are empty on any one row (the report and analyzers read a missing key as empty).</summary>
    private static Fact WaMake(string moduleId, string sub, Dictionary<string, string?> fields)
    {
        foreach (var k in fields.Where(kv => kv.Value is null).Select(kv => kv.Key).ToList())
            fields.Remove(k);
        return Make(moduleId, sub, fields);
    }

    private sealed class WaTally { public long BadRows, DuplicateKeys, DuplicateInfo; public readonly SortedDictionary<string, long> Capped = new(StringComparer.Ordinal); }

    private sealed record WaSession(string? Jid, string? Partner, long? Type, long? Hidden, long? Archived);
    private sealed record WaMember(string? Jid, string? Name, long? Session, long? Active, long? Admin);
    private sealed record WaInfo(long? Session, double? Created, string? Creator);

    /// <summary>One group's last-synced roster: distinct people per session, each list held to MaxRoster (a hostile file cannot grow it), the rest only counted.</summary>
    private sealed class WaRoster
    {
        public readonly Dictionary<string, (string? Name, bool Admin)> Current = new(StringComparer.Ordinal), Former = new(StringComparer.Ordinal);
        public readonly Dictionary<string, (bool Current, bool Admin)> Seen = new(StringComparer.Ordinal);
        public int CurrentOver, FormerOver;
    }
    private sealed record WaMedia(string? Path, long? Size, double? Duration, double? Lat, double? Lon, string? Title, string? VName, string? VCard, bool VCardTooBig);

    /// <summary>One side table as a Z_PK lookup, read once: a join on a table whose Z_PK is not unique (a hostile file may declare it without PRIMARY KEY) would multiply every message row,
    /// so the first row of a key wins and the rest are counted; a NULL key is counted and skipped.</summary>
    private static Dictionary<long, T> WaById<T>(SqliteConnection c, string table, string[] wanted, WaTally tally, Func<SqliteDataReader, T> make, int maxRows = int.MaxValue)
    {
        var map = new Dictionary<long, T>();
        if (!Tables(c).Contains(table) || Columns(c, table) is var have && !have.Contains("Z_PK"))
            return map;
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"SELECT Z_PK, {string.Join(", ", wanted.Select(w => have.Contains(w) ? Quote(w) : "NULL"))} FROM {Quote(table)}";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            if (map.Count >= maxRows)
            {
                tally.Capped[table] = tally.Capped.GetValueOrDefault(table) + 1;
                continue;
            }
            if (Long(r, 0) is not { } pk)
                tally.BadRows++;
            else if (!map.TryAdd(pk, make(r)))
                tally.DuplicateKeys++;
        }
        return map;
    }

    private enum WaShape { Unknown, Subject, Join, Remove, Left }

    // Group notice codes decoded from this backup's own behaviour (aggregate counts on a real iOS 26.3.1 / WhatsApp 2.26 backup, not vendor documentation): code 1 carries a free-text subject and its member is an
    // admin; 2, 15 and 30 name a member who then speaks in the chat, with the acting admin in the text when there is one; 7 names a member who spoke before and never after, with an admin in the text; 3 the same with no
    // text. Every other code stays "group event (type N)" with its raw code.
    private static readonly SortedDictionary<long, (string Action, WaShape Shape)> WaGroupCodes = new()
    {
        [1] = ("group subject changed", WaShape.Subject), [2] = ("member joined or was added", WaShape.Join), [15] = ("member joined or was added", WaShape.Join),
        [30] = ("member joined or was added", WaShape.Join), [7] = ("member removed", WaShape.Remove), [3] = ("member left", WaShape.Left),
    };

    private static (string Action, WaShape Shape) WaNotice(long? type, long? code) => type == 6
        ? code is { } c && WaGroupCodes.TryGetValue(c, out var known) ? known : ($"group event (type {code?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})", WaShape.Unknown)
        : ($"chat notice (type {code?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})", WaShape.Unknown);

    private static bool LooksLikeJid(string? s) => s is { Length: > 3 and < 128 } && s.Contains('@') && !s.Any(char.IsWhiteSpace) && s.IndexOf('@') > 0;

    /// <summary>Per-chat roll-up of the individual notice rows.</summary>
    private sealed class WaChatNotices
    {
        public long Pk; public bool GroupEvents; public string? ChatName, ChatType; public string? First, Last; public int Count, OwnerCaused, Other, Joins, Removals, Leaves, Subjects;
        public readonly HashSet<string> Joined = new(StringComparer.Ordinal), Removed = new(StringComparer.Ordinal), Left = new(StringComparer.Ordinal);
        public readonly List<string> Subject = new();

        public static void Keep(HashSet<string> set, string? who)
        {
            if (who is not null && set.Count < MaxKeptPeople)
                set.Add(who);
        }

        public static string? List(HashSet<string> set) => set.Count == 0 ? null
            : string.Join("; ", set.OrderBy(x => x, StringComparer.Ordinal).Take(MaxListedPeople)) + (set.Count > MaxListedPeople ? $" (+{set.Count - MaxListedPeople} more)" : "");
    }

    /// <summary>One row per WhatsApp message in the Messages vocabulary with <c>app = WhatsApp</c>, one row per group or chat notice (sub-artifact "WhatsApp Group Events", every notice kept as its own forensic event) and
    /// one summary row per group chat and broadcast list ("WhatsApp Group Summary", with the roster as the phone last synced it). Media is referenced from the message row only: no media bytes are opened. Incoming channel and status posts (delivered to the
    /// phone whether or not anyone looked, §1a) and protocol rows with no text and no media are removed with counts; the owner's own channel and status posts are kept. Deleted-for-everyone rows are kept and flagged.</summary>
    public static (List<Fact> Rows, string? Removed) WhatsAppChats(string moduleId, string db, WaIdentity? identity = null, CancellationToken ct = default)
    {
        identity ??= WaIdentity.Empty;
        using var conn = IosBackup.OpenReadOnly(db, ct);
        RequireTables(conn, "ZWAMESSAGE", "ZWACHATSESSION");
        var m = Columns(conn, "ZWAMESSAGE");
        var tally = new WaTally();
        var sessions = WaById(conn, "ZWACHATSESSION", new[] { "ZCONTACTJID", "ZPARTNERNAME", "ZSESSIONTYPE", "ZHIDDEN", "ZARCHIVED" }, tally,
            rd => new WaSession(Trunc(Str(rd, 1), MaxJidChars), Trunc(Str(rd, 2), MaxNameChars), Long(rd, 3), Long(rd, 4), Long(rd, 5)), MaxSessionRows);
        var members = WaById(conn, "ZWAGROUPMEMBER", new[] { "ZMEMBERJID", "ZCONTACTNAME", "ZCHATSESSION", "ZISACTIVE", "ZISADMIN" }, tally,
            rd => new WaMember(Trunc(Str(rd, 1), MaxJidChars), Trunc(Str(rd, 2), MaxNameChars), Long(rd, 3), Long(rd, 4), Long(rd, 5)), MaxSideRows);
        var groupInfo = new Dictionary<long, WaInfo>();
        foreach (var gi in WaById(conn, "ZWAGROUPINFO", new[] { "ZCHATSESSION", "ZCREATIONDATE", "ZCREATORJID" }, tally, rd => new WaInfo(Long(rd, 1), Double(rd, 2), Trunc(Str(rd, 3), MaxJidChars)), MaxSessionRows).Values)
            if (gi.Session is { } gs && !groupInfo.TryAdd(gs, gi))
                tally.DuplicateInfo++;
        var media = WaById(conn, "ZWAMEDIAITEM", new[] { "ZMEDIALOCALPATH", "ZFILESIZE", "ZMOVIEDURATION", "ZLATITUDE", "ZLONGITUDE", "ZTITLE", "ZVCARDNAME", "ZVCARDSTRING" }, tally, rd =>
        {
            var card = Str(rd, 8);
            return new WaMedia(Str(rd, 1), Long(rd, 2), Double(rd, 3), Double(rd, 4), Double(rd, 5), Str(rd, 6), Str(rd, 7), card is { Length: <= 16 * 1024 } ? card : null, card is { Length: > 16 * 1024 });
        });
        var push = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var p in WaRows(conn, "ZWAPROFILEPUSHNAME", "ZJID", "ZPUSHNAME"))
            if (p[0] is { } j && NonEmpty(p[1]) is { } n && !LooksLikeNumber(n))
                push[j] = n;
        string M(string c) => m.Contains(c) ? Quote(c) : "NULL";
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT Z_PK, {M("ZMESSAGETYPE")}, {M("ZTEXT")}, {M("ZMESSAGEDATE")}, {M("ZSENTDATE")}, {M("ZISFROMME")}, {M("ZSTARRED")}, {M("ZCHATSESSION")}, {M("ZGROUPMEMBER")}, {M("ZMEDIAITEM")}, {M("ZGROUPEVENTTYPE")} FROM ZWAMESSAGE ORDER BY Z_PK";
        var facts = new List<Fact>();
        var bookkeeping = new SortedDictionary<long, int>();
        var undecoded = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var perChat = new SortedDictionary<long, WaChatNotices>();
        long total = 0, messages = 0, notices = 0, channelPosts = 0, statusPosts = 0, revoked = 0, duplicates = 0, capped = 0, cardsSkipped = 0, bad = 0;
        long? lastPk = null;
        var chats = new HashSet<long>();
        (string? Number, string? Name) Who(string? jid, string? savedName) => jid is null ? (null, null)
            : (identity.Number(jid), identity.Name(jid) ?? (NonEmpty(savedName) is { } sn && !LooksLikeNumber(sn) ? sn.Trim() : null));
        var personMemo = new Dictionary<(string, string?), string>();
        string Person(string jid, string? savedName)
        {
            if (personMemo.TryGetValue((jid, savedName), out var hit))
                return hit;
            if (personMemo.Count >= 100_000)
                personMemo.Clear();
            var (num, name) = Who(jid, savedName);
            return personMemo[(jid, savedName)] = name is not null && num is not null ? $"{name} ({num})" : name ?? num ?? jid;
        }
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            ct.ThrowIfCancellationRequested();
            total++;
            if (Long(r, 0) is not { } pk)
            {
                bad++;
                continue;
            }
            if (pk == lastPk)
            {
                duplicates++;
                continue;
            }
            lastPk = pk;
            if (facts.Count >= MaxWhatsAppRows)
            {
                capped++;
                continue;
            }
            var type = Long(r, 1);
            var text = Str(r, 2);
            var sessionPk = Long(r, 7);
            var session = sessionPk is { } sp ? sessions.GetValueOrDefault(sp) : null;
            var sessionJid = session?.Jid;
            var sessionType = session?.Type;
            var fromMe = Long(r, 5) == 1;
            var group = WaIsGroup(session);
            var kind = WaKind(session);
            var member = Long(r, 8) is { } mp ? members.GetValueOrDefault(mp) : null;
            var when = PhoneFacts.FromAppleTime(Double(r, 3));
            var recordId = "wa:" + pk.ToString(CultureInfo.InvariantCulture);
            var threadId = sessionPk is { } tp ? "wa:" + tp.ToString(CultureInfo.InvariantCulture) : null;
            if (type is 6 or 10)
            {
                notices++;
                var code = Long(r, 10);
                var (action, shape) = WaNotice(type, code);
                var textJid = LooksLikeJid(text) ? text : null;
                var memberJid = member?.Jid;
                // actor and affected member per decoded shape; an unread code names whoever the record names, as "involved"
                var actorJid = fromMe ? null : shape switch { WaShape.Subject or WaShape.Left => memberJid, WaShape.Join or WaShape.Remove => textJid, _ => null };
                var affected = shape is WaShape.Join or WaShape.Remove or WaShape.Left && memberJid is not null ? Person(memberJid, member?.Name) : null;
                if (affected is null && fromMe && shape == WaShape.Left)
                    affected = "device owner";
                var involvedSet = new HashSet<string>(StringComparer.Ordinal);
                if (shape == WaShape.Unknown)
                {
                    if (memberJid is not null) involvedSet.Add(Person(memberJid, member?.Name));
                    if (textJid is not null) involvedSet.Add(Person(textJid, null));
                }
                var involved = WaChatNotices.List(involvedSet);
                var (actorNumber, actorName) = Who(actorJid, memberJid is not null && memberJid == actorJid ? member?.Name : null);
                var (chatNumber, chatPerson) = group ? (null, null) : Who(sessionJid, session?.Partner);
                var chatLabel = group ? NonEmpty(session?.Partner) : chatPerson ?? chatNumber;
                var subject = shape == WaShape.Subject ? NonEmpty(text) : null;
                // the text stays unless it was read as the acting admin's id or as the subject
                var textUsed = subject is not null || (textJid is not null && (shape == WaShape.Unknown || (!fromMe && shape is WaShape.Join or WaShape.Remove)));
                facts.Add(WaMake(moduleId, WhatsAppEvents, new()
                {
                    ["timestamp_utc"] = when,
                    ["direction"] = fromMe ? "outgoing" : "incoming",
                    ["action"] = action,
                    ["event_code"] = code?.ToString(CultureInfo.InvariantCulture),
                    ["message_type"] = type == 6 ? "Group event" : "Chat notice",
                    ["from_me"] = fromMe ? "true" : null,
                    ["counterpart"] = actorNumber,
                    ["counterpart_name"] = actorName,
                    ["whatsapp_id"] = actorNumber is null ? actorJid : null,
                    ["affected_members"] = affected,
                    ["involved_members"] = involved,
                    ["new_subject"] = subject,
                    ["notice_text"] = textUsed ? null : Cap(NonEmpty(text), 512),
                    ["chat_name"] = chatLabel,
                    ["chat_type"] = kind,
                    ["chat_hidden"] = session?.Hidden == 1 ? "true" : null,
                    ["chat_archived"] = session?.Archived == 1 ? "true" : null,
                    ["app"] = "WhatsApp",
                    ["thread_id"] = threadId,
                    ["record_id"] = recordId,
                    ["name_warning"] = Warn(chatLabel, actorName, affected, subject, involved, actorNumber is null ? actorJid : null, textUsed ? null : text),
                }));
                var chat = perChat.TryGetValue(sessionPk ?? -1, out var existing) ? existing : perChat[sessionPk ?? -1] = new WaChatNotices { Pk = sessionPk ?? -1, ChatName = chatLabel, ChatType = kind };
                chat.Count++;
                chat.GroupEvents |= type == 6 || group;
                chat.OwnerCaused += fromMe ? 1 : 0;
                if (when is not null)
                {
                    chat.First = chat.First is null || string.CompareOrdinal(when, chat.First) < 0 ? when : chat.First;
                    chat.Last = chat.Last is null || string.CompareOrdinal(when, chat.Last) > 0 ? when : chat.Last;
                }
                switch (shape)
                {
                    case WaShape.Join: chat.Joins++; WaChatNotices.Keep(chat.Joined, affected); break;
                    case WaShape.Remove: chat.Removals++; WaChatNotices.Keep(chat.Removed, affected); break;
                    case WaShape.Left: chat.Leaves++; WaChatNotices.Keep(chat.Left, affected); break;
                    case WaShape.Subject:
                        chat.Subjects++;
                        if (chat.Subject.Count < MaxListedPeople)
                            chat.Subject.Add((when ?? "time unknown") + ": " + Cap(subject ?? "(no text)", 120));
                        break;
                    default:
                        chat.Other++;
                        var key = $"{(type == 6 ? "group event" : "chat notice")} (type {code?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})";
                        undecoded[key] = undecoded.GetValueOrDefault(key) + 1;
                        break;
                }
                continue;
            }
            // an incoming channel or status post reaches the phone whether or not anyone looked (§1a); the owner's own post is an act
            var statusChat = sessionType == 3;
            if ((sessionJid?.EndsWith("@newsletter", StringComparison.Ordinal) ?? false) || statusChat)
            {
                if (!fromMe)
                {
                    if (statusChat) statusPosts++; else channelPosts++;
                    continue;
                }
            }
            var mediaRow = Long(r, 9) is { } xp ? media.GetValueOrDefault(xp) : null;
            var path = mediaRow?.Path;
            var title = NonEmpty(mediaRow?.Title);
            var size = mediaRow?.Size;
            var vcard = mediaRow?.VCard;
            var known = type is 0 or 1 or 2 or 3 or 4 or 5 or 7 or 8 or 11 or 14 or 15;
            if (!known && string.IsNullOrEmpty(text) && path is null && title is null && size is not > 0 && string.IsNullOrEmpty(vcard))
            {
                bookkeeping[type ?? -1] = bookkeeping.GetValueOrDefault(type ?? -1) + 1;
                continue;
            }
            messages++;
            var memberJid2 = member?.Jid;
            // a one-to-one chat names the other person; a group names the sender of an incoming message (an outgoing group message names no one person)
            var otherJid = group ? (fromMe ? null : memberJid2) : sessionType == 0 ? sessionJid : null;
            var (number, name) = Who(otherJid, group ? member?.Name : session?.Partner);
            var chosen = otherJid is not null ? push.GetValueOrDefault(otherJid) : null;
            var chatName = group || sessionType is 1 or 2 or 4 || WaIsBroadcast(session) ? NonEmpty(session?.Partner) : null;
            chats.Add(sessionPk ?? -1);
            // a link preview's stored file is its thumbnail, not something the person sent or received
            var isMedia = type is not (0 or 14 or 5 or 4 or 7) && (path is not null || size > 0 || type is 1 or 2 or 3 or 8 or 11 or 15);
            var deleted = type == 14;
            revoked += deleted ? 1 : 0;
            var (lat, lon) = type == 5 ? PhotoCoordinates(mediaRow?.Lat, mediaRow?.Lon) : (null, null);
            var mime = type is 4 ? null : NonEmpty(vcard) is { Length: < 100 } mt && mt.Contains('/') ? mt : null;
            var duration = type is 2 or 3 && mediaRow?.Duration is > 0 and var d ? ((long)Math.Round(d)).ToString(CultureInfo.InvariantCulture) : null;
            var attachName = isMedia ? NonEmpty(Path.GetFileName(path)) : null;
            var mediaTitle = type is 0 or 14 or 15 or 5 or 4 ? null : title;
            var sharedContact = type == 4 ? NonEmpty(mediaRow?.VName) : null;
            var skipped = false;
            var numbers = type == 4 ? VCardNumbers(vcard, mediaRow?.VCardTooBig == true, out skipped) : null;
            cardsSkipped += type == 4 && skipped ? 1 : 0;
            var id = number is null && otherJid is not null ? otherJid : null;
            facts.Add(WaMake(moduleId, PhoneFacts.WhatsAppMessages, new()
            {
                ["timestamp_utc"] = when,
                ["direction"] = fromMe ? "outgoing" : "incoming",
                ["counterpart"] = number,
                ["counterpart_name"] = name,
                ["sender_chosen_name"] = chosen,
                ["chat_name"] = chatName,
                ["chat_type"] = kind,
                ["body"] = NonEmpty(text),
                ["app"] = "WhatsApp",
                ["thread_id"] = threadId,
                ["message_type"] = WaMessageType(type),
                ["sent_by_sender_utc"] = fromMe ? null : PhoneFacts.FromAppleTime(Double(r, 4)),
                ["attachment_count"] = isMedia ? "1" : null,
                ["attachment_names"] = attachName,
                ["attachment_path"] = isMedia ? path : null,
                ["attachment_type"] = isMedia ? mime : null,
                ["attachment_size_bytes"] = isMedia && size > 0 ? size?.ToString(CultureInfo.InvariantCulture) : null,
                ["duration_seconds"] = duration,
                ["media_title"] = mediaTitle,
                ["gps_latitude"] = lat,
                ["gps_longitude"] = lon,
                ["shared_contact"] = sharedContact,
                ["shared_contact_numbers"] = numbers,
                ["starred"] = Long(r, 6) == 1 ? "true" : null,
                ["deleted"] = deleted ? "true" : null,
                ["chat_hidden"] = session?.Hidden == 1 ? "true" : null,
                ["chat_archived"] = session?.Archived == 1 ? "true" : null,
                // an address that is not a number (an unresolved privacy id) is kept so two people stay two people
                ["whatsapp_id"] = id,
                ["name_warning"] = Warn(chatName, name, chosen, attachName, isMedia ? path : null, mediaTitle, sharedContact, id) is { } w ? w + (BodyWarning(text) is { } bw ? " | " + bw : "") : BodyWarning(text),
                ["record_id"] = recordId,
            }));
        }
        // roster per session from the one member read; a missing active flag reads as current
        var rosters = new Dictionary<long, WaRoster>();
        var savedNames = new Dictionary<string, string>(StringComparer.Ordinal);
        long nonGroupMembers = 0;
        foreach (var mem in members.Values)
        {
            if (mem.Jid is { } nj && NonEmpty(mem.Name) is { } nn)
                savedNames.TryAdd(nj, nn);
            if (mem.Session is not { } rs || mem.Jid is not { } mj)
                continue;
            if (!(sessions.TryGetValue(rs, out var rss) && (WaIsGroup(rss) || WaIsBroadcast(rss))))
            {
                nonGroupMembers++;
                continue;
            }
            if (!rosters.TryGetValue(rs, out var ro))
                rosters[rs] = ro = new WaRoster();
            var cur = mem.Active != 0;
            var adm = mem.Admin == 1 && cur;
            if (ro.Seen.TryGetValue(mj, out var st))
            {
                // a repeated person counts once; a current row outranks a former one
                if (st.Current)
                {
                    if (adm && !st.Admin)
                    {
                        ro.Seen[mj] = (true, true);
                        if (ro.Current.TryGetValue(mj, out var held))
                            ro.Current[mj] = (held.Name, true);
                    }
                    continue;
                }
                if (!cur)
                    continue;
                if (!ro.Former.Remove(mj))
                    ro.FormerOver--;
            }
            ro.Seen[mj] = (cur, adm);
            var side = cur ? ro.Current : ro.Former;
            if (side.Count >= MaxRoster)
            {
                if (cur) ro.CurrentOver++; else ro.FormerOver++;
            }
            else
                side[mj] = (mem.Name, adm);
        }
        string? Roster(Dictionary<string, (string? Name, bool Admin)> side, int over, bool marks, List<string> shown)
        {
            if (side.Count == 0)
                return null;
            var people = side.Select(kv => Person(kv.Key, kv.Value.Name) + (marks && kv.Value.Admin ? " [admin]" : "")).OrderBy(x => x, StringComparer.Ordinal).ToList();
            shown.AddRange(people);
            return string.Join("; ", people) + (over > 0 ? $" (+{over} more)" : "");
        }
        long rosterCapHit = 0;
        var groupPks = perChat.Values.Where(c => c.GroupEvents).Select(c => c.Pk).Concat(rosters.Keys).Concat(groupInfo.Keys.Where(k => sessions.TryGetValue(k, out var gss) && WaIsGroup(gss))).Distinct().OrderBy(k => k).ToList();
        // a one-to-one chat's encryption or settings notices stay as event rows; only a group's history is rolled up
        foreach (var pk in groupPks)
        {
            if (!perChat.TryGetValue(pk, out var c))
            {
                var gsess = sessions[pk];
                c = new WaChatNotices { Pk = pk, ChatName = NonEmpty(gsess.Partner), ChatType = WaKind(gsess) };
            }
            rosters.TryGetValue(c.Pk, out var ro);
            groupInfo.TryGetValue(c.Pk, out var info);
            var shown = new List<string>();
            var current = ro is null ? null : Roster(ro.Current, ro.CurrentOver, true, shown);
            var formerList = ro is null ? null : Roster(ro.Former, ro.FormerOver, false, shown);
            rosterCapHit += ro is not null && (ro.CurrentOver > 0 || ro.FormerOver > 0) ? 1 : 0;
            var creator = NonEmpty(info?.Creator) is { } cj ? Person(cj, savedNames.GetValueOrDefault(cj)) : null;
            if (creator is not null)
                shown.Add(creator);
            shown.AddRange(c.Joined); shown.AddRange(c.Removed); shown.AddRange(c.Left); shown.AddRange(c.Subject);
            shown.Add(c.ChatName!);
            facts.Add(WaMake(moduleId, WhatsAppGroupSummary, new()
            {
                ["chat_name"] = c.ChatName,
                ["chat_type"] = c.ChatType,
                ["group_created_utc"] = PhoneFacts.FromAppleTime(info?.Created),
                ["group_created_by"] = creator,
                ["current_members_count"] = ro is null ? null : (ro.Current.Count + ro.CurrentOver).ToString(CultureInfo.InvariantCulture),
                ["current_members"] = current,
                ["admins_count"] = ro is null ? null : ro.Seen.Values.Count(v => v.Current && v.Admin).ToString(CultureInfo.InvariantCulture),
                ["former_members_count"] = ro is null ? null : (ro.Former.Count + ro.FormerOver).ToString(CultureInfo.InvariantCulture),
                ["former_members"] = formerList,
                ["first_utc"] = c.First,
                ["last_utc"] = c.Last,
                ["notice_count"] = c.Count.ToString(CultureInfo.InvariantCulture),
                ["members_joined_or_added_count"] = c.Joins.ToString(CultureInfo.InvariantCulture),
                ["members_joined_or_added"] = WaChatNotices.List(c.Joined),
                ["members_removed_count"] = c.Removals.ToString(CultureInfo.InvariantCulture),
                ["members_removed"] = WaChatNotices.List(c.Removed),
                ["members_left_count"] = c.Leaves.ToString(CultureInfo.InvariantCulture),
                ["members_left"] = WaChatNotices.List(c.Left),
                ["subject_changes_count"] = c.Subjects.ToString(CultureInfo.InvariantCulture),
                ["subject_changes"] = c.Subject.Count == 0 ? null : string.Join("; ", c.Subject),
                ["other_notices_count"] = c.Other.ToString(CultureInfo.InvariantCulture),
                ["owner_caused_count"] = c.OwnerCaused > 0 ? c.OwnerCaused.ToString(CultureInfo.InvariantCulture) : null,
                ["app"] = "WhatsApp",
                ["thread_id"] = c.Pk >= 0 ? "wa:" + c.Pk.ToString(CultureInfo.InvariantCulture) : null,
                ["name_warning"] = Warn(shown.ToArray()),
            }));
        }
        var removed = new[]
        {
            channelPosts > 0 ? $"{channelPosts:N0} incoming channel post{(channelPosts == 1 ? "" : "s")} (delivered to subscribers, not conversation; the owner's own posts are kept)" : null,
            statusPosts > 0 ? $"{statusPosts:N0} incoming status post{(statusPosts == 1 ? "" : "s")} (broadcast to the phone, not an act by its owner; the owner's own are kept)" : null,
            bookkeeping.Count > 0 ? $"{bookkeeping.Values.Sum():N0} protocol row(s) with no text or media (types {string.Join(", ", bookkeeping.Keys)})" : null,
            duplicates > 0 ? $"{duplicates:N0} row{(duplicates == 1 ? "" : "s")} repeating an earlier message's key" : null,
            bad > 0 ? $"{bad:N0} row{(bad == 1 ? "" : "s")} with no usable key" : null,
        }.Where(p => p is not null).ToList();
        var note = $"{messages:N0} message{(messages == 1 ? "" : "s")} in {chats.Count:N0} chat{(chats.Count == 1 ? "" : "s")}; {revoked:N0} deleted for everyone (kept, flagged); delivery receipts, reactions and edits are not read";
        if (notices > 0)
            note += $"; {notices:N0} group and chat notice{(notices == 1 ? "" : "s")} kept as individual event rows (codes read from this backup's behaviour: " + string.Join(", ", WaGroupCodes.Keys) + "; "
                + (undecoded.Count == 0 ? "none left undecoded" : "left as the raw code: " + string.Join(", ", undecoded.Select(u => $"{u.Key} x{u.Value:N0}"))) + ")";
        note += $"; {groupPks.Count:N0} group summary row{(groupPks.Count == 1 ? "" : "s")}, one per group chat with notices, a member list or group info, plus one per broadcast list (recipients, not a group); the member list is ZWAGROUPMEMBER, the phone's last-synced membership (not a history; a missing active flag reads as current) and ZWAGROUPMEMBERSCHANGE is not read";
        if (nonGroupMembers > 0)
            note += $"; {nonGroupMembers:N0} member row{(nonGroupMembers == 1 ? "" : "s")} on one-to-one chats or unknown sessions not summarised";
        foreach (var (table, n) in tally.Capped)
            note += $"; stopped reading {table} at its row limit, {n:N0} further row{(n == 1 ? "" : "s")} not read";
        if (tally.DuplicateInfo > 0)
            note += $"; {tally.DuplicateInfo:N0} repeated group-info row{(tally.DuplicateInfo == 1 ? "" : "s")} for one chat ignored (the first is used)";
        if (rosterCapHit > 0)
            note += $"; {rosterCapHit:N0} group{(rosterCapHit == 1 ? "" : "s")} hit the {MaxRoster:N0}-person list cap (the rest only counted)";
        if (tally.DuplicateKeys + tally.BadRows > 0)
            note += $"; {tally.DuplicateKeys:N0} duplicate and {tally.BadRows:N0} unusable key{(tally.BadRows == 1 ? "" : "s")} in the chat, member and media tables ignored";
        if (cardsSkipped > 0)
            note += $"; {cardsSkipped:N0} contact card{(cardsSkipped == 1 ? "" : "s")} over 16 KB or unreadable were not searched for numbers";
        if (capped > 0)
            note += $"; stopped at {MaxWhatsAppRows:N0} rows, {capped:N0} further row{(capped == 1 ? "" : "s")} not read";
        if (identity.Gaps.Count > 0)
            note += "; " + string.Join("; ", identity.Gaps);
        return (facts, removed.Count > 0 ? $"{string.Join("; ", removed)}. {note}" : note);
    }

    // ---- Call Log: CallHistory.sqlite ---------------------------------------------------------------

    private sealed record WaAggregate(bool Incoming, bool Missed, bool Video);

    /// <summary>The people of one aggregate, built once: a distinct list (capped) and the display string shared by every event of it.</summary>
    private sealed class WaPeople
    {
        public readonly List<string> Jids = new();
        public readonly HashSet<string> Seen = new(StringComparer.Ordinal);
        public int Total;
        public string? Joined;
    }

    // ZOUTCOME on a call event, checked on a real backup: 0 is a call that carried talk time (all but one of 168 have a duration); 1 and 4 never connected (all but one have none). Which of 1 and 4 is declined or
    // unanswered is not established, so both read "not connected" and the raw code is kept.
    private static string? WaOutcome(long? o) => o switch { null => null, 0 => "connected", 1 or 4 => $"not connected (outcome {o})", var x => $"outcome {x}" };

    /// <summary>One row per call event (the app's own list groups repeats with one person into an aggregate; each event is one call). Direction, video and the participants belong to the aggregate; connected or not is read
    /// from the event's own outcome and duration. A group call lists every participant (capped, disclosed) and names none as the counterpart.</summary>
    public static (List<Fact> Rows, string? Removed) WhatsAppCalls(string moduleId, string db, WaIdentity? identity = null, CancellationToken ct = default)
    {
        identity ??= WaIdentity.Empty;
        using var conn = IosBackup.OpenReadOnly(db, ct);
        RequireTables(conn, "ZWACDCALLEVENT");
        var tables = Tables(conn);
        var e = Columns(conn, "ZWACDCALLEVENT");
        string Key(HashSet<string> cols, string suffix) => cols.Where(c => c.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && !c.StartsWith("Z_FOK", StringComparison.OrdinalIgnoreCase)).OrderBy(c => c, StringComparer.Ordinal).FirstOrDefault() ?? "";
        var aggKey = Key(e, "CALLEVENTS");
        var tally = new WaTally();
        var aggregates = WaById(conn, "ZWAAGGREGATECALLEVENT", new[] { "ZINCOMING", "ZMISSED", "ZVIDEO" }, tally, rd => new WaAggregate(Long(rd, 1) == 1, Long(rd, 2) == 1, Long(rd, 3) == 1));
        var people = new Dictionary<long, WaPeople>();
        long truncated = 0;
        // the participant rows point at the aggregate (checked on a real backup: every reference resolves to an aggregate), not at a single event
        if (tables.Contains("ZWACDCALLEVENTPARTICIPANT") && Columns(conn, "ZWACDCALLEVENTPARTICIPANT") is var pc && Key(pc, "PARTICIPANTS") is { Length: > 0 } pk && pc.Contains("ZJIDSTRING"))
            foreach (var p in WaRows(conn, "ZWACDCALLEVENTPARTICIPANT", pk, "ZJIDSTRING"))
            {
                ct.ThrowIfCancellationRequested();
                if (!long.TryParse(p[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var agg) || p[1] is not { } jid)
                    continue;
                if (!people.TryGetValue(agg, out var list))
                    people[agg] = list = new WaPeople();
                // distinct count: every jid is remembered (bounded by the table's own rows), only the listed ones are capped
                if (!list.Seen.Add(Trunc(jid, MaxJidChars)!))
                    continue;
                list.Total++;
                if (list.Jids.Count < MaxCallParticipants)
                    list.Jids.Add(Trunc(jid, MaxJidChars)!);
                else
                    truncated++;
            }
        var facts = new List<Fact>();
        var seen = new HashSet<long>();
        long bad = 0, duplicates = 0, capped = 0;
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT Z_PK, {Pick(e, "e", "ZDATE")}, {Pick(e, "e", "ZDURATION")}, {(aggKey.Length == 0 ? "NULL" : "e." + Quote(aggKey))}, {Pick(e, "e", "ZGROUPJIDSTRING")}, {Pick(e, "e", "ZOUTCOME")} FROM ZWACDCALLEVENT e ORDER BY 2";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            ct.ThrowIfCancellationRequested();
            if (Long(r, 0) is not { } evPk)
            {
                bad++;
                continue;
            }
            if (!seen.Add(evPk))
            {
                duplicates++;
                continue;
            }
            if (facts.Count >= MaxWhatsAppRows)
            {
                capped++;
                continue;
            }
            var aggId = Long(r, 3);
            var group = !string.IsNullOrEmpty(Str(r, 4));
            var who = aggId is { } a ? people.GetValueOrDefault(a) : null;
            var one = !group && who is { Total: 1 } ? who.Jids[0] : null;
            WaAggregate? agg = null;
            if (aggId is { } ak)
                aggregates.TryGetValue(ak, out agg);
            var number = identity.Number(one);
            var duration = Double(r, 2) is { } d ? (long)Math.Round(d) : (long?)null;
            var outcome = Long(r, 5);
            var name = identity.Name(one);
            string? joined = null;
            if (group || who is { Total: > 1 })
                joined = who is null ? null : who.Joined ??= PhoneFacts.Join(who.Jids.Select(j => identity.Number(j) ?? j));
            var direction = agg is null ? "unknown" : !agg.Incoming ? "outgoing" : duration > 0 ? "incoming" : outcome is { } o ? (o == 0 ? "incoming" : "missed") : agg.Missed ? "missed" : "incoming";
            var id = number is null ? one : null;
            facts.Add(WaMake(moduleId, PhoneFacts.WhatsAppCalls, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromAppleTime(Double(r, 1)),
                ["direction"] = direction,
                ["raw_type"] = agg is null ? "aggregate " + (aggId?.ToString(CultureInfo.InvariantCulture) ?? "not given") + " not found" : null,
                ["counterpart"] = number,
                ["counterpart_name"] = name,
                ["duration_seconds"] = duration?.ToString(CultureInfo.InvariantCulture),
                ["answered"] = duration is { } du ? PhoneFacts.Bool(du > 0) : null,
                ["call_outcome"] = WaOutcome(outcome),
                ["app"] = "WhatsApp",
                ["call_type"] = agg is null ? null : agg.Video ? "video" : "voice",
                ["group_call"] = group ? "true" : null,
                ["participants"] = joined,
                ["participants_capped"] = who is { Total: > MaxCallParticipants } ? $"first {MaxCallParticipants:N0} of {who.Total:N0}" : null,
                ["whatsapp_id"] = id,
                ["name_warning"] = Warn(name, joined, id),
                ["record_id"] = "wa:" + evPk.ToString(CultureInfo.InvariantCulture),
            }));
        }
        var note = $"{facts.Count:N0} call event{(facts.Count == 1 ? "" : "s")}";
        if (tally.DuplicateKeys + tally.BadRows + bad + duplicates > 0)
            note += $"; {tally.DuplicateKeys + duplicates:N0} duplicate and {tally.BadRows + bad:N0} unusable key(s) ignored";
        if (truncated > 0)
            note += $"; {truncated:N0} participant{(truncated == 1 ? "" : "s")} beyond {MaxCallParticipants:N0} per call group not listed";
        if (capped > 0)
            note += $"; stopped at {MaxWhatsAppRows:N0} rows, {capped:N0} further not read";
        if (identity.Gaps.Count > 0)
            note += "; " + string.Join("; ", identity.Gaps);
        return (facts, note);
    }

    // the last 9 digits, so "07..." and "+447..." forms of one number compare equal (a shorter number compares whole)
    private static string Tail(string? s)
    {
        var d = s is null ? "" : new string(s.Where(char.IsAsciiDigit).ToArray());
        return d.Length > 9 ? d[^9..] : d;
    }

    /// <summary>A WhatsApp call is in the system call log (app = WhatsApp) and in WhatsApp's own history. Same app, a start within 2 s, the same rounded duration, the same direction class (outgoing or inbound) and no
    /// conflicting counterpart is one call (§2c): the richer WhatsApp row stays with <c>record_count</c> 2, both sources named and the system row's own direction, counterpart and answered carried as <c>system_*</c>.
    /// A pair that matches in time and duration but disagrees in direction or counterpart is NOT merged: both rows stay and the count is returned in <paramref name="conflicts"/>. Returns how many were merged.</summary>
    internal static int MergeWhatsAppCalls(List<Fact> facts, out int conflicts)
    {
        conflicts = 0;
        static DateTimeOffset? At(Fact f) => DateTimeOffset.TryParse(f.Fields.GetValueOrDefault("timestamp_utc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;
        static bool Wa(Fact f) => f.SubArtifact is PhoneFacts.CallLog or PhoneFacts.WhatsAppCalls && f.Fields.GetValueOrDefault("app") == "WhatsApp";
        static string? Class(string? direction) => direction switch { "outgoing" => "out", "incoming" or "missed" => "in", _ => null };
        // a withheld or absent system counterpart cannot disagree; a group call's participants are searched instead of one number
        static bool CounterpartAgrees(IReadOnlyDictionary<string, string?> wa, IReadOnlyDictionary<string, string?> sys)
        {
            var sc = Tail(sys.GetValueOrDefault("counterpart"));
            if (sc.Length == 0)
                return true;
            if (wa.GetValueOrDefault("group_call") == "true")
                return (wa.GetValueOrDefault("participants") ?? "").Split(';').Any(p => Tail(p) == sc);
            var wc = Tail(wa.GetValueOrDefault("counterpart"));
            return wc.Length == 0 || wc == sc;
        }
        var system = new List<(int Index, DateTimeOffset At)>();
        for (var i = 0; i < facts.Count; i++)
            if (Wa(facts[i]) && facts[i].Fields.GetValueOrDefault("record_id") is not null and var rid0 && !rid0.StartsWith("wa:", StringComparison.Ordinal) && At(facts[i]) is { } t)
                system.Add((i, t));
        if (system.Count == 0)
            return 0;
        system.Sort((x, y) => x.At.CompareTo(y.At));
        var taken = new HashSet<int>();
        var drop = new HashSet<int>();
        for (var i = 0; i < facts.Count; i++)
        {
            if (!Wa(facts[i]) || facts[i].Fields.GetValueOrDefault("record_id") is not { } rid || !rid.StartsWith("wa:", StringComparison.Ordinal) || At(facts[i]) is not { } t)
                continue;
            var dur = facts[i].Fields.GetValueOrDefault("duration_seconds");
            var lo = 0;
            for (int hi = system.Count; lo < hi;)
            {
                var mid = (lo + hi) / 2;
                if (system[mid].At < t.AddSeconds(-2)) lo = mid + 1; else hi = mid;
            }
            int best = -1;
            var bestGap = TimeSpan.MaxValue;
            var rejected = false;
            var waFields = facts[i].Fields;
            for (var k = lo; k < system.Count && system[k].At <= t.AddSeconds(2); k++)
            {
                var sf = facts[system[k].Index].Fields;
                if (taken.Contains(system[k].Index) || sf.GetValueOrDefault("duration_seconds") != dur)
                    continue;
                // an unknown WhatsApp direction (no aggregate row) cannot disagree
                if ((Class(waFields.GetValueOrDefault("direction")) is { } wc && wc != Class(sf.GetValueOrDefault("direction"))) || !CounterpartAgrees(waFields, sf))
                {
                    rejected = true;
                    continue;
                }
                var gap = (system[k].At - t).Duration();
                if (gap < bestGap) { best = system[k].Index; bestGap = gap; }
            }
            if (best < 0)
            {
                conflicts += rejected ? 1 : 0;
                continue;
            }
            taken.Add(best);
            drop.Add(best);
            var sys = facts[best].Fields;
            var merged = new Dictionary<string, string?>(facts[i].Fields)
            {
                ["record_count"] = "2",
                ["sources"] = "WhatsApp call history (CallHistory.sqlite); system call log (CallHistory.storedata)",
                ["system_call_record_id"] = sys.GetValueOrDefault("record_id"),
                ["system_counterpart"] = sys.GetValueOrDefault("counterpart"),
                ["system_counterpart_name"] = sys.GetValueOrDefault("counterpart_name"),
                ["system_direction"] = sys.GetValueOrDefault("direction"),
                ["system_answered"] = sys.GetValueOrDefault("answered"),
            };
            if (Class(merged.GetValueOrDefault("direction")) is null && sys.GetValueOrDefault("direction") is { } sd)
                merged["direction"] = sd;
            var groupCall = merged.GetValueOrDefault("group_call") == "true";
            if (!groupCall && !merged.ContainsKey("counterpart") && sys.GetValueOrDefault("counterpart") is { } sc && sc != "(withheld)")
                merged["counterpart"] = sc;
            if (!groupCall && !merged.ContainsKey("counterpart_name") && sys.GetValueOrDefault("counterpart_name") is { Length: > 0 } sn)
                merged["counterpart_name"] = sn;
            if (sys.GetValueOrDefault("location") is { Length: > 0 } loc)
                merged["location"] = loc;
            if (Warn(merged.GetValueOrDefault("system_counterpart"), merged.GetValueOrDefault("system_counterpart_name")) is { } sysWarn)
                merged["name_warning"] = merged.GetValueOrDefault("name_warning") is { } own ? own + " | " + sysWarn : sysWarn;
            foreach (var k in merged.Where(kv => kv.Value is null).Select(kv => kv.Key).ToList())
                merged.Remove(k);
            facts[i] = facts[i] with { Fields = merged };
        }
        if (drop.Count > 0)
        {
            var kept = facts.Where((_, i) => !drop.Contains(i)).ToList();
            facts.Clear();
            facts.AddRange(kept);
        }
        return drop.Count;
    }
}
