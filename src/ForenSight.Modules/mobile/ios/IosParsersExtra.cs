using System.Globalization;
using System.Text;
using System.IO.Compression;
using ForenSight.Core;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

// RFU d3/d4 parsers: Accounts3.sqlite, interactionC.db, NoteStore.sqlite (Gateway #27 section 6 amendment).
internal static partial class IosParsers
{
    private static string Quote(string name) => "\"" + name.Replace("\"", "\"\"") + "\"";

    /// <summary>The first candidate column the table has, as alias.column; NULL when none (a drifted schema degrades the field, never the read).</summary>
    private static string Pick(HashSet<string> cols, string alias, params string[] candidates) =>
        candidates.FirstOrDefault(cols.Contains) is { } c ? alias + "." + c : "NULL";

    // ---- Accounts: HomeDomain Library/Accounts/Accounts3.sqlite -------------------------------------

    private static string AccountStatus(long? active, long? authenticated, long? visible) =>
        (active == 0 ? "signed out" : authenticated == 0 ? "needs re-authentication" : "signed in") + (visible == 0 ? "; hidden in Settings" : "");

    /// <summary>One row per account with a username. Child service bindings (CalDAV, CardDAV, CloudKit, Find My...) that carry no username of their
    /// own, or repeat their parent's, fold into the parent's <c>services</c>; a child with its own username (an iMessage or FaceTime registration) is its own row.</summary>
    public static (List<Fact> Rows, string? Removed) AccountsDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZACCOUNT", "ZACCOUNTTYPE");
        var a = Columns(conn, "ZACCOUNT");
        string A(string c) => a.Contains(c) ? "a." + c : "NULL";
        var typeDesc = Pick(Columns(conn, "ZACCOUNTTYPE"), "t", "ZACCOUNTTYPEDESCRIPTION");
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT a.Z_PK, {A("ZPARENTACCOUNT")}, {A("ZUSERNAME")}, t.ZIDENTIFIER, {typeDesc}, {A("ZOWNINGBUNDLEID")}, {A("ZDATE")},
                   {A("ZACTIVE")}, {A("ZAUTHENTICATED")}, {A("ZVISIBLE")}
            FROM ZACCOUNT a LEFT JOIN ZACCOUNTTYPE t ON t.Z_PK = a.ZACCOUNTTYPE ORDER BY a.Z_PK
            """;
        var rows = new List<(long Id, long? Parent, string? User, string? Type, string? Service, string? Owner, double? Date, string Status)>();
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                rows.Add((r.GetInt64(0), Long(r, 1), Str(r, 2), Str(r, 3), Str(r, 4), Str(r, 5), Double(r, 6), AccountStatus(Long(r, 7), Long(r, 8), Long(r, 9))));
        var users = rows.ToDictionary(x => x.Id, x => x.User);
        // No username is a placeholder; a child repeating its parent's (or naming none) is a service binding of that sign-in.
        bool Binding(long? parent, string? user) => parent is { } p && (string.IsNullOrWhiteSpace(user) || user == users.GetValueOrDefault(p));
        var real = rows.Where(x => !string.IsNullOrWhiteSpace(x.User) && !Binding(x.Parent, x.User)).ToList();
        var services = rows.Where(x => Binding(x.Parent, x.User)).GroupBy(x => x.Parent!.Value).ToDictionary(g => g.Key, g => PhoneFacts.Join(g.Select(x => x.Service)));
        var kept = real.Select(x => Make(moduleId, PhoneFacts.Accounts, new()
        {
            ["account_name"] = x.User,
            ["account_type"] = x.Type,
            ["application"] = x.Service ?? x.Type,
            ["owning_app"] = x.Owner,
            ["created_utc"] = PhoneFacts.FromAppleTime(x.Date),
            ["status"] = x.Status,
            ["services"] = services.GetValueOrDefault(x.Id),
        })).ToList();
        return (kept, $"{rows.Count - kept.Count} of {rows.Count:N0} account row{(rows.Count == 1 ? "" : "s")} removed: placeholders with no username, and service bindings that repeat their parent sign-in");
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

    private sealed class Interaction
    {
        public string? Ident, Name, Group;
        public double First, Last;
        public int Count;
        public List<double> Starts = new();
    }

    /// <summary>The system keeps one row per message, call or share it sees. One row here per (app, kind, direction, person or group) with first/last
    /// time, every event time and a count (§2c: a conversation is not 40,000 rows). A group message is counted once, under the group, not once per member.</summary>
    public static (List<Fact> Rows, string? Removed) InteractionsDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZINTERACTIONS", "ZCONTACTS");
        // The recipient join table's number follows Core Data's entity order, so it is found by name and its two keys by suffix.
        string? join = null;
        using (var find = conn.CreateCommand())
        {
            find.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'Z_%INTERACTIONRECIPIENT' ORDER BY name";
            join = find.ExecuteScalar() as string;
        }
        if (join is null)
            throw new InvalidDataException("no interaction-recipient join table");
        var jcols = Columns(conn, join);
        var interactionKey = jcols.FirstOrDefault(c => c.EndsWith("INTERACTIONRECIPIENT", StringComparison.OrdinalIgnoreCase));
        var contactKey = jcols.FirstOrDefault(c => c != interactionKey);
        if (interactionKey is null || contactKey is null)
            throw new InvalidDataException("the interaction-recipient join table has no recognisable keys");
        var cols = Columns(conn, "ZINTERACTIONS");
        string I(string c) => cols.Contains(c) ? "i." + c : "NULL";
        var displayName = Pick(Columns(conn, "ZCONTACTS"), "c", "ZDISPLAYNAME");
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT i.Z_PK, {I("ZBUNDLEID")}, {I("ZMECHANISM")}, {I("ZDIRECTION")}, {I("ZGROUPNAME")}, {I("ZSTARTDATE")}, {I("ZENDDATE")}, c.ZIDENTIFIER, {displayName}
            FROM ZINTERACTIONS i
            LEFT JOIN {Quote(join)} r ON r.{Quote(interactionKey)} = i.Z_PK AND {I("ZDIRECTION")} <> 0
            LEFT JOIN ZCONTACTS c ON c.Z_PK = CASE WHEN {I("ZDIRECTION")} = 0 THEN {I("ZSENDER")} ELSE r.{Quote(contactKey)} END
            ORDER BY i.Z_PK
            """;
        var groups = new Dictionary<(string Bundle, long? Mechanism, long? Direction, string Who), Interaction>();
        var seen = new HashSet<long>();
        var kept = new HashSet<long>();
        long lastId = -1;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var id = r.GetInt64(0);
            var group = Str(r, 4) is { Length: > 0 } g ? g : null;
            if (group is not null && id == lastId)
                continue; // a group message fans out to every member; it is one act
            lastId = id;
            seen.Add(id);
            // An outgoing group message names no single person; an incoming one has its one sender, kept beside the conversation name.
            var (ident, name) = group is not null && Long(r, 3) != 0 ? (null, null) : (Str(r, 7), Str(r, 8));
            if (group is null && string.IsNullOrWhiteSpace(ident) && string.IsNullOrWhiteSpace(name))
                continue; // no sender or recipient to name: nothing to say about who (dropped once per interaction, below)
            kept.Add(id);
            var start = Double(r, 5) ?? 0;
            var end = Math.Max(start, Double(r, 6) ?? 0);
            var key = (Str(r, 1) ?? "", Long(r, 2), Long(r, 3), (group ?? "") + "\u0001" + (ident ?? name ?? ""));
            if (!groups.TryGetValue(key, out var v))
                groups[key] = v = new Interaction { Ident = ident, Group = group };
            v.Name ??= name;
            v.First = v.First <= 0 || (start > 0 && start < v.First) ? start : v.First; // a zero start never pins the first time
            v.Last = Math.Max(v.Last, end);
            v.Count++;
            if (start > 0)
                v.Starts.Add(start);
        }
        var removed = $"{seen.Count - kept.Count:N0} of {seen.Count:N0} interaction{(seen.Count == 1 ? "" : "s")} removed: no sender or recipient recorded; {kept.Count:N0} merged into one row per app, kind, direction and person or group";
        return (groups.OrderByDescending(x => x.Value.Last).Select(x => Make(moduleId, PhoneFacts.Interactions, new()
        {
            ["app"] = InteractionApp(x.Key.Bundle),
            ["bundle_id"] = x.Key.Bundle,
            ["kind"] = x.Key.Mechanism switch { 4 => "message", 16 => "call", var m => $"other (mechanism {m?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})" },
            ["direction"] = x.Key.Direction switch { 0 => "incoming", 1 => "outgoing", _ => "other" },
            ["counterpart"] = x.Value.Ident,
            ["counterpart_name"] = x.Value.Name,
            ["chat_name"] = x.Value.Group,
            ["first_utc"] = PhoneFacts.FromAppleTime(x.Value.First),
            ["last_utc"] = PhoneFacts.FromAppleTime(x.Value.Last),
            ["times_utc"] = PhoneFacts.Join(x.Value.Starts.Order().Select(t => PhoneFacts.FromAppleTime(t))),
            ["record_count"] = x.Value.Count.ToString(CultureInfo.InvariantCulture),
        })).ToList(), removed);
    }

    // ---- Notes: AppDomainGroup-group.com.apple.notes NoteStore.sqlite -------------------------------

    private const int NoteBodyCap = 4 * 1024 * 1024;

    public static (List<Fact> Rows, string? Removed) NotesDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZICCLOUDSYNCINGOBJECT", "ZICNOTEDATA", "Z_PRIMARYKEY");
        // Entity numbers shift between iOS versions, so the note entity is looked up by name; no ICNote entity is a failed read, not an empty one.
        long noteEntity;
        using (var ent = conn.CreateCommand())
        {
            ent.CommandText = "SELECT Z_ENT FROM Z_PRIMARYKEY WHERE Z_NAME = 'ICNote'";
            noteEntity = ent.ExecuteScalar() is long e ? e : throw new InvalidDataException("no ICNote entity in Z_PRIMARYKEY");
        }
        var cols = Columns(conn, "ZICCLOUDSYNCINGOBJECT");
        string N(params string[] c) => Pick(cols, "n", c);
        var modified = N("ZMODIFICATIONDATE1", "ZMODIFICATIONDATE");
        using var cmd = conn.CreateCommand();
        // Column suffixes follow the entity hierarchy and shift too; the first candidate that exists is read.
        cmd.CommandText = $"""
            SELECT n.Z_PK, {N("ZTITLE1", "ZTITLE")}, {N("ZCREATIONDATE3", "ZCREATIONDATE1", "ZCREATIONDATE")}, {modified}, {N("ZISPASSWORDPROTECTED")}, {N("ZMARKEDFORDELETION")},
                   {Pick(cols, "f", "ZTITLE2")}, {Pick(cols, "f", "ZFOLDERTYPE")}, {Pick(cols, "ac", "ZNAME")},
                   CASE WHEN length(nd.ZDATA) > $cap THEN NULL ELSE nd.ZDATA END, length(nd.ZDATA)
            FROM ZICCLOUDSYNCINGOBJECT n
            LEFT JOIN ZICCLOUDSYNCINGOBJECT f ON f.Z_PK = {N("ZFOLDER")}
            LEFT JOIN ZICCLOUDSYNCINGOBJECT ac ON ac.Z_PK = {N("ZACCOUNT7", "ZACCOUNT8", "ZACCOUNT6", "ZACCOUNT5", "ZACCOUNT4", "ZACCOUNT3", "ZACCOUNT2", "ZACCOUNT")}
            LEFT JOIN ZICNOTEDATA nd ON nd.ZNOTE = n.Z_PK
            WHERE n.Z_ENT = $ent
            ORDER BY {modified} DESC
            """;
        cmd.Parameters.AddWithValue("$ent", noteEntity);
        cmd.Parameters.AddWithValue("$cap", NoteBodyCap);
        var facts = new List<Fact>();
        long stubs = 0, oversized = 0;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var title = Str(r, 1);
            var data = r.IsDBNull(9) ? null : r.GetValue(9) as byte[];
            var tooBig = data is null && Long(r, 10) > NoteBodyCap;
            if (string.IsNullOrWhiteSpace(title) && Double(r, 2) is null && data is null && !tooBig)
            {
                stubs++; // an empty shell record: no title, date or text
                continue;
            }
            oversized += tooBig ? 1 : 0;
            var locked = Long(r, 4) == 1;
            var body = locked ? null : NoteBody(data);
            facts.Add(Make(moduleId, PhoneFacts.Notes, new()
            {
                ["title"] = title,
                ["body"] = body?.Replace("￼", ""),
                ["attachment_count"] = body is not null && body.Count(c => c == '￼') is > 0 and var k ? k.ToString(CultureInfo.InvariantCulture) : null,
                ["folder"] = Str(r, 6),
                ["account"] = Str(r, 8),
                ["created_utc"] = PhoneFacts.FromAppleTime(Double(r, 2)),
                ["modified_utc"] = PhoneFacts.FromAppleTime(Double(r, 3)),
                ["locked"] = PhoneFacts.Bool(locked),
                ["deleted"] = PhoneFacts.Bool(Long(r, 5) == 1 || Long(r, 7) == 1), // marked for deletion, or in the Recently Deleted folder
                ["record_id"] = r.GetInt64(0).ToString(CultureInfo.InvariantCulture),
            }));
        }
        var notes = new[] { stubs > 0 ? $"{stubs} empty note record{(stubs == 1 ? "" : "s")} removed: no title, date or text" : null, oversized > 0 ? $"{oversized} note{(oversized == 1 ? "" : "s")} listed without text: compressed text over {NoteBodyCap / 1024 / 1024} MiB" : null };
        return (facts, PhoneFacts.Join(notes));
    }

    /// <summary>The note text: ZDATA is gzip over a protobuf whose field 2 (document) holds field 3 (note) holding field 2 (the text).
    /// Null for anything else (encrypted, truncated, oversized): the row still lists the note.</summary>
    internal static string? NoteBody(byte[]? gz)
    {
        if (gz is not { Length: > 2 } || gz[0] != 0x1f || gz[1] != 0x8b)
            return null;
        byte[] raw;
        try
        {
            using var z = new GZipStream(new MemoryStream(gz), CompressionMode.Decompress);
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            int n;
            while ((n = z.Read(buf, 0, buf.Length)) > 0)
            {
                ms.Write(buf, 0, n);
                if (ms.Length > NoteBodyCap)
                    return null; // a crafted note must not inflate without bound
            }
            raw = ms.ToArray();
        }
        catch (InvalidDataException) { return null; }
        return ProtoField(raw, 2) is { } doc && ProtoField(doc, 3) is { } note && ProtoField(note, 2) is { } text ? Encoding.UTF8.GetString(text) : null;
    }

    /// <summary>The first length-delimited field numbered <paramref name="want"/> in a protobuf message; null on anything malformed.</summary>
    private static byte[]? ProtoField(byte[] msg, int want)
    {
        var p = 0;
        bool Varint(out ulong v)
        {
            v = 0;
            for (var shift = 0; p < msg.Length && shift < 64; shift += 7)
            {
                var b = msg[p++];
                v |= (ulong)(b & 0x7f) << shift;
                if (b < 0x80)
                    return true;
            }
            return false;
        }
        while (p < msg.Length)
        {
            if (!Varint(out var tag))
                return null;
            switch (tag & 7)
            {
                case 0: if (!Varint(out _)) return null; break;
                case 1: p += 8; break;
                case 5: p += 4; break;
                case 2:
                    if (!Varint(out var len) || len > (ulong)(msg.Length - p))
                        return null;
                    if ((int)(tag >> 3) == want)
                        return msg[p..(p + (int)len)];
                    p += (int)len;
                    break;
                default: return null;
            }
        }
        return null;
    }

    // ---- Photos: CameraRollDomain Media/PhotoData/Photos.sqlite -------------------------------------

    // Only the subtypes confirmed on a real iPhone are named (2 by its video complement, 10 by Photos' own screenshot flag, 101 by its high-frame-rate state, 103 by "Screen Recording" file names); the rest stay numbers.
    private static string? PhotoType(long? subtype, bool detectedScreenshot) => subtype switch
    {
        null or 0 => detectedScreenshot ? "Screenshot (detected by Photos)" : null,
        2 => "Live Photo", 10 => "Screenshot", 101 => "Slo-mo video", 103 => "Screen recording",
        var n => $"other (subtype {n})",
    };

    /// <summary>Photos stores times as Core Data seconds, and a few assets carry a bogus pre-2001 value (a 1980 image date); a negative value after 1900 is a date, not a sentinel.</summary>
    private static string? PhotoTime(double? v) =>
        v is < 0 and > -3.1e9 ? PhoneFacts.Utc(PhoneFacts.AppleEpoch.AddSeconds(v.Value)) : PhoneFacts.FromAppleTime(v);

    /// <summary>Plain-language origin, set only when the asset is NOT simply this phone's own library item: shared-library and shared-album items, another iCloud user's, or a saved type not seen on a real phone (3 is this device's library).</summary>
    private static string? PhotoOrigin(long? savedType, bool inLibraryScope, bool inShare, long? isMyAsset) =>
        inLibraryScope ? "Shared library (may be another participant's)" : inShare ? "Shared album" : isMyAsset == 0 ? "Added by another iCloud user"
        : savedType is { } t and not 3 ? $"Other source (saved type {t})" : null;

    private static bool IsHidden(char c) => CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.Control;

    /// <summary>Shows hidden direction/format characters (U+202E and the like) and control characters (NUL, CR/LF, ESC) as visible tags; the evidentiary value itself is never altered. Null when there are none.</summary>
    internal static string? HiddenCharWarning(params string?[] values)
    {
        var shown = values.Where(v => v is not null && v.Any(IsHidden))
            .Select(v => string.Concat(v!.Select(c => IsHidden(c) ? $"<U+{(int)c:X4}>" : c.ToString()))).ToList();
        return shown.Count == 0 ? null : "Name contains hidden direction/format characters: " + string.Join("; ", shown);
    }

    /// <summary>A latitude/longitude pair, or null for Photos' "no location" sentinel (-180), an out-of-range value or the 0,0 default.</summary>
    internal static (string? Lat, string? Lon) PhotoCoordinates(double? lat, double? lon) =>
        lat is not { } la || lon is not { } lo || la is < -90 or > 90 || lo is < -180 or > 180 || (la == 0 && lo == 0) || double.IsNaN(la) || double.IsNaN(lo)
            ? (null, null) : (la.ToString("0.######", CultureInfo.InvariantCulture), lo.ToString("0.######", CultureInfo.InvariantCulture));

    /// <summary>One row per camera-roll asset (photo or video), metadata only: no media bytes are opened. Assets are not removed (on the real backup all 4,980 were the library's own);
    /// shared and other-user assets would be labelled by <c>origin</c>, and Recently Deleted ones are kept and flagged.</summary>
    public static (List<Fact> Rows, string? Removed) PhotosDb(string moduleId, string db)
    {
        using var conn = IosBackup.OpenReadOnly(db);
        RequireTables(conn, "ZASSET");
        var a = Columns(conn, "ZASSET");
        var hasAttrs = Tables(conn).Contains("ZADDITIONALASSETATTRIBUTES");
        var x = hasAttrs ? Columns(conn, "ZADDITIONALASSETATTRIBUTES") : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!x.Contains("ZASSET"))
            x.Clear(); // without the join column the attributes cannot be matched: those fields degrade to empty, the read does not fail
        string A(params string[] c) => Pick(a, "a", c);
        string X(params string[] c) => Pick(x, "x", c);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT a.Z_PK, {A("ZFILENAME")}, {X("ZORIGINALFILENAME")}, {A("ZDIRECTORY")}, {A("ZKIND")}, {A("ZKINDSUBTYPE")}, {A("ZISDETECTEDSCREENSHOT")},
                   {A("ZDATECREATED")}, {A("ZADDEDDATE")}, {A("ZLATITUDE")}, {A("ZLONGITUDE")},
                   {A("ZHIDDEN")}, {A("ZFAVORITE")}, {A("ZTRASHEDSTATE")}, {A("ZTRASHEDDATE")}, {X("ZIMPORTEDBYDISPLAYNAME")}, {X("ZIMPORTEDBYBUNDLEIDENTIFIER")},
                   {A("ZSAVEDASSETTYPE")}, {A("ZLIBRARYSCOPE")}, {A("ZMOMENTSHARE")}, {A("ZCOLLECTIONSHARE")}, {A("ZCLOUDISMYASSET")}
            FROM ZASSET a {(x.Count > 0 ? "LEFT JOIN ZADDITIONALASSETATTRIBUTES x ON x.ZASSET = a.Z_PK" : "")}
            ORDER BY {A("ZDATECREATED")} DESC
            """;
        var facts = new List<Fact>();
        long noLocation = 0, defaultLocation = 0, notOwn = 0;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var (lat, lon) = PhotoCoordinates(Double(r, 9), Double(r, 10));
            if (lat is null)
            {
                noLocation++;
                defaultLocation += Double(r, 9) == 0 && Double(r, 10) == 0 ? 1 : 0;
            }
            var name = Str(r, 1);
            var original = Str(r, 2);
            var label = StripFormatChars(Str(r, 15));
            var bundle = Str(r, 16);
            var savedBy = string.IsNullOrEmpty(label) ? bundle : string.IsNullOrEmpty(bundle) || label == bundle ? label : $"{label} ({bundle})";
            var taken = PhotoTime(Double(r, 7));
            var added = PhotoTime(Double(r, 8));
            // trashed state is the flag; a leftover trashed date alone (state 0) means it was restored
            var deleted = a.Contains("ZTRASHEDSTATE") ? Long(r, 13) is > 0 : Double(r, 14) is > 0;
            var origin = PhotoOrigin(Long(r, 17), !r.IsDBNull(18), !r.IsDBNull(19) || !r.IsDBNull(20), Long(r, 21));
            notOwn += origin is null ? 0 : 1;
            facts.Add(Make(moduleId, PhoneFacts.Photos, new()
            {
                ["file_name"] = name,
                ["original_file_name"] = string.Equals(original, name, StringComparison.Ordinal) ? null : original,
                ["folder"] = Str(r, 3),
                ["kind"] = Long(r, 4) switch { 0 => "Photo", 1 => "Video", null => null, var k => $"other (kind {k})" },
                ["type"] = PhotoType(Long(r, 5), Long(r, 6) == 1),
                // the person's act time: the capture time for a Camera shot, else when it reached the library (a saved or received image keeps its original capture time)
                ["timestamp_utc"] = bundle == "com.apple.camera" ? taken ?? added : added ?? taken,
                ["taken_utc"] = taken,
                ["added_utc"] = added,
                ["gps_latitude"] = lat,
                ["gps_longitude"] = lon,
                ["origin"] = origin,
                ["hidden"] = Long(r, 11) == 1 ? "true" : null,
                ["favorite"] = Long(r, 12) == 1 ? "true" : null,
                ["deleted"] = deleted ? "true" : null,
                ["deleted_utc"] = deleted ? PhotoTime(Double(r, 14)) : null,
                ["saved_by"] = savedBy,
                ["name_warning"] = HiddenCharWarning(name, original, Str(r, 3), bundle),
                ["record_id"] = r.GetInt64(0).ToString(CultureInfo.InvariantCulture),
            }));
        }
        var notes = new[]
        {
            noLocation > 0 ? $"{noLocation} of {facts.Count} asset{(facts.Count == 1 ? "" : "s")} have no location (Photos' -180 marker or empty{(defaultLocation > 0 ? $"; {defaultLocation} stored as 0,0, treated as none" : "")})" : null,
            notOwn > 0 ? $"{notOwn} asset{(notOwn == 1 ? "" : "s")} are shared or from another source (see Origin)" : null,
        };
        return (facts, PhoneFacts.Join(notes));
    }
}
