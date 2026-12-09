using System.Globalization;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>One backup database ForenSight reads: where it lives, which sub-artifact it feeds, the tables and columns the
/// parser reads (a missing table means no parse, a missing column is disclosed), and the parser itself. A table name
/// ending in '?' is optional: absent is fine, present with a missing column is disclosed.</summary>
internal sealed record IosParser(string AppId, string Domain, string Path, string SubArtifact, string Name, string VerifiedOn,
    IReadOnlyDictionary<string, string[]> Schema, Func<string, string, Lazy<IosParsers.WaIdentity>, CancellationToken, (List<Fact> Rows, string? Removed)> Parse);

/// <summary>What a database lacks against a parser's schema: absent tables (nothing is parsed) and absent columns
/// ("table.column"; parsed, the field is empty). Columns the database has beyond the schema are ignored.</summary>
internal sealed record SchemaGap(IReadOnlyList<string> MissingTables, IReadOnlyList<string> MissingColumns)
{
    public bool None => MissingTables.Count == 0 && MissingColumns.Count == 0;

    /// <param name="parsed">Whether the database was read despite the gap: a missing column then only empties its field; otherwise the read failed.</param>
    public string Describe(bool parsed, string verifiedOn) => "Schema not recognised: " + string.Join("; ", new[]
    {
        MissingTables.Count > 0 ? "table(s) missing: " + string.Join(", ", MissingTables) + " (not parsed)" : null,
        MissingColumns.Count > 0 ? "column(s) missing: " + string.Join(", ", MissingColumns) + (parsed ? " (those fields are empty)" : " (the read failed)") : null,
    }.Where(x => x is not null)) + $". This iOS version's layout differs from the one this parser was verified on ({verifiedOn})";
}

/// <summary>
/// iPhone backup databases → facts in the shared vocabulary (docs/manual/12-data-formats.md). Table and
/// column names follow Apple's schemas as documented by iLEAPP (MIT; consulted, not copied). Each parser
/// opens a decrypted SCRATCH copy read-only and tolerates a missing optional column (schemas drift across iOS
/// versions) by degrading that field to null; a missing key column or table fails only that artifact, and the line says so.
/// </summary>
internal static partial class IosParsers
{
    public const string Source = "encrypted backup";

    private const string Verified = "iPhone 15 Pro, iOS 26.3.1 (2026-10-29)";

    // TCC.db and Calendar.sqlitedb were checked later, against a saved real backup of the same iPhone only (not the live phone).
    private const string VerifiedBackup = "iPhone 15 Pro, iOS 26.3.1, a saved backup (2026-12-09)";

    // Tables and columns each parser reads.
    public static readonly IReadOnlyList<IosParser> Registry = new IosParser[]
    {
        new("com.apple.MobileSMS", "HomeDomain", "Library/SMS/sms.db", PhoneFacts.Messages, "Messages (sms.db)", Verified, Schema(
            ("message", "ROWID text attributedBody date date_read is_from_me service is_read handle_id"),
            ("handle", "ROWID id"), ("chat_message_join", "chat_id message_id"), ("chat", "ROWID chat_identifier display_name"),
            ("attachment?", "ROWID transfer_name filename"), ("message_attachment_join?", "message_id attachment_id")), (m, p, _, _) => (Messages(m, p), null)),
        new("com.apple.mobilephone", "HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", PhoneFacts.CallLog, "Call Log (CallHistory.storedata)", Verified, Schema(
            ("ZCALLRECORD", "Z_PK ZDATE ZDURATION ZORIGINATED ZANSWERED ZADDRESS ZSERVICE_PROVIDER ZNAME ZLOCATION")), (m, p, _, _) => (Calls(m, p), null)),
        new("com.apple.MobileAddressBook", "HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", PhoneFacts.Contacts, "Contacts (AddressBook.sqlitedb)", Verified, Schema(
            ("ABPerson", "ROWID First Middle Last Organization Nickname"), ("ABMultiValue", "record_id property value")), (m, p, _, _) => (Contacts(m, p), null)),
        new("com.apple.mobilesafari", "HomeDomain", "Library/Safari/History.db", PhoneFacts.BrowsingHistory, "Browsing History (Safari History.db)", Verified, Schema(
            ("history_visits", "history_item visit_time title"), ("history_items", "id url")), (m, p, _, _) => (SafariHistory(m, p), null)),
        new("com.apple.accountsd", "HomeDomain", "Library/Accounts/Accounts3.sqlite", PhoneFacts.Accounts, "Accounts (Accounts3.sqlite)", Verified, Schema(
            ("ZACCOUNT", "Z_PK ZACCOUNTTYPE ZPARENTACCOUNT ZUSERNAME ZOWNINGBUNDLEID ZDATE ZACTIVE ZAUTHENTICATED ZVISIBLE"), ("ZACCOUNTTYPE", "Z_PK ZIDENTIFIER ZACCOUNTTYPEDESCRIPTION")), (m, p, _, _) => AccountsDb(m, p)),
        new("com.apple.coreduet", "HomeDomain", "Library/CoreDuet/People/interactionC.db", PhoneFacts.Interactions, "Contact Interactions (interactionC.db)", Verified, Schema(
            ("ZINTERACTIONS", "Z_PK ZBUNDLEID ZMECHANISM ZDIRECTION ZSENDER ZGROUPNAME ZSTARTDATE ZENDDATE"), ("ZCONTACTS", "Z_PK ZIDENTIFIER ZDISPLAYNAME"),
            ("Z_2INTERACTIONRECIPIENT?", "Z_2RECIPIENTS Z_3INTERACTIONRECIPIENT")), (m, p, _, _) => InteractionsDb(m, p)),
        new("com.apple.mobilenotes", "AppDomainGroup-group.com.apple.notes", "NoteStore.sqlite", PhoneFacts.Notes, "Notes (NoteStore.sqlite)", Verified, Schema(
            ("ZICCLOUDSYNCINGOBJECT", "Z_PK Z_ENT ZTITLE1 ZTITLE2 ZNAME ZFOLDER ZFOLDERTYPE ZACCOUNT7 ZCREATIONDATE3 ZMODIFICATIONDATE1 ZISPASSWORDPROTECTED ZMARKEDFORDELETION"),
            ("ZICNOTEDATA", "ZNOTE ZDATA"), ("Z_PRIMARYKEY", "Z_ENT Z_NAME")), (m, p, _, _) => NotesDb(m, p)),
        // The attributes table only adds the original name and the saving app; a drifted one degrades those fields.
        new("com.apple.mobileslideshow", "CameraRollDomain", "Media/PhotoData/Photos.sqlite", PhoneFacts.Photos, "Photos (Photos.sqlite)", Verified, Schema(
            ("ZASSET", "Z_PK ZFILENAME ZDIRECTORY ZKIND ZKINDSUBTYPE ZDATECREATED ZADDEDDATE ZLATITUDE ZLONGITUDE ZHIDDEN ZFAVORITE ZTRASHEDSTATE ZTRASHEDDATE ZISDETECTEDSCREENSHOT ZSAVEDASSETTYPE ZLIBRARYSCOPE ZMOMENTSHARE ZCOLLECTIONSHARE ZCLOUDISMYASSET"),
            ("ZADDITIONALASSETATTRIBUTES?", "ZASSET ZORIGINALFILENAME ZIMPORTEDBYDISPLAYNAME ZIMPORTEDBYBUNDLEIDENTIFIER")), (m, p, _, _) => PhotosDb(m, p)),
        new("com.apple.tccd", "HomeDomain", "Library/TCC/TCC.db", IosParsers.AppPermissionsSub, "App Permissions (TCC.db)", VerifiedBackup, Schema(
            ("access", "service client")), (m, p, _, _) => AppPermissions(m, p)),
        new("com.apple.mobilecal", "HomeDomain", "Library/Calendar/Calendar.sqlitedb", PhoneFacts.Calendar, "Calendar (Calendar.sqlitedb)", VerifiedBackup, Schema(
            ("CalendarItem", "ROWID summary start_date end_date all_day calendar_id"), ("Calendar", "ROWID store_id title external_id"), ("Store", "ROWID name type"),
            ("Location?", "ROWID title address"), ("Participant?", "ROWID owner_id entity_type"), ("Identity?", "display_name address")), (m, p, _, _) => CalendarDb(m, p)),
        // WhatsApp's shared container: the chat and call databases; the parsers also read ContactsV2.sqlite and LID.sqlite (via WaIdentity) to turn privacy ids back into numbers and names.
        new("net.whatsapp.WhatsApp", IosParsers.WhatsAppDomain, "ChatStorage.sqlite", PhoneFacts.WhatsAppMessages, "WhatsApp Messages (ChatStorage.sqlite)", Verified, Schema(
            ("ZWAMESSAGE", "Z_PK ZMESSAGETYPE ZTEXT ZMESSAGEDATE ZSENTDATE ZISFROMME ZSTARRED ZCHATSESSION ZGROUPMEMBER ZMEDIAITEM"),
            ("ZWACHATSESSION", "Z_PK ZCONTACTJID ZPARTNERNAME ZSESSIONTYPE ZHIDDEN ZARCHIVED"), ("ZWAGROUPMEMBER?", "Z_PK ZMEMBERJID ZCONTACTNAME"),
            ("ZWAMEDIAITEM?", "Z_PK ZMEDIALOCALPATH ZFILESIZE ZMOVIEDURATION ZLATITUDE ZLONGITUDE ZTITLE ZVCARDNAME ZVCARDSTRING"), ("ZWAPROFILEPUSHNAME?", "ZJID ZPUSHNAME")),
            (m, p, wa, ct) => WhatsAppChats(m, p, wa.Value, ct)),
        new("net.whatsapp.WhatsApp", IosParsers.WhatsAppDomain, "CallHistory.sqlite", PhoneFacts.WhatsAppCalls, "WhatsApp Calls (CallHistory.sqlite)", Verified, Schema(
            ("ZWACDCALLEVENT", "Z_PK ZDATE ZDURATION ZGROUPJIDSTRING"), ("ZWAAGGREGATECALLEVENT?", "Z_PK ZINCOMING ZMISSED ZVIDEO"), ("ZWACDCALLEVENTPARTICIPANT?", "Z_PK ZJIDSTRING")),
            (m, p, wa, ct) => WhatsAppCalls(m, p, wa.Value, ct)),
    };

    private static IReadOnlyDictionary<string, string[]> Schema(params (string Table, string Columns)[] tables) =>
        tables.ToDictionary(t => t.Table, t => t.Columns.Split(' '), StringComparer.OrdinalIgnoreCase);

    // ---- Messages: HomeDomain Library/SMS/sms.db ---------------------------------------------------

    public static List<Fact> Messages(string moduleId, string smsDb)
    {
        using var conn = IosBackup.OpenReadOnly(smsDb);
        RequireTables(conn, "message", "handle", "chat_message_join", "chat");
        var cols = Columns(conn, "message");
        string Col(string c, string fallback = "NULL") => cols.Contains(c) ? "m." + c : fallback;
        var attachments = AttachmentsByMessage(conn);
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT m.ROWID, {Col("text")}, {Col("attributedBody")}, {Col("date")}, {Col("date_read")}, {Col("is_from_me", "0")},
                   {Col("service")}, {Col("is_read", "NULL")}, h.id, c.chat_identifier, c.ROWID, c.display_name
            FROM message m
            LEFT JOIN handle h ON h.ROWID = m.handle_id
            LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID
            LEFT JOIN chat c ON c.ROWID = cmj.chat_id
            ORDER BY m.ROWID
            """;
        using var r = cmd.ExecuteReader();
        long? lastId = null;
        while (r.Read())
        {
            var id = r.GetInt64(0);
            if (id == lastId)
                continue; // a message in two chats (rare) is one act
            lastId = id;
            var body = Str(r, 1) ?? AttributedBodyText(r.IsDBNull(2) ? null : r.GetValue(2) as byte[]);
            var fromMe = Long(r, 5) == 1;
            attachments.TryGetValue(id, out var atts);
            facts.Add(Make(moduleId, PhoneFacts.Messages, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromAppleTime(Double(r, 3)),
                ["direction"] = fromMe ? "outgoing" : "incoming",
                ["counterpart"] = Str(r, 8) ?? Str(r, 9),
                ["counterpart_name"] = null,
                ["chat_name"] = Str(r, 11) is { Length: > 0 } groupName ? groupName : null,
                ["body"] = body,
                ["app"] = Str(r, 6) ?? "SMS",
                ["thread_id"] = Long(r, 10)?.ToString(CultureInfo.InvariantCulture),
                ["read"] = Long(r, 7) is { } read ? PhoneFacts.Bool(read != 0) : null,
                ["read_utc"] = PhoneFacts.FromAppleTime(Double(r, 4)),
                ["attachment_count"] = atts is null ? null : atts.Count.ToString(CultureInfo.InvariantCulture),
                ["attachment_names"] = atts is null ? null : PhoneFacts.Join(atts),
                ["record_id"] = id.ToString(CultureInfo.InvariantCulture),
            }));
        }
        return facts;
    }

    private static Dictionary<long, List<string?>> AttachmentsByMessage(SqliteConnection conn)
    {
        var map = new Dictionary<long, List<string?>>();
        if (!Tables(conn).Contains("message_attachment_join") || !Tables(conn).Contains("attachment"))
            return map;
        // A drifted column loses only the attachment names (the schema gap discloses it), never the messages.
        if (!Columns(conn, "attachment").IsSupersetOf(new[] { "ROWID", "transfer_name", "filename" }) || !Columns(conn, "message_attachment_join").IsSupersetOf(new[] { "message_id", "attachment_id" }))
            return map;
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT maj.message_id, a.transfer_name, a.filename FROM message_attachment_join maj JOIN attachment a ON a.ROWID = maj.attachment_id";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var id = r.GetInt64(0);
            if (!map.TryGetValue(id, out var list))
                map[id] = list = new List<string?>();
            list.Add(Str(r, 1) ?? Path.GetFileName(Str(r, 2)));
        }
        return map;
    }

    /// <summary>iOS 16+ often leaves <c>text</c> NULL and keeps the words in <c>attributedBody</c>, an
    /// NSArchiver typedstream. The plain string follows the class name <c>NSString</c>: skip to the
    /// <c>+</c> marker, read a length (one byte, or 0x81 + two little-endian bytes, or 0x82 + four), then
    /// that many UTF-8 bytes.</summary>
    public static string? AttributedBodyText(byte[]? blob)
    {
        if (blob is null)
            return null;
        var at = blob.AsSpan().IndexOf("NSString"u8);
        if (at < 0)
            return null;
        var plus = blob.AsSpan(at).IndexOf((byte)'+');
        if (plus < 0 || plus > 16)
            return null;
        var p = at + plus + 1;
        if (p >= blob.Length)
            return null;
        long len;
        if (blob[p] == 0x81 && p + 2 < blob.Length) { len = blob[p + 1] | (blob[p + 2] << 8); p += 3; }
        else if (blob[p] == 0x82 && p + 4 < blob.Length) { len = BitConverter.ToUInt32(blob, p + 1); p += 5; }
        else { len = blob[p]; p += 1; }
        // long: a 0x82 length near 4 GiB must not wrap round and pass the bounds check (one crafted message
        // would otherwise throw and lose every Messages row).
        if (len <= 0 || p + len > blob.Length)
            return null;
        return Encoding.UTF8.GetString(blob, p, (int)len);
    }

    // ---- Call Log: HomeDomain Library/CallHistoryDB/CallHistory.storedata ---------------------------

    /// <summary>The VoIP provider as a name. iOS can prefix the developer's 10-character Team ID
    /// ("UKFA9XBX6K.net.whatsapp.WhatsApp", seen on a real iPhone 15 Pro); it is dropped before matching.</summary>
    public static string CallApp(string? provider) => (provider is { Length: > 11 } && provider[10] == '.'
            && provider[..10].All(c => char.IsAsciiDigit(c) || char.IsAsciiLetterUpper(c)) && provider[11..].Contains('.')
        ? provider[11..] : provider) switch
    {
        null or "" or "com.apple.Telephony" => "Phone",
        "com.apple.FaceTime" => "FaceTime",
        "net.whatsapp.WhatsApp" => "WhatsApp",
        "ph.telegra.Telegraph" => "Telegram",
        "org.whispersystems.signal" => "Signal",
        "com.skype.skype" => "Skype",
        "com.viber" => "Viber",
        "com.facebook.Messenger" => "Messenger",
        "com.burbn.instagram" => "Instagram",
        var other => other!,
    };

    public static List<Fact> Calls(string moduleId, string callHistory)
    {
        using var conn = IosBackup.OpenReadOnly(callHistory);
        RequireTables(conn, "ZCALLRECORD");
        var cols = Columns(conn, "ZCALLRECORD");
        string Col(string c) => cols.Contains(c) ? c : "NULL";
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT Z_PK, {Col("ZDATE")}, {Col("ZDURATION")}, {Col("ZORIGINATED")}, {Col("ZANSWERED")}, {Col("ZADDRESS")}, {Col("ZSERVICE_PROVIDER")}, {Col("ZNAME")}, {Col("ZLOCATION")} FROM ZCALLRECORD ORDER BY ZDATE";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var originated = Long(r, 3) == 1;
            var answered = Long(r, 4) == 1;
            var duration = Double(r, 2);
            // ZADDRESS is TEXT on some iOS versions and a BLOB of UTF-8 bytes on others.
            var address = r.IsDBNull(5) ? null : r.GetValue(5) switch
            {
                byte[] b => Encoding.UTF8.GetString(b).TrimEnd('\0'),
                var v => Convert.ToString(v, CultureInfo.InvariantCulture),
            };
            facts.Add(Make(moduleId, PhoneFacts.CallLog, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromAppleTime(Double(r, 1)),
                ["direction"] = originated ? "outgoing" : answered ? "incoming" : "missed",
                ["counterpart"] = string.IsNullOrWhiteSpace(address) ? "(withheld)" : address,
                ["counterpart_name"] = Str(r, 7),
                ["duration_seconds"] = duration is { } d ? ((long)Math.Round(d)).ToString(CultureInfo.InvariantCulture) : null,
                ["answered"] = PhoneFacts.Bool(answered || (originated && duration > 0)),
                ["app"] = CallApp(Str(r, 6)),
                ["location"] = Str(r, 8),
                ["record_id"] = r.GetInt64(0).ToString(CultureInfo.InvariantCulture),
            }));
        }
        return facts;
    }

    // ---- Contacts: HomeDomain Library/AddressBook/AddressBook.sqlitedb ------------------------------

    public static List<Fact> Contacts(string moduleId, string addressBook)
    {
        using var conn = IosBackup.OpenReadOnly(addressBook);
        RequireTables(conn, "ABPerson", "ABMultiValue");
        var values = new Dictionary<long, (List<string?> Phones, List<string?> Emails)>();
        using (var cmd = conn.CreateCommand())
        {
            // property 3 = phone number, 4 = e-mail (kABPersonPhoneProperty / kABPersonEmailProperty).
            cmd.CommandText = "SELECT record_id, property, value FROM ABMultiValue WHERE property IN (3, 4)";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var id = r.GetInt64(0);
                if (!values.TryGetValue(id, out var v))
                    values[id] = v = (new List<string?>(), new List<string?>());
                (Long(r, 1) == 3 ? v.Phones : v.Emails).Add(Str(r, 2));
            }
        }
        var facts = new List<Fact>();
        var personCols = Columns(conn, "ABPerson");
        string PCol(string c) => personCols.Contains(c) ? c : "NULL";
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT ROWID, {PCol("First")}, {PCol("Middle")}, {PCol("Last")}, {PCol("Organization")}, {PCol("Nickname")} FROM ABPerson";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var id = r.GetInt64(0);
                values.TryGetValue(id, out var v);
                var name = string.Join(' ', new[] { Str(r, 1), Str(r, 2), Str(r, 3) }.Where(s => !string.IsNullOrWhiteSpace(s)));
                facts.Add(Make(moduleId, PhoneFacts.Contacts, new()
                {
                    ["name"] = name.Length > 0 ? name : Str(r, 5) ?? Str(r, 4),
                    ["phone_numbers"] = PhoneFacts.Join(v.Phones),
                    ["emails"] = PhoneFacts.Join(v.Emails),
                    ["organisation"] = Str(r, 4),
                    ["record_id"] = id.ToString(CultureInfo.InvariantCulture),
                }));
            }
        }
        return facts;
    }

    // ---- Browsing History: HomeDomain Library/Safari/History.db -------------------------------------

    /// <summary>One row per visit; consecutive visits to the same URL within a minute are one act (§2c), with
    /// <c>record_count</c> saying how many visits were merged.</summary>
    public static List<Fact> SafariHistory(string moduleId, string historyDb)
    {
        using var conn = IosBackup.OpenReadOnly(historyDb);
        RequireTables(conn, "history_visits", "history_items");
        using var cmd = conn.CreateCommand();
        var title = Columns(conn, "history_visits").Contains("title") ? "v.title" : "NULL";
        cmd.CommandText = $"""
            SELECT i.url, {title}, v.visit_time
            FROM history_visits v JOIN history_items i ON i.id = v.history_item
            ORDER BY v.visit_time DESC
            """;
        using var r = cmd.ExecuteReader();
        var facts = new List<Fact>();
        // One row per visit, each with its own time; the shared grouping (same as the Mac's Safari) then folds a title on a host into one row.
        while (r.Read())
            facts.Add(Make(moduleId, PhoneFacts.BrowsingHistory, new Dictionary<string, string?>
            {
                ["url"] = Str(r, 0),
                ["title"] = Str(r, 1),
                ["visit_time_utc"] = Double(r, 2) is { } t ? PhoneFacts.FromAppleTime(t) : null,
                ["visit_count"] = "1", // this row IS one visit, so the grouping's sum counts visits (the item's total would multiply)
                ["browser"] = "Safari",
            }));
        return BrowsingHistoryGrouping.Collapse(facts, moduleId, PhoneFacts.BrowsingHistory).ToList();
    }

    // ---- ideviceinstaller -l ------------------------------------------------------------------------

    /// <summary><c>ideviceinstaller -l</c> (user apps): a CSV header then <c>com.foo, "1.2", "Name"</c> lines;
    /// older builds print <c>com.foo - Name 1.2</c>.</summary>
    public static List<Fact> InstalledApps(string moduleId, string text)
    {
        var facts = new List<Fact>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("CFBundleIdentifier", StringComparison.Ordinal) || line.StartsWith("Total:", StringComparison.Ordinal))
                continue;
            string bundle;
            string? version = null, name = null;
            var comma = line.IndexOf(',');
            if (comma > 0)
            {
                bundle = line[..comma].Trim();
                var rest = SplitQuoted(line[(comma + 1)..]);
                version = rest.ElementAtOrDefault(0);
                name = rest.ElementAtOrDefault(1);
            }
            else if (line.IndexOf(" - ", StringComparison.Ordinal) is var dash and > 0)
            {
                bundle = line[..dash].Trim();
                var tail = line[(dash + 3)..].Trim();
                var space = tail.LastIndexOf(' ');
                (name, version) = space > 0 ? (tail[..space], tail[(space + 1)..]) : (tail, null);
            }
            else
                continue;
            if (!bundle.Contains('.') || bundle.Contains(' '))
                continue;
            facts.Add(Make(moduleId, PhoneFacts.InstalledApplications, new()
            {
                ["application"] = StripFormatChars(name) is { Length: > 0 } label ? label : bundle,
                ["package"] = bundle,
                ["version"] = version,
                ["installed_on"] = null, // installation_proxy does not expose it; Bound in the correlation table
                ["installer"] = "App Store or developer install",
                ["install_type"] = "user",
            }));
        }
        return facts;
    }

    /// <summary>Removes invisible format characters (U+200E in "‎WhatsApp" on a real iPhone, bidi overrides that could reorder a label).</summary>
    internal static string? StripFormatChars(string? s) =>
        s is null ? null : new string(s.Where(c => CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).Trim();

    private static List<string> SplitQuoted(string s)
    {
        var list = new List<string>();
        var sb = new StringBuilder();
        var inQuote = false;
        foreach (var c in s)
        {
            if (c == '"') { inQuote = !inQuote; continue; }
            if (c == ',' && !inQuote) { list.Add(sb.ToString().Trim()); sb.Clear(); continue; }
            sb.Append(c);
        }
        list.Add(sb.ToString().Trim());
        return list;
    }

    // ---- crash reports ------------------------------------------------------------------------------

    /// <summary>Crash/diagnostic reports copied with <c>idevicecrashreport -k</c>: one row per report file
    /// ("WhatsApp-2026-10-25-211400.ips" → process WhatsApp).</summary>
    public static List<Fact> CrashLogs(string moduleId, string folder, PhoneEvidenceManifest? evidence = null, Action<int>? onSkippedLinks = null)
    {
        var facts = new List<Fact>();
        if (!Directory.Exists(folder))
            return facts;
        var regular = PhoneFiles.Regular(folder, _ => true, recurse: true, out var skippedLinks); // regular files only: a recreated symlink is never read or hashed
        if (skippedLinks > 0) onSkippedLinks?.Invoke(skippedLinks);
        foreach (var file in regular)
        {
            var name = Path.GetFileName(file);
            var ext = Path.GetExtension(name).ToLowerInvariant();
            if (ext is not (".ips" or ".crash" or ".panic" or ".synced"))
                continue;
            var stem = Path.GetFileNameWithoutExtension(name);
            var m = System.Text.RegularExpressions.Regex.Match(stem, @"^(?<p>.+?)[-_](?<d>\d{4}-\d{2}-\d{2}-\d{6})");
            // The file name's date is the PHONE'S LOCAL time with no zone, so it is never a UTC instant. The report's own
            // header carries the zone: the .ips JSON first line ("timestamp": "2025-10-25 21:14:00.00 +0530") or a
            // "Date/Time:" line in the text body. Only those become timestamp_utc; otherwise the name's date is
            // kept as timestamp_local.
            var (when, process) = ReadCrashHeader(file);
            if (evidence is not null)
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                    var size = stream.Length;
                    evidence.Add("crash reports (idevicecrashreport)/" + Path.GetRelativePath(folder, file).Replace('\\', '/'), "crash report copied from the phone (kept as received)",
                        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant(), size, evidence.StoredAs(file), "Crash Logs");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* unreadable: no row, the fact still exists */ }
            facts.Add(Make(moduleId, PhoneFacts.CrashLogs, new()
            {
                ["process"] = process ?? (m.Success ? m.Groups["p"].Value : stem),
                ["timestamp_utc"] = when is { } w ? PhoneFacts.Utc(w) : null,
                ["timestamp_local"] = when is null && m.Success && DateTime.TryParseExact(m.Groups["d"].Value, "yyyy-MM-dd-HHmmss",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out var local) ? local.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture) : null,
                ["crash_type"] = ext switch { ".panic" => "kernel panic", ".ips" => "diagnostic report", _ => ext.TrimStart('.') },
                ["file_name"] = Path.GetRelativePath(folder, file),
            }));
        }
        return facts;
    }

    /// <summary>The crash time WITH its UTC offset, and the process name, from a report's own header. Reads at most
    /// the first 64 KiB: a report is evidence from the phone and is never trusted to be small.</summary>
    internal static (DateTimeOffset? When, string? Process) ReadCrashHeader(string file)
    {
        string head;
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
            var buf = new byte[(int)Math.Min(fs.Length, 64 * 1024)];
            fs.ReadExactly(buf);
            head = Encoding.UTF8.GetString(buf);
        }
        catch (IOException) { return (null, null); }
        catch (UnauthorizedAccessException) { return (null, null); }

        string? process = null;
        var firstLine = head.Split('\n', 2)[0].Trim();
        if (firstLine.StartsWith('{'))
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(firstLine);
                var root = doc.RootElement;
                if (root.ValueKind == System.Text.Json.JsonValueKind.Object)
                {
                    process = Prop(root, "app_name") ?? Prop(root, "name");
                    if (ParseCrashTime(Prop(root, "timestamp")) is { } t)
                        return (t, process);
                }
            }
            catch (System.Text.Json.JsonException) { /* not a JSON header: try the text form */ }
        }
        foreach (var line in head.Split('\n'))
            if (line.StartsWith("Date/Time:", StringComparison.Ordinal) && ParseCrashTime(line["Date/Time:".Length..]) is { } t)
                return (t, process);
        return (null, process);

        static string? Prop(System.Text.Json.JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;
    }

    /// <summary>"2025-10-25 21:14:00.00 +0530" (fraction optional). Without an offset it is not an instant: null.</summary>
    private static DateTimeOffset? ParseCrashTime(string? text)
    {
        var mt = text is null ? System.Text.RegularExpressions.Match.Empty
            : System.Text.RegularExpressions.Regex.Match(text.Trim(), @"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)? ([+-])(\d{2}):?(\d{2})$");
        if (!mt.Success || !DateTime.TryParseExact(mt.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
            return null;
        var offset = new TimeSpan(int.Parse(mt.Groups[3].Value, CultureInfo.InvariantCulture), int.Parse(mt.Groups[4].Value, CultureInfo.InvariantCulture), 0);
        if (offset > TimeSpan.FromHours(14))
            return null;
        return new DateTimeOffset(local, mt.Groups[2].Value == "-" ? -offset : offset);
    }

    // ---- helpers ------------------------------------------------------------------------------------

    /// <summary>Compares the database with a parser's schema. A view is not a table (see <see cref="RequireTables"/>).</summary>
    internal static SchemaGap FindSchemaGap(SqliteConnection conn, IReadOnlyDictionary<string, string[]> schema)
    {
        var tables = Tables(conn);
        var missingTables = new List<string>();
        var missingColumns = new List<string>();
        foreach (var (key, columns) in schema)
        {
            var table = key.TrimEnd('?');
            if (!tables.Contains(table))
            {
                if (table == key)
                    missingTables.Add(table);
                continue;
            }
            var have = Columns(conn, table);
            missingColumns.AddRange(columns.Where(c => !have.Contains(c)).Select(c => table + "." + c));
        }
        return new SchemaGap(missingTables, missingColumns);
    }

    /// <summary>Opens the decrypted copy and checks it; null means the file is not SQLite at all (SQLITE_NOTADB). Any other SQLite error propagates as a failed read.</summary>
    internal static SchemaGap? CheckSchema(string path, IReadOnlyDictionary<string, string[]> schema)
    {
        try
        {
            using var conn = IosBackup.OpenReadOnly(path);
            return FindSchemaGap(conn, schema);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 26)
        {
            return null;
        }
    }

    private static Fact Make(string moduleId, string sub, Dictionary<string, string?> fields)
    {
        fields["source"] = Source;
        return PhoneFacts.Make(moduleId, sub, fields);
    }

    internal static HashSet<string> Columns(SqliteConnection conn, string table)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM pragma_table_info($t)";
        cmd.Parameters.AddWithValue("$t", table);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            set.Add(r.GetString(0));
        return set;
    }

    /// <summary>Every name a parser reads FROM must be a real table. A view in a phone database could hide any
    /// query behind an innocent name (including one that never ends), so it is refused, not read.</summary>
    internal static void RequireTables(SqliteConnection conn, params string[] names)
    {
        var tables = Tables(conn);
        foreach (var name in names)
            if (!tables.Contains(name))
                throw new InvalidDataException($"'{name}' is not a table in this database (missing, or a view — refused).");
    }

    private static HashSet<string> Tables(SqliteConnection conn)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table'";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            set.Add(r.GetString(0));
        return set;
    }

    private static string? Str(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : r.GetValue(i) switch { byte[] b => Encoding.UTF8.GetString(b), var v => Convert.ToString(v, CultureInfo.InvariantCulture) };

    private static long? Long(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : r.GetValue(i) switch { long l => l, double d => (long)d, string s when long.TryParse(s, out var l) => l, _ => null };

    private static double? Double(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : r.GetValue(i) switch { long l => l, double d => d, string s when double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d, _ => null };
}
