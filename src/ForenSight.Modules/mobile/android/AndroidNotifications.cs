using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Notifications from one <c>dumpsys notification --noredact</c> (AOSP NotificationManagerService.dumpImpl, DumpFilter "--noredact"/"--reveal").
/// Two sections are read: "Notification List:" (every notification showing now, one NotificationRecord.dump block each, with the notification's extras:
/// title, text, big text, inbox lines and MessagingStyle messages in full when not redacted) and the "mArchive=" lines (the last five dismissed
/// notifications as StatusBarNotification.toString: package, channel and category only, because Archive.record stores cloneLight(), which drops
/// the extras, and the line carries no time). Android 11+'s notification history is NOT in this dump (it is read through the listener API and kept in
/// /data/system_ce), so it is not reachable here. Text is app-written and untrusted: only the first occurrence of each extras key is used, and a
/// record must be followed by its uid line to count. UNVERIFIED ON HARDWARE.
/// </summary>
internal static partial class AndroidNotifications
{
    public const string SubArtifact = "Notifications";
    private const int MaxRecords = 5000, MaxText = 4000;
    private static readonly HashSet<string> NoiseCategories = new(StringComparer.Ordinal) { "sys", "transport", "status" };
    private static readonly HashSet<string> Wanted = new(StringComparer.Ordinal) { "android.title", "android.text", "android.bigText", "android.messages", "android.textLines" };
    private static readonly HashSet<string> SystemPackages = new(StringComparer.Ordinal) { "android", "com.android.systemui", "com.android.settings", "com.android.shell" };
    private static readonly HashSet<string> SystemChannels = new(StringComparer.Ordinal) { "BAT", "USB", "DEVELOPER", "DEVELOPER_IMPORTANT", "VPN", "DEVICE_ADMIN", "ALR" };

    internal sealed class Note
    {
        public string Package = "", Channel = "", Category = "", Title = "", Text = "", Posted = "";
        public bool StillShowing, Ongoing;
        public int Records = 1;
        public string Key = "";
    }

    /// <summary>Rejected = records whose header key is not in Android's own key list, whose pkg/uid disagree with their key, or whose key was claimed twice. Listed = keys 'cmd notification list' named (-1 when it was unavailable, so nothing was checked); Missing = listed keys with no accepted record.</summary>
    internal sealed record Result(List<Note> Notes, int Current, int Archived, int Dropped, int Merged, int Rejected = 0, int Listed = -1, int Missing = 0);

    /// <summary>Plan: 1 dump → records. Noise (<see cref="IsNoise"/>) is removed and counted; exact duplicates (same package, text, time, state) merge with a record count.</summary>
    // RESIDUAL RISK: --noredact prints message text raw, newlines included, so a chat body can imitate the dump's own structure. With the key list (Parse's keys) a forged record
    // is accepted only if it copies a REAL listed key together with that key's package and uid (a sender who knows them can still forge the title/text of a record that does not exist
    // twice), and a forged section end cannot hide later records; without the key list nothing is checked. Message text is therefore evidence of what a notification said, not proof of who sent it.
    public static Result Parse(string? dump, IReadOnlyCollection<string>? keys = null, IReadOnlyDictionary<string, int>? packageUids = null, IReadOnlySet<string>? systemApps = null)
    {
        var raw = new List<Note>();
        var lines = (dump ?? "").Replace("\r\n", "\n").Split('\n');
        var keySet = keys is null ? null : new HashSet<string>(keys, StringComparer.Ordinal);
        int rejected = 0, i = 0;
        for (; i < lines.Length && raw.Count < MaxRecords; i++)
        {
            if (lines[i] == "  Notification List:") { i = ReadList(lines, i + 1, raw, keySet, packageUids, ref rejected); break; }
        }
        var dupKeys = 0;
        if (keySet is not null)
        {
            var claimed = raw.GroupBy(n => n.Key, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
            rejected += raw.RemoveAll(n => claimed.Contains(n.Key)); // a key claimed twice cannot be told apart: neither claimant is kept
            dupKeys = claimed.Count;
        }
        var current = raw.Count;
        for (i = 0; i < lines.Length && raw.Count < MaxRecords; i++)
        {
            if (!lines[i].StartsWith("  mArchive=", StringComparison.Ordinal)) continue;
            for (var j = i + 1; j < lines.Length && lines[j].StartsWith("    ", StringComparison.Ordinal); j++)
                if (ArchiveLine().Match(lines[j]) is { Success: true } m)
                {
                    var rest = m.Groups["r"].Value;
                    raw.Add(new Note { Package = m.Groups["p"].Value, Channel = Scrub(Pick(rest, @"\bchannel=(\S+)")), Category = Scrub(Pick(rest, @"\bcategory=(\w+)")), StillShowing = false });
                }
            break;
        }
        var kept = raw.Where(n => !IsNoise(n, systemApps)).ToList();
        var merged = new List<Note>();
        var index = new Dictionary<string, Note>(StringComparer.Ordinal);
        foreach (var n in kept)
        {
            if (!n.StillShowing) { merged.Add(n); continue; } // a dismissed notification has no text or time to tell two apart: each stays its own row
            var key = string.Join('\u0001', n.Package, n.Title, n.Text, n.Posted, n.StillShowing, n.Channel);
            if (index.TryGetValue(key, out var first)) first.Records++;
            else { index[key] = n; merged.Add(n); }
        }
        return new Result(merged, current, raw.Count - current, raw.Count - kept.Count, kept.Count - merged.Count, rejected, keySet?.Count ?? -1, keySet is null ? 0 : Math.Max(0, keySet.Count - current - dupKeys));
    }

    // Reads NotificationRecord blocks to the end of the section; returns the index it stopped at. Unchecked mode stops at the first "  " line (as AOSP writes it);
    // with the key list a record starts only at a header whose key Android listed, and a "  " line inside a message cannot end the section early.
    private static int ReadList(string[] lines, int start, List<Note> notes, HashSet<string>? keySet, IReadOnlyDictionary<string, int>? uids, ref int rejected)
    {
        bool End(string l) => keySet is null ? l == "  "
            : l.StartsWith("  mArchive=", StringComparison.Ordinal) || l.StartsWith("  Enqueued Notification List:", StringComparison.Ordinal) || l.StartsWith("  Lights List:", StringComparison.Ordinal) || l.StartsWith("  mUseAttentionLight", StringComparison.Ordinal);
        Match? Header(int idx)
        {
            var h = RecordHeader().Match(lines[idx]);
            return h.Success && idx + 1 < lines.Length && UidLine().IsMatch(lines[idx + 1]) ? h : null;
        }
        var i = start;
        while (i < lines.Length && !End(lines[i]) && notes.Count < MaxRecords)
        {
            if (Header(i) is not { } h || (keySet is not null && !keySet.Contains(h.Groups["k"].Value)))
            {
                if (keySet is not null && Header(i) is not null) rejected++; // a record-shaped block whose key Android never listed
                i++;
                continue;
            }
            var end = i + 1;
            // a record ends at ANY record-shaped line, listed or not: an unlisted one is counted as rejected by the loop above and skipped, so its lines never reach a genuine record's extras
            while (end < lines.Length && !End(lines[end]) && Header(end) is null) end++;
            var note = ReadRecord(h, lines, i + 1, end);
            note.Key = h.Groups["k"].Value;
            if (keySet is not null && !Consistent(note, lines[i + 1], lines, i + 1, end, uids)) rejected++;
            else notes.Add(note);
            i = end;
        }
        return i;
    }

    // key = "user|package|id|tag|uid": the header package, the uid line, the record's own key line and (when known) the installed package's uid must all agree with it.
    private static bool Consistent(Note n, string uidLine, string[] lines, int from, int to, IReadOnlyDictionary<string, int>? uids)
    {
        var parts = n.Key.Split('|');
        if (parts.Length < 5 || parts[1] != n.Package) return false;
        var u = UidLine().Match(uidLine);
        var uid = Regex.Match(uidLine, @"uid=(\d+) userId=(-?\d+)");
        if (!u.Success || !uid.Success || uid.Groups[1].Value != parts[^1] || uid.Groups[2].Value != parts[0]) return false;
        var keyLine = false;
        for (var k = from; k < to && !keyLine; k++)
            if (lines[k] == "      key=" + n.Key) keyLine = true;
        if (!keyLine) return false;
        return uids is null || !uids.TryGetValue(n.Package, out var known) || !int.TryParse(parts[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var keyUid) || keyUid % 100000 == known % 100000;
    }

    private static Note ReadRecord(Match h, string[] lines, int from, int to)
    {
        var tail = h.Groups["r"].Value;
        var n = new Note { Package = h.Groups["p"].Value, StillShowing = true, Channel = Scrub(Pick(tail, @"\bchannel=(\S+)")), Category = Scrub(Pick(tail, @"\bcategory=(\w+)")) };
        long created = 0, when = 0;
        var inNotification = false;
        var extras = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var k = from; k < to; k++)
        {
            var l = lines[k];
            if (l == "      notification=") { inNotification = true; continue; }
            if (l == "      publicNotification=") { inNotification = false; continue; }
            if (!inNotification)
            {
                if (l.StartsWith("      flags=0x", StringComparison.Ordinal) && long.TryParse(l[14..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var fl)) n.Ongoing = (fl & 0x2) != 0 || (fl & 0x40) != 0;
                else if (l.StartsWith("      mCreationTimeMs=", StringComparison.Ordinal)) long.TryParse(l[22..], NumberStyles.None, CultureInfo.InvariantCulture, out created);
                else if (n.Channel.Length == 0 && Regex.Match(l, @"^      effectiveNotificationChannel=NotificationChannel\{mId='([^']*)'") is { Success: true } c) n.Channel = Scrub(c.Groups[1].Value);
                continue;
            }
            if (l.TrimStart().StartsWith("when=", StringComparison.Ordinal) && when == 0) long.TryParse(l.Trim()[5..], NumberStyles.None, CultureInfo.InvariantCulture, out when);
            if (l.TrimEnd().EndsWith("extras={", StringComparison.Ordinal))
            {
                var indent = l.Length - l.TrimStart().Length + 4;
                k = ReadExtras(lines, k + 1, to, indent, extras);
            }
        }
        n.Posted = PhoneFacts.FromUnixMs(created > 0 ? created : when) ?? "";
        n.Title = Cap(extras.GetValueOrDefault("android.title") ?? "");
        n.Text = Cap(BestText(extras));
        return n;
    }

    // Keys sit at exactly <indent> spaces; array elements ("[0] ...") and continued text lines do not match the key shape at that indent.
    private static int ReadExtras(string[] lines, int from, int to, int indent, Dictionary<string, string> extras)
    {
        var keyShape = new Regex("^ {" + indent + @"}([A-Za-z0-9_.\-]+)=(\w+(?:\[\])?)(?: \((.*))?$");
        var k = from;
        string? key = null;
        var value = new StringBuilder();
        void Flush()
        {
            if (key is null) return;
            var v = value.ToString();
            if (v.EndsWith(')')) v = v[..^1];
            if (Wanted.Contains(key) && !extras.ContainsKey(key)) extras[key] = v;
            key = null;
            value.Clear();
        }
        for (; k < to; k++)
        {
            var l = lines[k];
            if (l.Length - l.TrimStart().Length == indent - 4 && l.Trim() == "}") break;
            var m = keyShape.Match(l);
            if (m.Success && (m.Groups[3].Success || l.EndsWith(")", StringComparison.Ordinal) || !l.Contains(" (", StringComparison.Ordinal)))
            {
                Flush();
                key = m.Groups[1].Value;
                value.Append(m.Groups[3].Success ? m.Groups[3].Value : "");
            }
            else if (key is not null)
            {
                if (value.Length > 0) value.Append('\n');
                value.Append(l.Trim());
            }
            if (value.Length > MaxText * 4) value.Length = MaxText * 4;
        }
        Flush();
        return k;
    }

    // MessagingStyle messages and InboxStyle lines carry the chat text; the plain text is the fallback.
    private static string BestText(Dictionary<string, string> e)
    {
        var parts = new List<string>();
        if (e.TryGetValue("android.messages", out var msgs))
            foreach (Match m in MessageText().Matches(msgs)) parts.Add(m.Groups[1].Value.Trim());
        if (parts.Count == 0 && e.TryGetValue("android.textLines", out var tl))
            parts.AddRange(Regex.Matches(tl, @"(?m)^\s*\[\d+\]\s*(.+)$").Select(m => m.Groups[1].Value.Trim()));
        if (parts.Count > 0) return string.Join(" | ", parts);
        var big = e.GetValueOrDefault("android.bigText");
        var text = e.GetValueOrDefault("android.text");
        return big is { Length: > 0 } && (text is null || big.Length >= text.Length) ? big : text ?? "";
    }

    /// <summary>Noise per the Forensic Relevance Standard 1a: system status (category sys/status/transport: charging, USB debugging, a media player) and ongoing notices from
    /// the system's own packages. An ongoing notice from a user-installed app is KEPT: a persistent foreground-service notice can be the only trace of an always-running (monitoring) app.</summary>
    internal static bool IsNoise(Note n, IReadOnlySet<string>? systemApps = null)
    {
        var systemPackage = SystemPackages.Contains(n.Package);
        var systemApp = systemPackage || (systemApps?.Contains(n.Package) ?? false);
        // the category rule is for the system's own packages; a user app's media player or ongoing notice is kept (a persistent notice can be the only trace of a monitoring app)
        return (systemApp && NoiseCategories.Contains(n.Category)) || (systemPackage && (n.Ongoing || SystemChannels.Contains(n.Channel)));
    }

    public static Fact ToFact(string moduleId, Note n, string application) => PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
    {
        ["application"] = application,
        ["package"] = n.Package,
        ["title"] = Null(n.Title),
        ["text"] = Null(n.Text),
        ["posted_utc"] = Null(n.Posted),
        ["still_showing"] = PhoneFacts.Bool(n.StillShowing),
        ["channel"] = Null(n.Channel),
        ["category"] = Null(n.Category),
        ["source"] = "adb shell",
        ["record_count"] = n.Records.ToString(CultureInfo.InvariantCulture),
    });

    private static string? Null(string s) => s.Length == 0 ? null : s;

    /// <summary>One-line, control- and format-character-free text of at most 128 characters, for channel and category names an app wrote.</summary>
    private static string Scrub(string s)
    {
        if (s.Length > 128) s = s[..128];
        return new string(s.Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? '?' : c).ToArray());
    }

    private static string Cap(string s)
    {
        if (s.Length > MaxText) s = s[..MaxText];
        return new string(s.Select(c => char.IsControl(c) && c is not '\n' || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? '?' : c).ToArray());
    }

    private static string Pick(string s, string pattern) => Regex.Match(s, pattern) is { Success: true } m ? m.Groups[1].Value : "";

    [GeneratedRegex(@"^    NotificationRecord\(0x[0-9a-fA-F]+: pkg=(?<p>[A-Za-z0-9._]+) user=\S+ id=-?\d+ tag=.*? importance=-?\d+ key=(?<k>.*?): Notification\((?<r>.*)$")]
    private static partial Regex RecordHeader();

    [GeneratedRegex(@"^      uid=\d+ userId=-?\d+\s*$")]
    private static partial Regex UidLine();

    [GeneratedRegex(@"^    StatusBarNotification\(pkg=(?<p>[A-Za-z0-9._]+) user=\S+ id=-?\d+ tag=.*? key=.*?: Notification\((?<r>.*)$")]
    private static partial Regex ArchiveLine();

    // Singleline: a message body can hold line breaks. UNVERIFIED: a Bundle holding lazily-parcelled values prints "Bundle[mParcelledData.dataSize=N]" instead of its entries, and then no text is found.
    [GeneratedRegex(@"\btext=(.*?), (?:time|sender|type|extras|sender_person|uri)=", RegexOptions.Singleline)]
    private static partial Regex MessageText();
}
