using System.Globalization;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Turns the Collector app's NDJSON stream (android-collector/PROTOCOL.md) into facts in the shared
/// vocabulary (docs/manual/12-data-formats.md). Pure: no adb, no I/O — so every mapping is unit-tested
/// against synthetic lines. Decodes Android's integers into words (§4A): an SMS <c>type</c> of 2 is
/// "outgoing", a call <c>type</c> of 3 is "missed".
///
/// The stream comes FROM the phone, which is evidence: every member is optional, a malformed line is
/// counted and disclosed, never thrown.
/// </summary>
internal sealed class AgentStreamParser
{
    public const string Source = "collector app";

    private readonly string _moduleId;
    private readonly string _nonce;
    private readonly string _source;

    /// <summary>The stream protocol this host speaks (android-collector/PROTOCOL.md).</summary>
    public const int Protocol = 2;

    /// <param name="source">Provenance stamped on every fact (docs/manual/12-data-formats.md 12.2, rule 5).</param>
    public AgentStreamParser(string moduleId, string nonce, string source = Source)
    {
        _moduleId = moduleId;
        _nonce = nonce;
        _source = source;
    }

    /// <summary>A parser for records the HOST built (<see cref="AdbFallback"/>): no agent, so no hello to check.</summary>
    public static AgentStreamParser ForFallback(string moduleId)
    {
        var p = new AgentStreamParser(moduleId, "", AdbFallback.Source) { HelloOk = true };
        return p;
    }

    public List<Fact> Facts { get; } = new();
    /// <summary>Artifacts the agent finished (<c>done</c>), with their counts.</summary>
    public Dictionary<string, long> Done { get; } = new(StringComparer.Ordinal);
    /// <summary>Artifacts the agent reported as failed (<c>error</c>), with the agent's message.</summary>
    public Dictionary<string, string> Errors { get; } = new(StringComparer.Ordinal);
    public bool HelloOk { get; private set; }
    public string? HelloProblem { get; private set; }
    public string? AgentVersion { get; private set; }
    public bool Ended { get; private set; }
    public int MalformedLines { get; private set; }
    public Dictionary<string, int> UnknownTypes { get; } = new(StringComparer.Ordinal);
    /// <summary>The <c>app</c> records by package, for usage labels and the noise rules.</summary>
    public Dictionary<string, AppRecord> Apps { get; } = new(StringComparer.Ordinal);

    /// <summary><paramref name="Launcher"/> is null when it could not be determined (never "false" by default).</summary>
    public sealed record AppRecord(string Package, string? Label, bool System, bool? Launcher);

    /// <summary>Lines longer than the host's cap (<see cref="CollectorSession"/>): counted as malformed, never parsed.</summary>
    public int OversizedLines { get; private set; }

    /// <summary>Records a line the host dropped for exceeding its length cap. Returns false (abandon the stream)
    /// when it was the first line — the hello can never be that long.</summary>
    public bool AcceptOversized()
    {
        OversizedLines++;
        MalformedLines++;
        if (HelloOk)
            return true;
        HelloProblem = "the first line was longer than any hello and was not read";
        return false;
    }

    /// <summary>Feeds one line. Returns false once the stream must be abandoned (the hello failed).</summary>
    public bool Accept(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
            return true;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(line); }
        catch (JsonException)
        {
            MalformedLines++;
            return HelloOk;
        }
        using (doc)
        {
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object)
            {
                MalformedLines++;
                return HelloOk;
            }
            var t = Str(o, "t");
            if (!HelloOk)
            {
                if (t != "hello")
                {
                    HelloProblem = "the first line was not the agent's hello";
                    return false;
                }
                if (Str(o, "nonce") != _nonce)
                {
                    HelloProblem = "the agent did not echo this scan's nonce — the socket was answered by something other than the app this scan started";
                    return false;
                }
                if (Long(o, "protocol") != Protocol)
                {
                    HelloProblem = $"the agent speaks stream protocol {Str(o, "protocol") ?? "(none)"}, this build reads protocol {Protocol}";
                    return false;
                }
                HelloOk = true;
                AgentVersion = Str(o, "agent_version");
                return true;
            }
            switch (t)
            {
                case "device": Facts.Add(Device(o)); break;
                case "sms": Facts.Add(Sms(o)); break;
                case "mms": Facts.Add(Mms(o)); break;
                case "call": Facts.Add(Call(o)); break;
                case "contact": Facts.Add(Contact(o)); break;
                case "calendar": Facts.Add(CalendarEvent(o)); break;
                case "app": Facts.Add(App(o)); break;
                case "usage": Facts.Add(Usage(o)); break;
                case "media": Facts.Add(MediaItem(o)); break;
                case "bluetooth": Facts.Add(Bluetooth(o)); break;
                case "account": Facts.Add(Account(o)); break;
                case "done": Done[Str(o, "artifact") ?? "?"] = Long(o, "count") ?? 0; break;
                case "error": Errors[Str(o, "artifact") ?? "?"] = Str(o, "message") ?? "(no message)"; break;
                case "end": Ended = true; break;
                default:
                    var key = t ?? "(none)";
                    UnknownTypes[key] = UnknownTypes.GetValueOrDefault(key) + 1;
                    break;
            }
            return true;
        }
    }

    // ---- records -----------------------------------------------------------------------------------

    private Fact Device(JsonElement o) => Make(PhoneFacts.Device, new()
    {
        ["model"] = JoinModel(Str(o, "manufacturer"), Str(o, "model")),
        ["manufacturer"] = Str(o, "manufacturer"),
        ["os_version"] = Str(o, "android_version") is { } v ? "Android " + v : null,
        ["sdk_level"] = Long(o, "sdk")?.ToString(CultureInfo.InvariantCulture),
        ["security_patch"] = Str(o, "security_patch"),
        ["build_fingerprint"] = Str(o, "build_fingerprint"),
        ["device_name"] = Str(o, "device_name"),
        ["timezone"] = Str(o, "timezone"),
        ["sim_operator"] = Str(o, "sim_operator"),
        ["phone_number"] = PhoneFacts.Join(Strs(o, "phone_numbers")),
    });

    internal static string? JoinModel(string? maker, string? model)
    {
        if (string.IsNullOrWhiteSpace(model))
            return maker;
        if (string.IsNullOrWhiteSpace(maker) || model.StartsWith(maker, StringComparison.OrdinalIgnoreCase))
            return model;
        return maker + " " + model;
    }

    /// <summary>Telephony.TextBasedSmsColumns.MESSAGE_TYPE_* → common field direction (docs/manual/12-data-formats.md 12.2).</summary>
    public static string SmsDirection(long? type) => type switch
    {
        1 => "incoming",
        2 => "outgoing",
        3 => "draft",
        4 => "queued",   // outbox
        5 => "failed",
        6 => "queued",
        _ => "unknown",
    };

    private Fact Sms(JsonElement o)
    {
        var type = Long(o, "type");
        var direction = SmsDirection(type);
        // Received: date is when the phone got it; sent: date is when it was sent. date_sent is the
        // sender's clock and is kept beside it, never instead of it.
        return Make(PhoneFacts.Messages, new()
        {
            ["timestamp_utc"] = PhoneFacts.FromUnixMs(Long(o, "date")),
            ["direction"] = direction,
            ["counterpart"] = Str(o, "address"),
            ["counterpart_name"] = null,
            ["body"] = Str(o, "body"),
            ["app"] = "SMS",
            ["thread_id"] = Long(o, "thread_id")?.ToString(CultureInfo.InvariantCulture),
            ["read"] = Long(o, "read") is { } r ? PhoneFacts.Bool(r != 0) : null,
            ["sent_by_sender_utc"] = direction == "incoming" ? PhoneFacts.FromUnixMs(Long(o, "date_sent")) : null,
            ["subscription_id"] = Str(o, "sub_id"),
            ["raw_type"] = type?.ToString(CultureInfo.InvariantCulture),
            ["record_id"] = Long(o, "id")?.ToString(CultureInfo.InvariantCulture),
        });
    }

    private Fact Mms(JsonElement o)
    {
        var box = Long(o, "msg_box");
        var direction = SmsDirection(box);
        // PduHeaders: 137 = FROM, 151 = TO, 130 = CC, 129 = BCC. Incoming → the FROM address is the
        // counterpart; outgoing → every TO/CC address ("insert-address-token" is the phone itself).
        var addresses = new List<(string Address, long Type)>();
        if (o.TryGetProperty("addresses", out var arr) && arr.ValueKind == JsonValueKind.Array)
            foreach (var a in arr.EnumerateArray())
                if (Str(a, "address") is { } addr && addr != "insert-address-token")
                    addresses.Add((addr, Long(a, "type") ?? 0));
        var counterpart = direction == "incoming"
            ? addresses.Where(a => a.Type == 137).Select(a => a.Address).FirstOrDefault()
            : PhoneFacts.Join(addresses.Where(a => a.Type is 151 or 130 or 129).Select(a => a.Address));
        counterpart ??= PhoneFacts.Join(addresses.Select(a => a.Address));

        var texts = new List<string>();
        var names = new List<string?>();
        var hashes = new List<string?>();
        var parts = 0;
        if (o.TryGetProperty("parts", out var ps) && ps.ValueKind == JsonValueKind.Array)
            foreach (var p in ps.EnumerateArray())
            {
                parts++;
                var ct = Str(p, "ct") ?? "";
                if (ct == "application/smil")
                    continue; // layout description, not content
                if (ct.StartsWith("text/plain", StringComparison.OrdinalIgnoreCase) && Str(p, "text") is { } text)
                {
                    texts.Add(text);
                    continue;
                }
                names.Add(Str(p, "name") ?? ct);
                hashes.Add(Str(p, "sha256"));
            }
        var subject = Str(o, "subject");
        var body = string.Join("\n", texts);
        return Make(PhoneFacts.Messages, new()
        {
            ["timestamp_utc"] = PhoneFacts.FromUnixSeconds(Long(o, "date_s")),
            ["direction"] = direction,
            ["counterpart"] = counterpart,
            ["counterpart_name"] = null,
            ["body"] = subject is { Length: > 0 } && body.Length > 0 ? subject + "\n" + body : (body.Length > 0 ? body : subject),
            ["app"] = "MMS",
            ["thread_id"] = Long(o, "thread_id")?.ToString(CultureInfo.InvariantCulture),
            ["read"] = Long(o, "read") is { } r ? PhoneFacts.Bool(r != 0) : null,
            ["attachment_count"] = names.Count.ToString(CultureInfo.InvariantCulture),
            ["attachment_names"] = PhoneFacts.Join(names),
            ["attachment_sha256"] = hashes.Count > 0 ? string.Join(";", hashes.Select(h => h ?? "-")) : null,
            ["record_count"] = (1 + parts).ToString(CultureInfo.InvariantCulture),
            ["raw_type"] = box?.ToString(CultureInfo.InvariantCulture),
            ["record_id"] = Long(o, "id")?.ToString(CultureInfo.InvariantCulture),
        });
    }

    /// <summary>CallLog.Calls.*_TYPE → common field direction (docs/manual/12-data-formats.md 12.2).</summary>
    public static string CallDirection(long? type) => type switch
    {
        1 => "incoming",
        2 => "outgoing",
        3 => "missed",
        4 => "voicemail",
        5 => "rejected",
        6 => "blocked",
        7 => "incoming", // ANSWERED_EXTERNALLY_TYPE: answered on another device
        _ => "unknown",
    };

    /// <summary>The app that carried a call, from its PhoneAccount component ("com.whatsapp/…" → WhatsApp).</summary>
    public static string CallApp(string? phoneAccount)
    {
        if (string.IsNullOrWhiteSpace(phoneAccount))
            return "Phone";
        var pkg = phoneAccount.Split('/')[0];
        return pkg switch
        {
            "com.android.phone" or "com.android.server.telecom" or "com.samsung.android.incallui" or "com.google.android.dialer" => "Phone",
            "com.whatsapp" or "com.whatsapp.w4b" => "WhatsApp",
            "org.telegram.messenger" => "Telegram",
            "org.thoughtcrime.securesms" => "Signal",
            "com.google.android.apps.tachyon" => "Google Meet (Duo)",
            "com.skype.raider" => "Skype",
            "com.viber.voip" => "Viber",
            "com.facebook.orca" => "Messenger",
            _ => pkg.StartsWith("com.android", StringComparison.Ordinal) ? "Phone" : pkg,
        };
    }

    private Fact Call(JsonElement o)
    {
        var type = Long(o, "type");
        var direction = CallDirection(type);
        var duration = Long(o, "duration_s");
        return Make(PhoneFacts.CallLog, new()
        {
            ["timestamp_utc"] = PhoneFacts.FromUnixMs(Long(o, "date")),
            ["direction"] = direction,
            ["counterpart"] = Str(o, "number") is { Length: > 0 } n ? n : "(withheld)",
            ["counterpart_name"] = Str(o, "name"),
            ["duration_seconds"] = duration?.ToString(CultureInfo.InvariantCulture),
            ["answered"] = PhoneFacts.Bool(duration > 0 && direction is "incoming" or "outgoing"),
            ["app"] = CallApp(Str(o, "phone_account")),
            ["subscription_id"] = Str(o, "sub_id"),
            ["location"] = Str(o, "geocoded_location"),
            ["raw_type"] = type?.ToString(CultureInfo.InvariantCulture),
            ["record_id"] = Long(o, "id")?.ToString(CultureInfo.InvariantCulture),
        });
    }

    private Fact Contact(JsonElement o) => Make(PhoneFacts.Contacts, new()
    {
        ["name"] = Str(o, "name"),
        ["phone_numbers"] = PhoneFacts.Join(Strs(o, "numbers")),
        ["emails"] = PhoneFacts.Join(Strs(o, "emails")),
        ["organisation"] = Str(o, "organisation"),
        ["account_type"] = PhoneFacts.Join(Strs(o, "account_types")),
        ["times_contacted"] = Long(o, "times_contacted") is { } tc && tc > 0 ? tc.ToString(CultureInfo.InvariantCulture) : null,
        ["last_contacted_utc"] = PhoneFacts.FromUnixMs(Long(o, "last_contacted")),
        ["starred"] = Long(o, "starred") is { } s ? PhoneFacts.Bool(s != 0) : null,
        ["record_id"] = Long(o, "id")?.ToString(CultureInfo.InvariantCulture),
    });

    private Fact CalendarEvent(JsonElement o) => Make(PhoneFacts.Calendar, new()
    {
        ["title"] = Str(o, "title"),
        ["start_utc"] = PhoneFacts.FromUnixMs(Long(o, "dtstart")),
        ["end_utc"] = PhoneFacts.FromUnixMs(Long(o, "dtend")),
        ["all_day"] = Long(o, "all_day") is { } ad ? PhoneFacts.Bool(ad != 0) : null,
        ["location"] = Str(o, "location"),
        ["description"] = Str(o, "description"),
        ["organizer"] = Str(o, "organizer"),
        ["attendees"] = PhoneFacts.Join(Strs(o, "attendees")),
        ["account_name"] = Str(o, "account_name"),
        ["account_type"] = Str(o, "account_type"),
        ["deleted"] = Long(o, "deleted") is 1 ? "true" : null,
    });

    private Fact App(JsonElement o)
    {
        var pkg = Str(o, "package") ?? "";
        var system = Bool(o, "system") ?? false;
        var launcher = Bool(o, "launcher");
        var label = Str(o, "label");
        Apps[pkg] = new AppRecord(pkg, label, system, launcher);
        var installer = Str(o, "installer");
        var granted = Strs(o, "granted_permissions");
        return Make(PhoneFacts.InstalledApplications, new()
        {
            ["application"] = label ?? pkg,
            ["package"] = pkg,
            ["version"] = Str(o, "version_name"),
            ["installed_on"] = PhoneFacts.FromUnixMs(Long(o, "first_install")),
            ["last_update_utc"] = PhoneFacts.FromUnixMs(Long(o, "last_update")),
            ["installer"] = AndroidApps.InstallerName(installer, system),
            ["install_type"] = system ? (Bool(o, "updated_system") == true ? "preinstalled (updated)" : "preinstalled") : "user",
            ["launchable"] = launcher is { } l ? PhoneFacts.Bool(l) : null,
            ["enabled"] = Bool(o, "enabled") is { } en ? PhoneFacts.Bool(en) : null,
            ["granted_permissions"] = AndroidApps.DangerousSummary(granted),
            ["risk_indicator"] = AndroidApps.RiskIndicator(installer, system, granted),
        });
    }

    /// <summary>Result of <see cref="CloseUnpairedSessions"/>: slices read, slices cut, hours before and after, longest slice before and after (seconds).</summary>
    internal sealed record SessionClosure(int Slices, int Cut, double HoursBefore, double HoursAfter, long LongestBeforeSeconds, long LongestAfterSeconds);

    /// <summary>The app pairs ACTIVITY_RESUMED with the next ACTIVITY_PAUSED of the same package, so a lost pause event leaves a slice open until that package's next pause, hours or days later
    /// (and overlapping slices then add to more than 24 h a day). Only one app is in the foreground, so a slice is closed at the first moment another app's slice begins inside it; the app's original end
    /// is kept as collector_end_utc. A slice with no later foreground event cannot be judged and is left as the phone reported it.</summary>
    internal static SessionClosure CloseUnpairedSessions(List<Fact> facts)
    {
        static DateTimeOffset? T(Fact f, string k) => f.Fields.GetValueOrDefault(k) is { } v && DateTimeOffset.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;
        var idx = new List<(int I, DateTimeOffset B, DateTimeOffset E, string P)>();
        for (var i = 0; i < facts.Count; i++)
            if (facts[i].SubArtifact == PhoneFacts.AppUsage && T(facts[i], "start_utc") is { } b && T(facts[i], "end_utc") is { } e && e >= b)
                idx.Add((i, b, e, facts[i].Fields.GetValueOrDefault("package") ?? ""));
        idx.Sort((x, y) => x.B.CompareTo(y.B));
        var begins = idx.Select(x => x.B).ToArray();
        int cut = 0;
        double before = 0, after = 0;
        long maxBefore = 0, maxAfter = 0;
        foreach (var (i, b, e, p) in idx)
        {
            var end = e;
            var lo = Array.BinarySearch(begins, b);
            for (var j = lo < 0 ? ~lo : lo; j < idx.Count && idx[j].B < e; j++)
                if (idx[j].B > b && idx[j].P != p) { end = idx[j].B; break; }
            before += (e - b).TotalSeconds;
            after += (end - b).TotalSeconds;
            maxBefore = Math.Max(maxBefore, (long)(e - b).TotalSeconds);
            maxAfter = Math.Max(maxAfter, (long)(end - b).TotalSeconds);
            if (end >= e) continue;
            cut++;
            var d = new Dictionary<string, string?>(facts[i].Fields)
            {
                ["collector_end_utc"] = facts[i].Fields["end_utc"],
                ["end_utc"] = PhoneFacts.Utc(end),
                ["duration_seconds"] = ((long)(end - b).TotalSeconds).ToString(CultureInfo.InvariantCulture),
                ["end_rule"] = "Closed when another app came to the foreground (the phone's own pause event for this app was not recorded)",
            };
            facts[i] = facts[i] with { Fields = d };
        }
        return new SessionClosure(idx.Count, cut, before / 3600, after / 3600, maxBefore, maxAfter);
    }

    private Fact Usage(JsonElement o)
    {
        var begin = Long(o, "begin");
        var end = Long(o, "end");
        var pkg = Str(o, "package");
        return Make(PhoneFacts.AppUsage, new()
        {
            ["application"] = pkg is null ? null : Apps.GetValueOrDefault(pkg)?.Label ?? pkg,
            ["package"] = pkg,
            ["start_utc"] = PhoneFacts.FromUnixMs(begin),
            ["end_utc"] = PhoneFacts.FromUnixMs(end),
            ["duration_seconds"] = begin is { } b && end is { } e && e >= b ? ((e - b) / 1000).ToString(CultureInfo.InvariantCulture) : null,
            ["end_rule"] = Str(o, "end_reason") switch
            {
                "paused" => "The app left the foreground",
                "stopped" => "The app was closed",
                "screen_off" => "The screen turned off",
                "shutdown" => "The phone shut down",
                "open" => "Still in the foreground when the phone was read, or its end was not recorded",
                _ => null,
            },
        });
    }

    private Fact MediaItem(JsonElement o)
    {
        double? lat = Double(o, "lat"), lon = Double(o, "lon");
        var hasGps = lat is { } la && lon is { } lo && (la != 0 || lo != 0);
        var trashed = Long(o, "trashed") is 1;
        return Make(PhoneFacts.Media, new()
        {
            ["path"] = Str(o, "path"),
            ["file_name"] = Str(o, "name"),
            ["size_bytes"] = Long(o, "size")?.ToString(CultureInfo.InvariantCulture),
            ["mime_type"] = Str(o, "mime"),
            ["taken_utc"] = PhoneFacts.FromUnixMs(Long(o, "taken")),
            ["modified_utc"] = PhoneFacts.FromUnixSeconds(Long(o, "modified_s")),
            ["dimensions"] = Long(o, "width") is { } w && w > 0 && Long(o, "height") is { } h && h > 0 ? $"{w}x{h}" : null,
            ["gps_latitude"] = hasGps ? lat!.Value.ToString("0.######", CultureInfo.InvariantCulture) : null,
            ["gps_longitude"] = hasGps ? lon!.Value.ToString("0.######", CultureInfo.InvariantCulture) : null,
            ["album"] = Str(o, "bucket"),
            ["favorite"] = Long(o, "favorite") is 1 ? "true" : null,
            ["deleted"] = trashed ? "true" : null,
            // DERIVED: MediaStore keeps only date_expires (the trash time + the 30-day window MediaProvider applies, DEFAULT_DURATION_TRASHED), so the deletion time is that minus 30 days.
            ["deleted_utc"] = trashed ? PhoneFacts.FromUnixSeconds(Long(o, "expires_s") is { } ex and > 30 * 86400 ? ex - 30 * 86400 : null) : null,
        });
    }

    private Fact Bluetooth(JsonElement o) => Make(PhoneFacts.BluetoothDevices, new()
    {
        ["name"] = Str(o, "name"),
        ["address"] = Str(o, "address"),
        ["device_type"] = Long(o, "type") switch
        {
            1 => "Classic", 2 => "Low Energy", 3 => "Dual mode",
            _ => Str(o, "type") switch { "BR/EDR" => "Classic", "LE" => "Low Energy", "DUAL" => "Dual mode", var t => t },
        },
        ["profiles"] = Str(o, "profiles"),
    });

    private Fact Account(JsonElement o) => Make(PhoneFacts.Accounts, new()
    {
        ["account_name"] = Str(o, "name"),
        ["account_type"] = Str(o, "type"),
        ["application"] = AndroidApps.AccountApp(Str(o, "type")),
    });

    private Fact Make(string sub, Dictionary<string, string?> fields)
    {
        fields["source"] = _source;
        return PhoneFacts.Make(_moduleId, sub, fields);
    }

    // ---- JSON helpers (every member optional, any wrong type → null) --------------------------------

    internal static string? Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) ? v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Number => v.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => null,
        } : null;

    internal static long? Long(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out var v))
            return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n))
            return n;
        if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out n))
            return n;
        return null;
    }

    private static double? Double(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d) ? d : null;

    private static bool? Bool(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) ? v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => v.TryGetInt64(out var n) ? n != 0 : null,
            _ => null,
        } : null;

    internal static IEnumerable<string?> Strs(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Select(e => e.ValueKind == JsonValueKind.String ? e.GetString() : null).ToArray()
            : Array.Empty<string?>();
}
