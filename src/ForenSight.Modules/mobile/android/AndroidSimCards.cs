using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// SIM Cards: every SIM the phone has seen. Primary read is <c>content query --uri content://telephony/siminfo</c> (AOSP SubscriptionProvider,
/// the "siminfo" table of TelephonyProvider: one row per SIM ever inserted — _id, icc_id, sim_id = slot index or -1 when not inserted, number,
/// carrier_name, display_name, mcc, mnc); the fallback is <c>dumpsys isub</c> (SubscriptionController.dump prints SubscriptionInfo.toString per
/// subscription). The siminfo table has no insert or last-seen time, and this read does not query the IMSI (AOSP's Shell manifest does hold
/// READ_PRIVILEGED_PHONE_STATE, so it may be reachable another way, but siminfo has no such column), so first_seen_utc, last_seen_utc and imsi stay empty rather than invented. Android 10+ may
/// blank icc_id and number for a caller without carrier privileges; dumpsys prints the ICCID with its tail masked. Both outputs are untrusted text:
/// every value is shape-checked. UNVERIFIED ON HARDWARE.
/// </summary>
internal static partial class AndroidSimCards
{
    public const string SubArtifact = "SIM Cards";
    private const int MaxSims = 64;
    // Numeric column last and no display_name: a SIM-written name or number can hold a line that imitates "Row: N ..." (ContentQueryParser), so a row missing any requested column
    // (the sign of a value that was cut by such a line) rejects the whole output.
    internal static readonly string[] Projection = { "_id", "icc_id", "number", "carrier_name", "mcc", "mnc", "sim_id" };

    internal sealed class Sim
    {
        public string? Iccid, Number, Carrier;
        public int? Slot; // zero-based index from the phone; -1 or absent = not in a slot at capture
        public SortedSet<string> Sources = new(StringComparer.Ordinal);
    }

    public static List<Sim> ParseSimInfo(string? text) => ParseSimInfo(text, out _);

    public static List<Sim> ParseSimInfo(string? text, out bool rejected)
    {
        rejected = false;
        var sims = new List<Sim>();
        if (string.IsNullOrWhiteSpace(text)) return sims;
        var rows = ContentQueryParser.Parse(text, Projection, out var ambiguous);
        if (ambiguous || rows.Any(r => Projection.Any(c => !r.ContainsKey(c))))
        {
            rejected = true; // out-of-sequence row numbers or a truncated row: the text cannot be split safely, so none of it is used
            return sims;
        }
        foreach (var row in rows)
        {
            var carrier = Clean(row.GetValueOrDefault("carrier_name"))
                ?? (row.GetValueOrDefault("mcc") is { Length: > 0 } mcc && mcc != "0" ? $"MCC {Clean(mcc)} / MNC {Clean(row.GetValueOrDefault("mnc"))}" : null);
            var sim = new Sim { Iccid = Iccid(row.GetValueOrDefault("icc_id")), Number = Number(row.GetValueOrDefault("number")), Carrier = carrier, Slot = Slot(row.GetValueOrDefault("sim_id")) };
            sim.Sources.Add("content://telephony/siminfo");
            if (sim.Iccid is not null || sim.Number is not null || sim.Carrier is not null) sims.Add(sim);
            if (sims.Count >= MaxSims) break;
        }
        return sims;
    }

    /// <summary>One <c>SubscriptionInfo{id=1, iccId=8991…xxxx, simSlotIndex=0, displayName=…, carrierName=…, mcc=404, mnc=45, …}</c> per line of <c>dumpsys isub</c>.</summary>
    public static List<Sim> ParseIsub(string? text)
    {
        var sims = new List<Sim>();
        if (string.IsNullOrWhiteSpace(text)) return sims;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var at = raw.IndexOf("SubscriptionInfo{", StringComparison.Ordinal);
            if (at < 0 || raw.Length > 4096) continue;
            var line = raw[at..];
            var id = Pick(line, @"\bid=(-?\d+)");
            if (id is null || !seen.Add(id)) continue;
            var sim = new Sim
            {
                Iccid = Iccid(Pick(line, @"\biccId=([^,}\s]*)")),
                Slot = Slot(Pick(line, @"\bsimSlotIndex=(-?\d+)")),
                Number = Number(Pick(line, @"\bnumber=([^,}]*)")),
                Carrier = Clean(Pick(line, @"\bcarrierName=(.*?)(?:, \w+=|\})")) ?? Clean(Pick(line, @"\bdisplayName=(.*?)(?:, \w+=|\})")),
            };
            sim.Sources.Add("dumpsys isub");
            if (sim.Iccid is not null || sim.Number is not null || sim.Carrier is not null) sims.Add(sim);
            if (sims.Count >= MaxSims) break;
        }
        return sims;
    }

    /// <summary>One row per ICCID (the same SIM listed twice, or by both reads, is one row naming every source); a row with no ICCID stays separate.</summary>
    public static List<Sim> Merge(IEnumerable<Sim> sims)
    {
        var merged = new List<Sim>();
        foreach (var s in sims)
        {
            var hit = s.Iccid is null ? null : merged.FirstOrDefault(m => m.Iccid == s.Iccid);
            if (hit is null) { merged.Add(s); continue; }
            hit.Number ??= s.Number; hit.Carrier ??= s.Carrier;
            if (hit.Slot is null or < 0) hit.Slot = s.Slot ?? hit.Slot;
            foreach (var src in s.Sources) hit.Sources.Add(src);
        }
        return merged;
    }

    public static Fact ToFact(string moduleId, Sim s) => PhoneFacts.Make(moduleId, SubArtifact, new Dictionary<string, string?>
    {
        ["iccid"] = s.Iccid,
        ["phone_number"] = s.Number,
        ["imsi"] = null, // not read by this query (siminfo has no IMSI column)
        ["carrier"] = s.Carrier,
        ["slot"] = s.Slot is >= 0 ? (s.Slot.Value + 1).ToString(System.Globalization.CultureInfo.InvariantCulture) : null, // 1-based, as the phone's own labels
        ["first_seen_utc"] = null, // siminfo keeps no insert time
        ["last_seen_utc"] = null,
        ["in_use_at_capture"] = s.Slot is null ? null : PhoneFacts.Bool(s.Slot >= 0),
        ["source"] = "adb shell",
        ["sources"] = string.Join("; ", s.Sources),
    });

    // 18 to 22 digits is an ICCID; anything else (blank, masked "8991…xxxx") is kept as the phone's text only when it still looks like a masked ICCID.
    private static string? Iccid(string? v)
    {
        v = v?.Trim();
        if (string.IsNullOrEmpty(v) || v == "NULL") return null;
        return IccidShape().IsMatch(v) ? v : MaskedIccid().IsMatch(v) ? v : null;
    }

    private static string? Number(string? v)
    {
        v = v?.Trim();
        return v is { Length: >= 3 and <= 24 } && PhoneShape().IsMatch(v) ? v : null;
    }

    private static int? Slot(string? v) => int.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) && n is >= -1 and <= 16 ? n : null;

    private static string? Pick(string line, string pattern) => Regex.Match(line, pattern) is { Success: true } m ? m.Groups[1].Value : null;

    private static string? Clean(string? s)
    {
        if (string.IsNullOrWhiteSpace(s) || s == "NULL") return null;
        s = s.Trim();
        if (s.Length > 128) s = s[..128];
        return new string(s.Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ? '?' : c).ToArray());
    }

    [GeneratedRegex(@"^[0-9A-Fa-f]{18,22}$")] private static partial Regex IccidShape();
    [GeneratedRegex(@"^[0-9A-Fa-f]{4,12}[xX*]{3,}[0-9A-Fa-f]*$")] private static partial Regex MaskedIccid();
    [GeneratedRegex(@"^[+0-9() \-]+$")] private static partial Regex PhoneShape();
}
