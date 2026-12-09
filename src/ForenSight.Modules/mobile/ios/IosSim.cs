using System.Globalization;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// SIM Cards from the backup: one row per ICCID across CellularUsage.db (subscriber_info: ICCID, number, last update, slot), the telephony preferences
/// (com.apple.commcenter.plist: per-SIM wallet with IMSI and number, the active-SIM list, data and voice SIM) and com.apple.commcenter.shared.plist (default voice slot,
/// line number). Decoded facts only: a SIM that is no longer in the phone is still listed, which is the point.
/// </summary>
internal static class IosSim
{
    public const string Sub = "SIM Cards";
    private const string Wireless = "WirelessDomain";
    private const string Db = "Library/Databases/CellularUsage.db";
    private const string CommCenter = "Library/Preferences/com.apple.commcenter.plist";
    private const string Shared = "Library/Preferences/com.apple.commcenter.shared.plist";

    private sealed class Row
    {
        public string Iccid = "";
        public string? Number, Imsi, Network, Slot;
        public double? LastUpdate;
        public bool Active;
        public int Records;
        public SortedSet<string> Files = new(StringComparer.Ordinal);
    }

    /// <summary>Lockdown's SIMStatus (kCTSIMSupportSIMStatusReady and kin) in the words Android's gsm.sim.state uses; unrecognised text passes through, absence stays null.</summary>
    internal static string? LockdownState(string? raw) => raw switch
    {
        null or "" => null,
        _ when raw.EndsWith("Ready", StringComparison.Ordinal) => "READY",
        _ when raw.Contains("NotInserted", StringComparison.Ordinal) || raw.Contains("NoSIM", StringComparison.Ordinal) => "ABSENT",
        _ when raw.Contains("PINLocked", StringComparison.Ordinal) => "PIN_REQUIRED",
        _ when raw.Contains("PUKLocked", StringComparison.Ordinal) => "PUK_REQUIRED",
        _ => raw,
    };

    private static string Digits(string? s) => new((s ?? "").Where(char.IsDigit).ToArray());

    /// <summary>"40410" as "404-10" (mobile country code, network code); null for any other shape.</summary>
    internal static string? Plmn(string? raw) => raw is { Length: 5 or 6 } && raw.All(char.IsDigit) ? raw[..3] + "-" + raw[3..] : null;

    public static (List<Fact> Facts, string Disclosure, string? State) Read(IosBackup backup, string moduleId, CancellationToken ct = default)
    {
        var rows = new Dictionary<string, Row>(StringComparer.Ordinal);
        var notes = new List<string>();
        // ICCIDs are trimmed, upper-cased and stripped of the trailing F pad so the same SIM merges across sources
        static string Norm(string iccid) => iccid.Trim().ToUpperInvariant().TrimEnd('F');
        Row Get(string raw) { var iccid = Norm(raw); return rows.TryGetValue(iccid, out var r) ? r : rows[iccid] = new Row { Iccid = iccid }; }
        long dbRows = 0, dbNoIccid = 0;

        // ---- CellularUsage.db ----
        if (IosOsFiles.Database(backup, Wireless, Db, "SIM cards (CellularUsage.db)", notes, ct) is { } conn)
            using (conn)
                try
                {
                    IosParsers.RequireTables(conn, "subscriber_info");
                    var cols = IosParsers.Columns(conn, "subscriber_info");
                    if (!cols.Contains("subscriber_id"))
                        notes.Add("CellularUsage.db: subscriber_info has no subscriber_id column, not read");
                    else
                    {
                        string C(string c) => cols.Contains(c) ? c : "NULL";
                        using var cmd = conn.CreateCommand();
                        cmd.CommandText = $"SELECT subscriber_id, {C("subscriber_mdn")}, {C("last_update_time")}, {C("slot_id")} FROM subscriber_info";
                        using var r = cmd.ExecuteReader();
                        while (r.Read())
                        {
                            ct.ThrowIfCancellationRequested();
                            dbRows++;
                            if (IosOsFiles.Cell(r, 0) is not { } iccid)
                            {
                                dbNoIccid++;
                                continue;
                            }
                            var row = Get(iccid);
                            row.Records++;
                            row.Files.Add("CellularUsage.db");
                            row.Number ??= IosOsFiles.Cell(r, 1);
                            row.Slot ??= IosOsFiles.Cell(r, 3);
                            if (IosOsFiles.Num(r, 2) is { } t && t > (row.LastUpdate ?? 0))
                                row.LastUpdate = t;
                        }
                        var missing = new[] { "subscriber_mdn", "last_update_time", "slot_id" }.Where(c => !cols.Contains(c)).ToList();
                        if (missing.Count > 0)
                            notes.Add($"CellularUsage.db: column(s) missing: {string.Join(", ", missing)} (those fields are empty)");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    notes.Add($"CellularUsage.db: failed ({ex.GetType().Name}: {ex.Message})");
                }

        // ---- com.apple.commcenter.plist ----
        string? voiceIccid = null, dataIccid = null, lastKnown = null, bundle = null, lineNumber = null;
        long walletEntries = 0, activeEntries = 0;
        bool multiPresent = false, listPresent = false;
        if (IosOsFiles.Plist(backup, Wireless, CommCenter, "SIM cards (commcenter.plist)", notes) is { } cc)
        {
            bundle = IosOsFiles.Text(cc.GetValueOrDefault("CarrierBundleName"));
            lastKnown = IosOsFiles.Text(cc.GetValueOrDefault("LastKnownICCID"));
            lineNumber = IosOsFiles.Text(cc.GetValueOrDefault("PhoneNumber"));
            if (cc.GetValueOrDefault("PersonalWallet") is Dictionary<string, object?> wallet)
                foreach (var (iccid, v) in wallet)
                {
                    if (v is not Dictionary<string, object?> w)
                        continue;
                    walletEntries++;
                    var row = Get(iccid);
                    row.Records++;
                    row.Files.Add("com.apple.commcenter.plist");
                    var ent = w.GetValueOrDefault("CarrierEntitlements") as Dictionary<string, object?>;
                    var sub = w.GetValueOrDefault("SubscriptionConfiguration") as Dictionary<string, object?>;
                    row.Imsi ??= IosOsFiles.Text(w.GetValueOrDefault("homeIMSI")) ?? IosOsFiles.Text(ent?.GetValueOrDefault("lastGoodImsi")) ?? IosOsFiles.Text(sub?.GetValueOrDefault("IMSI"));
                    row.Number ??= IosOsFiles.Text((w.GetValueOrDefault("phonebook") as Dictionary<string, object?>)?.GetValueOrDefault("CopiedSIMPhoneNumber"));
                    row.Network ??= Plmn(IosOsFiles.Text((w.GetValueOrDefault("SimDeactivationInfo") as Dictionary<string, object?>)?.GetValueOrDefault("LastRegisteredNetworkPlmn")));
                }
            if (cc.GetValueOrDefault("kLocalMultiSimPreferencesKey") is Dictionary<string, object?> multi)
            {
                multiPresent = true;
                listPresent = multi.GetValueOrDefault("kActiveSimIdListKey") is List<object?>;
                voiceIccid = IosOsFiles.Text(multi.GetValueOrDefault("kVoiceSimIccidKey")) is { } v ? Norm(v) : null;
                dataIccid = IosOsFiles.Text(multi.GetValueOrDefault("kDataSimIccidKey"));
                foreach (var item in (multi.GetValueOrDefault("kActiveSimIdListKey") as List<object?>)?.OfType<Dictionary<string, object?>>() ?? Enumerable.Empty<Dictionary<string, object?>>())
                    if (IosOsFiles.Text(item.GetValueOrDefault("kActiveSimIdIccidKey")) is { } iccid)
                    {
                        activeEntries++;
                        var row = Get(iccid);
                        row.Active = true;
                        row.Records++;
                        row.Files.Add("com.apple.commcenter.plist");
                        row.Number ??= IosOsFiles.Text(item.GetValueOrDefault("kActiveSimIdPhNumKey"));
                    }
            }
            if (lastKnown is not null)
            {
                var known = Get(lastKnown);
                if (known.Files.Add("com.apple.commcenter.plist"))
                    known.Records++;
                lastKnown = known.Iccid;
            }
        }

        // ---- com.apple.commcenter.shared.plist ----
        string? voiceSlot = null;
        if (IosOsFiles.Plist(backup, "HomeDomain", Shared, "SIM cards (commcenter.shared.plist)", notes) is { } sh)
            voiceSlot = sh.GetValueOrDefault("UserDefaultVoiceSlot") is long slot ? slot.ToString(CultureInfo.InvariantCulture) : null;

        // the carrier bundle and the line number are single values for the phone, so they name a SIM only when exactly one SIM is active (a dual-SIM or eSIM phone gets neither)
        foreach (var row in rows.Values.Where(r => r.Active))
        {
            if (activeEntries == 1)
            {
                row.Network ??= Plmn(bundle);
                if (row.Number is null && Digits(lineNumber).Length > 0)
                    row.Number = lineNumber;
            }
            if (row.Slot is null && row.Iccid == voiceIccid)
                row.Slot = voiceSlot;
        }

        var facts = rows.Values.OrderByDescending(r => r.Active).ThenByDescending(r => r.LastUpdate ?? 0).ThenBy(r => r.Iccid, StringComparer.Ordinal).Select(r =>
            PhoneFacts.Make(moduleId, Sub, new Dictionary<string, string?>
            {
                ["iccid"] = r.Iccid,
                ["phone_number"] = r.Number,
                ["imsi"] = r.Imsi,
                ["carrier"] = r.Network is null ? null : "Network code " + r.Network,
                ["slot"] = r.Slot,
                ["first_seen_utc"] = null,
                ["last_seen_utc"] = PhoneFacts.FromAppleTime(r.LastUpdate),
                ["in_use_at_capture"] = PhoneFacts.Bool(r.Active),
                ["record_count"] = r.Records.ToString(CultureInfo.InvariantCulture),
                ["source"] = IosParsers.Source,
                ["sources"] = string.Join("; ", r.Files),
            })).ToList();

        // READY when the active list names a SIM, ABSENT only when the multi-SIM record is present with an empty list; missing keys say nothing
        var state = activeEntries > 0 ? "READY" : multiPresent && listPresent ? "ABSENT" : null;
        var line = $"iPhone SIM cards: {facts.Count:N0} SIM{(facts.Count == 1 ? "" : "s")} (one row per ICCID) — CellularUsage.db {dbRows:N0} subscriber row{(dbRows == 1 ? "" : "s")}{(dbNoIccid > 0 ? $" ({dbNoIccid:N0} with no ICCID, left out)" : "")}, " +
                   $"commcenter.plist {walletEntries:N0} wallet entr{(walletEntries == 1 ? "y" : "ies")} and {activeEntries:N0} active SIM{(activeEntries == 1 ? "" : "s")}, commcenter.shared.plist read for the default voice slot. " +
                   "No source in the backup records when a SIM was first inserted, so first_seen_utc stays empty; last_seen_utc is CellularUsage.db's last update for the subscriber. The carrier is the network code the SIM last registered on, not a name." +
                   (notes.Count > 0 ? " " + string.Join("; ", notes) + "." : "");
        return (facts, line, state);
    }
}
