using System.Text;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Per-network connection history from macOS's known-networks store.
///
/// `networksetup -listpreferredwirelessnetworks` gives SSIDs and nothing else. Everything that makes
/// a saved network forensically useful — when it was first added, when it was last joined, whether
/// the MACHINE auto-joined it or a PERSON chose it, and which other networks were in range at the
/// same time — lives only in this plist, root-readable, at a fixed OS location.
///
/// SCHEMA SOURCE: read off a real Sonoma+ host (2026-08-24). Top level is one entry per network,
/// keyed `wifi.network.ssid.&lt;SSID&gt;`; the SSID itself is also carried as raw bytes under `SSID`,
/// which is the copy this reads (an SSID containing a '.' would make the key ambiguous).
///
/// NOTE ON `AddedAt`: it is when the entry was written to THIS Mac's store — NOT a first-connection
/// time, which macOS does not record anywhere. A network joined on another Apple device and synced
/// over ("AddReason" = Cloud Sync) carries the ORIGINAL device's join timestamps alongside a much
/// later AddedAt, so AddedAt routinely post-dates the last join by years. Measured on a real host:
/// 12 of 64 networks, worst case 3.1 years. It is therefore surfaced as `first_seen_utc` (the normalized cross-OS key), named "seen" not "connected" because it is a record-creation event, not a join.
///
/// NOTE ON BSSID: the access point's hardware address is NOT in this store on that host — Apple no
/// longer retains a `BSSIDList` per known network. It is read when present and left empty otherwise,
/// never synthesised. `PrivateMACAddressEvaluationState` is about the Mac's OWN randomised client
/// address, not the AP's, and is deliberately not reported as a BSSID.
/// </summary>
internal static class MacWifiKnownNetworks
{
    // Fixed OS location — there is no Environment.SpecialFolder for /Library/Preferences.
    internal const string KnownNetworksPath = "/Library/Preferences/com.apple.wifi.known-networks.plist";
    private const string KeyPrefix = "wifi.network.ssid.";

    /// <summary>One saved network's history. Every field is optional — a network the store knows
    /// only by name still yields a record, with the unknown fields left null.</summary>
    internal sealed record WifiHistory(
        string Ssid,
        string? Bssid,
        DateTimeOffset? AddedToThisMacUtc,
        DateTimeOffset? AutoJoinedUtc,
        DateTimeOffset? UserJoinedUtc,
        string? SecurityType,
        string? AddReason,
        bool? Hidden,
        bool? AutoJoinDisabled,
        IReadOnlyList<string> CollocatedSsids,
        IReadOnlyList<int> Channels,
        int ChannelObservations)
    {
        /// <summary>The EARLIEST connection the store still evidences — the earlier of the two join
        /// timestamps. Derived from the joins, never from AddedAt, so it can never post-date
        /// <see cref="LastConnectedUtc"/>. It is an upper bound on the true first connection: the store
        /// keeps only the most recent system-join and the most recent user-join, so a network joined
        /// many times shows the older of those two, not its actual first ever join.</summary>
        public DateTimeOffset? EarliestConnectedUtc =>
            AutoJoinedUtc is null ? UserJoinedUtc
            : UserJoinedUtc is null ? AutoJoinedUtc
            : AutoJoinedUtc < UserJoinedUtc ? AutoJoinedUtc : UserJoinedUtc;

        /// <summary>The most recent join by either route.</summary>
        public DateTimeOffset? LastConnectedUtc =>
            AutoJoinedUtc is null ? UserJoinedUtc
            : UserJoinedUtc is null ? AutoJoinedUtc
            : AutoJoinedUtc > UserJoinedUtc ? AutoJoinedUtc : UserJoinedUtc;

        /// <summary>Earliest evidence THIS Mac holds of the network — the earlier of when its record
        /// was created here (<see cref="AddedToThisMacUtc"/>) and the earliest join the store still
        /// retains (<see cref="EarliestConnectedUtc"/>). Surfaced as the cross-OS `first_seen_utc`.
        /// Taking the MIN matters: for a Cloud-Sync'd network AddedAt is the sync time and can post-date
        /// the joins carried from the origin device by years, so using AddedAt alone would print a
        /// first-seen LATER than last_connected. The min is always &lt;= <see cref="LastConnectedUtc"/>
        /// (EarliestConnectedUtc already is, and AddedAt only pulls it earlier), so the column can never
        /// read backwards. For a locally-added network it is effectively the first connection.</summary>
        public DateTimeOffset? FirstSeenUtc =>
            AddedToThisMacUtc is null ? EarliestConnectedUtc
            : EarliestConnectedUtc is null ? AddedToThisMacUtc
            : AddedToThisMacUtc < EarliestConnectedUtc ? AddedToThisMacUtc : EarliestConnectedUtc;

        /// <summary>Which route produced that most recent join — the "was it auto-connected?" answer.
        /// A comparison of two recorded timestamps, not a judgement about the network.</summary>
        public string? ConnectMode =>
            LastConnectedUtc is null ? null
            : AutoJoinedUtc == LastConnectedUtc && UserJoinedUtc == LastConnectedUtc ? "auto-joined by system, same time as a user join"
            : AutoJoinedUtc == LastConnectedUtc ? "auto-joined by system"
            : "joined by user";
    }

    /// <summary>Every distinct key seen across all entries on the last <see cref="Read"/>. Disclosed in
    /// the footprint log so "macOS does not store X" is a checkable claim about THIS host's schema
    /// rather than an assertion, and so a future macOS adding a key is noticed instead of ignored.</summary>
    public static IReadOnlyCollection<string> LastSeenKeys { get; private set; } = Array.Empty<string>();

    /// <summary>Reads the store. Returns an empty map when the file is absent or unreadable (it is
    /// root-only, so an unprivileged scan lands here) — the caller discloses which happened.</summary>
    public static IReadOnlyDictionary<string, WifiHistory> Read(string path = KnownNetworksPath)
    {
        var result = new Dictionary<string, WifiHistory>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(path))
            return result;

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream)) is not Dictionary<string, object?> root)
            return result;

        var seenKeys = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var (key, value) in root)
        {
            if (value is not Dictionary<string, object?> entry)
                continue;
            foreach (var entryKey in entry.Keys)
                seenKeys.Add(entryKey);
            if (entry.GetValueOrDefault("__OSSpecific__") is Dictionary<string, object?> os)
                foreach (var osKey in os.Keys)
                    seenKeys.Add("__OSSpecific__." + osKey);
            var ssid = ResolveSsid(key, entry);
            if (ssid is null)
                continue;
            result[ssid] = ReadEntry(ssid, entry);
        }
        LastSeenKeys = seenKeys;
        return result;
    }

    /// <summary>Prefers the raw `SSID` bytes over the dictionary key: an SSID containing a '.' makes
    /// the `wifi.network.ssid.&lt;name&gt;` key ambiguous, the byte copy never is.</summary>
    internal static string? ResolveSsid(string key, Dictionary<string, object?> entry)
    {
        if (entry.GetValueOrDefault("SSID") is byte[] { Length: > 0 } bytes)
        {
            var decoded = Encoding.UTF8.GetString(bytes);
            if (decoded.Length > 0)
                return decoded;
        }
        return key.StartsWith(KeyPrefix, StringComparison.Ordinal) ? key[KeyPrefix.Length..] : null;
    }

    internal static WifiHistory ReadEntry(string ssid, Dictionary<string, object?> entry)
    {
        var osSpecific = entry.GetValueOrDefault("__OSSpecific__") as Dictionary<string, object?>;

        var collocated = new List<string>();
        if (osSpecific?.GetValueOrDefault("CollocatedGroup") is List<object?> group)
            foreach (var member in group)
                if (DecodeCollocated(member as string) is { } name)
                    collocated.Add(name);

        // Two different numbers: the DISTINCT channels the network was seen on, and how many
        // observations the OS recorded. The raw count is the only activity-volume signal this store
        // carries — it is NOT a join count, and is reported under its own name so it cannot be read
        // as one.
        var channels = new List<int>();
        var seenChannels = new HashSet<int>();
        var observations = 0;
        if (osSpecific?.GetValueOrDefault("ChannelHistory") is List<object?> history)
            foreach (var hop in history)
                if (hop is Dictionary<string, object?> h && h.GetValueOrDefault("Channel") is long channel)
                {
                    observations++;
                    if (seenChannels.Add((int)channel))
                        channels.Add((int)channel);
                }

        return new WifiHistory(
            ssid,
            ReadBssid(entry),
            Date(entry, "AddedAt"),
            Date(entry, "JoinedBySystemAt"),
            Date(entry, "JoinedByUserAt"),
            entry.GetValueOrDefault("SupportedSecurityTypes") as string,
            entry.GetValueOrDefault("AddReason") as string,
            entry.GetValueOrDefault("Hidden") as bool?,
            osSpecific?.GetValueOrDefault("TemporarilyDisabled") as bool?,
            collocated,
            channels,
            observations);
    }

    /// <summary>Read only where the OS actually stored one — never derived from anything else.</summary>
    private static string? ReadBssid(Dictionary<string, object?> entry)
    {
        if (entry.GetValueOrDefault("BSSID") is string direct && direct.Length > 0)
            return direct;
        if (entry.GetValueOrDefault("BSSIDList") is List<object?> list)
            foreach (var item in list)
                if (item is Dictionary<string, object?> d && d.GetValueOrDefault("BSSID") is string bssid && bssid.Length > 0)
                    return bssid;
        return null;
    }

    /// <summary>`CollocatedGroup` members are `wifi.ssid.&lt;hex&gt;` — the hex is the SSID's bytes.
    /// These name the other networks in range at the same place, which is what makes them worth
    /// decoding: they place the machine, without needing the AP's hardware address.</summary>
    internal static string? DecodeCollocated(string? member)
    {
        const string prefix = "wifi.ssid.";
        if (member is null || !member.StartsWith(prefix, StringComparison.Ordinal))
            return null;
        var hex = member[prefix.Length..];
        if (hex.Length == 0 || hex.Length % 2 != 0)
            return null;
        try
        {
            return Encoding.UTF8.GetString(Convert.FromHexString(hex));
        }
        catch (FormatException)
        {
            return null; // Not hex after all — report nothing rather than a mangled name.
        }
    }

    private static DateTimeOffset? Date(Dictionary<string, object?> entry, string key) =>
        entry.GetValueOrDefault(key) switch
        {
            DateTimeOffset d => d,
            DateTime d => new DateTimeOffset(d, TimeSpan.Zero),
            _ => null,
        };
}
