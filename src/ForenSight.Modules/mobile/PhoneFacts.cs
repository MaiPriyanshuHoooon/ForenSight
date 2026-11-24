using System.Globalization;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// Shared building blocks for Android and iPhone facts, so both platforms speak the vocabulary in
/// docs/manual/12-data-formats.md: one way to write a UTC instant, a direction, a counterpart.
/// </summary>
internal static class PhoneFacts
{
    public const string Messages = "Messages";
    public const string CallLog = "Call Log";
    public const string WhatsAppMessages = "WhatsApp Messages";
    public const string WhatsAppCalls = "WhatsApp Calls";
    public const string Contacts = "Contacts";
    public const string Calendar = "Calendar";
    public const string InstalledApplications = "Installed Applications";
    public const string AppUsage = "App Usage";
    public const string Accounts = "Accounts";
    public const string Interactions = "Contact Interactions";
    public const string Notes = "Notes";
    public const string Photos = "Photos";
    public const string Media = "Media";
    public const string BluetoothDevices = "Bluetooth Devices";
    public const string Device = "Device";
    public const string BrowsingHistory = "Browsing History";
    public const string CrashLogs = "Crash Logs";
    public const string ShutdownDelays = "Shutdown Delays";
    public const string RunningProcesses = "Running Processes";
    public const string AppInstallHistory = "App Install History";
    public const string ActivationHistory = "Activation History";
    public const string ProcessActivity = "Process Activity";
    public const string UnifiedLogEvents = "iPhone Unified Log Events";

    /// <summary>One collector fact. Severity is never set here (collectors never score).</summary>
    public static Fact Make(string moduleId, string subArtifact, Dictionary<string, string?> fields) =>
        new(moduleId, subArtifact, FactClassification.SystemContextMetric, fields);

    /// <summary>ISO-8601 UTC with a Z, second precision — the form every other collector writes.</summary>
    public static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>Android epoch milliseconds → UTC; null for 0/negative/absurd values (a "never" sentinel is not a date).</summary>
    public static string? FromUnixMs(long? ms) =>
        ms is > 0 and < 32503680000000 ? Utc(DateTimeOffset.FromUnixTimeMilliseconds(ms.Value)) : null;

    public static string? FromUnixSeconds(long? s) =>
        s is > 0 and < 32503680000 ? Utc(DateTimeOffset.FromUnixTimeSeconds(s.Value)) : null;

    /// <summary>The 2001-01-01 epoch Apple's Core Data and iOS databases use.</summary>
    public static readonly DateTimeOffset AppleEpoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Apple Core Data time → UTC. sms.db stores nanoseconds since 2001 on iOS 11+, seconds before;
    /// a value above 1e12 can only be nanoseconds (1e12 seconds is 31,000 years).</summary>
    public static string? FromAppleTime(double? value)
    {
        if (value is not { } v || v <= 0 || double.IsNaN(v) || double.IsInfinity(v))
            return null;
        var seconds = v > 1e12 ? v / 1e9 : v;
        if (seconds > 3.2e10)
            return null;
        return Utc(AppleEpoch.AddSeconds(seconds));
    }

    /// <summary>The join key a contact, message and call share — <see cref="Common.JoinKeys.Counterpart"/>, the same
    /// normaliser the correlation engine links them with.</summary>
    public static string? AddressKey(string? address) => Common.JoinKeys.Counterpart(address);

    public static string Bool(bool b) => b ? "true" : "false";

    public static string? Join(IEnumerable<string?>? values)
    {
        if (values is null)
            return null;
        var joined = string.Join("; ", values.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct(StringComparer.Ordinal));
        return joined.Length > 0 ? joined : null;
    }

    /// <summary>Fills <c>counterpart_name</c> on Messages and Call Log rows from the address book, without
    /// overwriting a name the source already carried. Returns the number of rows named.</summary>
    public static int NameCounterparts(List<Fact> facts, IReadOnlyDictionary<string, string> namesByKey)
    {
        if (namesByKey.Count == 0)
            return 0;
        var named = 0;
        for (var i = 0; i < facts.Count; i++)
        {
            var f = facts[i];
            if (f.SubArtifact is not (Messages or CallLog or WhatsAppMessages or WhatsAppCalls))
                continue;
            if (f.Fields.TryGetValue("counterpart_name", out var existing) && !string.IsNullOrEmpty(existing))
                continue;
            if (AddressKey(f.Fields.GetValueOrDefault("counterpart")) is not { } key || !namesByKey.TryGetValue(key, out var name))
                continue;
            var fields = new Dictionary<string, string?>(f.Fields) { ["counterpart_name"] = name };
            facts[i] = f with { Fields = fields };
            named++;
        }
        return named;
    }

    /// <summary>Contact name per address key, from Contacts facts (<c>phone_numbers</c>, <c>emails</c>).</summary>
    public static Dictionary<string, string> ContactIndex(IEnumerable<Fact> contacts)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var c in contacts)
        {
            if (c.Fields.GetValueOrDefault("name") is not { Length: > 0 } name)
                continue;
            foreach (var field in new[] { "phone_numbers", "emails" })
                foreach (var a in (c.Fields.GetValueOrDefault(field) ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    if (AddressKey(a) is { } key)
                        map.TryAdd(key, name);
        }
        return map;
    }
}
