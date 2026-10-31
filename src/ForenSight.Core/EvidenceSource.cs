using System.Runtime.InteropServices;
using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>What a scan reads. A computer scan reads the machine ForenSight runs on (or a volume
/// attached to it); a device scan reads a phone over USB (Gateways #26 and #27). The registry filters
/// collectors by this exactly as it filters them by host OS, so a computer run never lists a phone
/// module and a phone run never lists a laptop one.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<TargetKind>))]
public enum TargetKind
{
    Computer = 0,
    AndroidDevice,
    IosDevice,
}

/// <summary>The kind of evidence a report describes. Serialized by name (docs/report-data-contract.md).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<EvidenceKind>))]
public enum EvidenceKind
{
    Computer = 0,
    AndroidPhone,
    iPhone,
}

/// <summary>
/// A phone named on the command line as <c>android:&lt;serial&gt;</c> or <c>ios:&lt;udid&gt;</c>.
/// The identifier is the transport's own id (the ADB serial, the lockdown UDID), passed to the sidecar
/// tool as ONE argv element — never interpolated into a shell string.
/// </summary>
public sealed record DeviceTarget(TargetKind Kind, string Identifier)
{
    public const string AndroidPrefix = "android:";
    public const string IosPrefix = "ios:";

    /// <summary>The CLI spelling, e.g. <c>android:R58N91XYZAB</c>. Also the scan's TargetPath.</summary>
    public override string ToString() => (Kind == TargetKind.IosDevice ? IosPrefix : AndroidPrefix) + Identifier;

    public EvidenceKind EvidenceKind => Kind == TargetKind.IosDevice ? EvidenceKind.iPhone : EvidenceKind.AndroidPhone;

    /// <summary>Parses <c>android:&lt;serial&gt;</c> / <c>ios:&lt;udid&gt;</c>. Returns null and an error
    /// sentence for anything else. The identifier is restricted to the characters real ADB serials,
    /// <c>host:port</c> network serials and UDIDs use, so it can never smuggle an option (<c>-s</c>) or a
    /// path into an argv slot.</summary>
    public static DeviceTarget? TryParse(string? spec, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(spec))
        {
            error = "a device is required, as android:<serial> or ios:<udid> (run 'triage devices' to list them).";
            return null;
        }
        spec = spec.Trim();
        TargetKind kind;
        string id;
        if (spec.StartsWith(AndroidPrefix, StringComparison.OrdinalIgnoreCase))
            (kind, id) = (TargetKind.AndroidDevice, spec[AndroidPrefix.Length..]);
        else if (spec.StartsWith(IosPrefix, StringComparison.OrdinalIgnoreCase))
            (kind, id) = (TargetKind.IosDevice, spec[IosPrefix.Length..]);
        else
        {
            error = $"'{spec}' is not a device. Use android:<serial> or ios:<udid> (run 'triage devices' to list them).";
            return null;
        }
        if (!IsSafeIdentifier(id))
        {
            error = $"'{id}' is not a valid device identifier: use the serial/UDID exactly as 'triage devices' prints it.";
            return null;
        }
        return new DeviceTarget(kind, id);
    }

    /// <summary>1-64 chars of [A-Za-z0-9._:-], not starting with '-'.</summary>
    public static bool IsSafeIdentifier(string? id) =>
        id is { Length: > 0 and <= 64 }
        && id[0] != '-'
        && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '-');
}

/// <summary>
/// The evidence a scan describes — carried in <see cref="ScanMetadata.EvidenceSource"/> and exported as
/// the one row of case.sqlite's <c>evidence_source</c> table. The SAME shape for a laptop and a phone,
/// so a later AI or cross-case query asks one question of every report (docs/schema/common-fields.md).
/// </summary>
/// <param name="Kind">Computer, AndroidPhone or iPhone.</param>
/// <param name="Model">Human model name ("Samsung Galaxy A54 5G", "iPhone 13"); the host name for a computer.</param>
/// <param name="Manufacturer">Vendor where known (Samsung, Apple).</param>
/// <param name="OsVersion">"Android 14", "iOS 18.1", or the host's OS description.</param>
/// <param name="Identifier">ADB serial, UDID, or the computer's machine name.</param>
/// <param name="ConnectedVia">How it was read: "USB (ADB)", "USB (lockdown backup)", "Live host".</param>
/// <param name="ExtractionType">"Logical" for every phone scan; "Live triage" / "Lab" for a computer.</param>
public sealed record EvidenceSource(
    EvidenceKind Kind,
    string? Model,
    string? Manufacturer,
    string? OsVersion,
    string? Identifier,
    string? ConnectedVia,
    string ExtractionType)
{
    /// <summary>The computer ForenSight is running on.</summary>
    public static EvidenceSource ForComputer(bool labMode) => new(
        EvidenceKind.Computer,
        Model: Environment.MachineName,
        Manufacturer: null,
        OsVersion: RuntimeInformation.OSDescription,
        Identifier: Environment.MachineName,
        ConnectedVia: "Live host",
        ExtractionType: labMode ? "Lab" : "Live triage");

    /// <summary>A phone known only by its id — filled in from its Device fact once collected.</summary>
    public static EvidenceSource ForDevice(DeviceTarget device) => new(
        device.EvidenceKind,
        Model: null,
        Manufacturer: null,
        OsVersion: null,
        Identifier: device.Identifier,
        ConnectedVia: device.Kind == TargetKind.IosDevice ? "USB (encrypted backup)" : "USB (ADB)",
        ExtractionType: "Logical");

    /// <summary>
    /// Fills the gaps from the phone's own <c>Device</c> fact (common-fields vocabulary: <c>model</c>,
    /// <c>manufacturer</c>, <c>os_version</c>, <c>connected_via</c>). For model, manufacturer and OS version the
    /// values the caller already supplied (discovery) win. <c>connected_via</c> is the exception: the FACT wins,
    /// because only the module knows how the phone was actually read ("ADB + Collector app v1.0" vs "USB (ADB)").
    /// A computer source is returned unchanged.
    /// </summary>
    public EvidenceSource EnrichFrom(IEnumerable<Fact> facts)
    {
        if (Kind == EvidenceKind.Computer)
            return this;
        var device = facts.FirstOrDefault(f =>
            f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) && f.SubArtifact == "Device");
        if (device is null)
            return this;
        string? Get(string key) => device.Fields.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;
        return this with
        {
            Model = Model ?? Get("model"),
            Manufacturer = Manufacturer ?? Get("manufacturer"),
            OsVersion = OsVersion ?? Get("os_version"),
            ConnectedVia = Get("connected_via") ?? ConnectedVia,
        };
    }
}

/// <summary>One phone seen on the USB bus by <c>triage devices</c> / the GUI Scope step.</summary>
/// <param name="Target">The id to pass to <c>triage scan --device</c>.</param>
/// <param name="State">"Ready", "Unauthorized", "Not trusted", "Offline", … — the transport's own state, worded for an operator.</param>
/// <param name="Ready">True when a scan can start now.</param>
/// <param name="Action">What the operator must do on the phone when not ready (e.g. "Unlock the iPhone and tap \"Trust\"").</param>
/// <param name="AirplaneMode">Android only, read once USB debugging is allowed; null when unknown.</param>
public sealed record ConnectedDevice(
    DeviceTarget Target,
    string? Model,
    string? Manufacturer,
    string? OsVersion,
    string State,
    bool Ready,
    string? Action,
    string ConnectedVia,
    bool? AirplaneMode = null);
