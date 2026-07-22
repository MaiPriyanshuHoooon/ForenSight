using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>
/// The §6.1 backend data separation. A collector tags every fact as one of
/// exactly two raw categories; collectors NEVER score. The analyzer layer later
/// promotes specific <see cref="SystemContextMetric"/> results to
/// <see cref="ThreatAnomaly"/> — that judgment call is not a collector's job.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<FactClassification>))]
public enum FactClassification
{
    /// <summary>Immutable baseline context (System UUID, IP maps, install date, normal user list).</summary>
    SystemContextMetric = 0,

    /// <summary>Failed a heuristic threshold / risk flag. Set by analyzers, not collectors.</summary>
    ThreatAnomaly,
}

/// <summary>
/// The four fixed UI.md severity TIERS (Low / Medium / High / Critical). Collectors never set
/// this (they only ever produce <see cref="FactClassification.SystemContextMetric"/> facts); the
/// analyzer layer assigns it when promoting a fact to <see cref="FactClassification.ThreatAnomaly"/>.
/// Fixed set — never add a fifth tier ad hoc (UI.md §1).
///
/// <see cref="CriticalCsam"/>, <see cref="CriticalFde"/>, and <see cref="CriticalIoc"/> are three
/// distinct FINDING CLASSES on the SAME (fourth) Critical UI tier — not a fifth tier
/// (docs/gateways/encryption-fde.md §6 Q4, docs/gateways/live-ioc.md §6 Q3, UI.md §1): all three
/// render with the Critical color, but stay separable in the report/charts. <see cref="CriticalCsam"/>
/// stays reserved for the separately gated §7 CSAM module (docs/gateways/keyword-hash.md §0.3);
/// <see cref="CriticalFde"/> is emitted only by the Encryption/FDE severity layer for active
/// full-disk encryption / a running encryptor on-scene (docs/gateways/encryption-fde.md §5 #5);
/// <see cref="CriticalIoc"/> is emitted only by the Live IoC severity layer for a LIVE, ESTABLISHED
/// indicator match — a known-bad process image hash that is CURRENTLY RUNNING, or a socket
/// connection to a known-bad C2 endpoint whose state is ESTABLISHED (docs/gateways/live-ioc.md §6
/// Q3). A dormant/on-disk-only indicator match stays High, never CriticalIoc. No other analyzer
/// may emit any of the three.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
public enum Severity
{
    Low = 0,
    Medium,
    High,
    CriticalCsam,
    CriticalFde,
    CriticalIoc,
}

/// <summary>
/// One structured fact emitted by a collector or analyzer. Carries the named sub-artifact it
/// came from (e.g. "USB History"), its §6.1 classification, and free-form key/value fields.
/// Collectors never score — <paramref name="Severity"/> stays null for every collector-emitted
/// fact. The first analyzer (docs/gateways/keyword-hash.md) is what actually sets it, only ever
/// alongside <see cref="FactClassification.ThreatAnomaly"/> (docs/report-data-contract.md
/// "Known schema gap" note — this is that follow-up).
/// </summary>
/// <param name="ModuleId">Id of the collector/analyzer that produced this (e.g. "crossplatform.osmetrics").</param>
/// <param name="SubArtifact">Named sub-artifact within the parent module (e.g. "USB History", "Installed Apps").</param>
/// <param name="Classification">§6.1 raw category. Collectors default to <see cref="FactClassification.SystemContextMetric"/>.</param>
/// <param name="Fields">Ordered key/value fields for this fact. Values may be null.</param>
/// <param name="Severity">Null for every collector fact. Set only by an analyzer's scored finding.</param>
public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields,
    Severity? Severity = null);
