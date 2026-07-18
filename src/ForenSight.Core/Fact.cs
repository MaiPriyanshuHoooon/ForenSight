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
/// The four fixed UI.md severity tiers. Collectors never set this (they only ever produce
/// <see cref="FactClassification.SystemContextMetric"/> facts); the analyzer layer assigns it
/// when promoting a fact to <see cref="FactClassification.ThreatAnomaly"/>. Fixed set — never
/// add a tier ad hoc (UI.md §1). <see cref="CriticalCsam"/> is reserved for the separately
/// gated §7 CSAM module; no other analyzer may ever emit it (docs/gateways/keyword-hash.md §0.3).
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
public enum Severity
{
    Low = 0,
    Medium,
    High,
    CriticalCsam,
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
