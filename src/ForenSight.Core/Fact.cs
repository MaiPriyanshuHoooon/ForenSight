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
/// One structured fact emitted by a collector. Carries the named sub-artifact it
/// came from (e.g. "USB History"), its §6.1 classification, and free-form
/// key/value fields. No scoring, no severity — facts only.
/// </summary>
/// <param name="ModuleId">Id of the collector that produced this (e.g. "crossplatform.osmetrics").</param>
/// <param name="SubArtifact">Named sub-artifact within the parent module (e.g. "USB History", "Installed Apps").</param>
/// <param name="Classification">§6.1 raw category. Collectors default to <see cref="FactClassification.SystemContextMetric"/>.</param>
/// <param name="Fields">Ordered key/value fields for this fact. Values may be null.</param>
public sealed record Fact(
    string ModuleId,
    string SubArtifact,
    FactClassification Classification,
    IReadOnlyDictionary<string, string?> Fields);
