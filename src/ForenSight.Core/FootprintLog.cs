using System.Collections.Concurrent;
using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>Category of an unavoidable side effect, for the report footprint disclosure (§0.2, §4).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<FootprintKind>))]
public enum FootprintKind
{
    CliChild,
    Elevation,
    Network,
    Other,

    /// <summary>A read-only mount/unmount of target state (Gateway #11 amendment §10 Q4).</summary>
    TargetMount,
}

/// <summary>An immutable record of one unavoidable side effect the tool caused on the host.</summary>
/// <param name="TimestampUtc">When it happened.</param>
/// <param name="Kind">What kind of side effect.</param>
/// <param name="ModuleId">The module that caused it.</param>
/// <param name="Detail">Human-readable specifics (spawned PID, elevation used, volume handle opened, CLI child + args).</param>
public sealed record FootprintEntry(
    DateTimeOffset TimestampUtc,
    FootprintKind Kind,
    string ModuleId,
    string Detail);

/// <summary>
/// Append-only, thread-safe log of unavoidable side effects (spawned PIDs, elevation
/// used, raw-volume handle opens, CLI children). True zero-footprint is not always
/// achievable; Planning.md §4 requires we disclose what we do cause rather than pretend
/// otherwise. Collectors call <see cref="Record"/>; the report embeds <see cref="Snapshot"/>.
/// In-memory only — never written to the target.
/// </summary>
public sealed class FootprintLog
{
    private readonly ConcurrentQueue<FootprintEntry> _entries = new();

    /// <summary>Append one side-effect entry. Safe to call from any collector thread.</summary>
    public void Record(FootprintKind kind, string moduleId, string detail) =>
        _entries.Enqueue(new FootprintEntry(DateTimeOffset.UtcNow, kind, moduleId, detail));

    /// <summary>Re-appends an entry recorded elsewhere (phone discovery before the scan), keeping its original time.</summary>
    public void Append(FootprintEntry entry) => _entries.Enqueue(entry);

    /// <summary>A point-in-time copy of all entries recorded so far, in order.</summary>
    public IReadOnlyList<FootprintEntry> Snapshot() => _entries.ToArray();
}
