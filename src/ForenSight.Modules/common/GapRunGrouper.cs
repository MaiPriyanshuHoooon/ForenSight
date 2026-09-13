namespace ForenSight.Modules.Common;

/// <summary>
/// Splits one already-grouped bucket of items into RUNS by a gap in time, instead of a fixed
/// modulo-bucket. A fixed "seconds / N" bucket (the shape <c>UsnJrnlCollector.CollapseBursts</c>
/// used before this) can split ONE continuous act into several rows purely because it straddled a
/// bucket boundary — measured on the real Windows sweep, one `setupapi.dev.log` servicing pass
/// (14:39:37-14:41:20Z) split into seven burst rows this way. A gap-based run — start a new run
/// only when the time since the PREVIOUS item exceeds the threshold — reports that same pass as
/// one row, and is shared here so <c>UsnJrnlCollector</c>'s burst collapse and
/// <c>MftTimelineCollector</c>'s bulk-create aggregation (CLAUDE.md §2c) use the same rule rather
/// than two hand-rolled copies.
/// </summary>
internal static class GapRunGrouper
{
    /// <summary>Items are sorted by <paramref name="timeSeconds"/> first (callers may hand them in
    /// any order), then split wherever the gap to the previous item exceeds
    /// <paramref name="maxGapSeconds"/>. Every input item appears in exactly one run.</summary>
    public static IReadOnlyList<List<T>> SplitIntoRuns<T>(
        IReadOnlyList<T> items, Func<T, long> timeSeconds, long maxGapSeconds)
    {
        if (items.Count == 0)
            return Array.Empty<List<T>>();

        var sorted = items.OrderBy(timeSeconds).ToList();
        var runs = new List<List<T>> { new() { sorted[0] } };
        for (var i = 1; i < sorted.Count; i++)
        {
            if (timeSeconds(sorted[i]) - timeSeconds(sorted[i - 1]) <= maxGapSeconds)
                runs[^1].Add(sorted[i]);
            else
                runs.Add(new List<T> { sorted[i] });
        }
        return runs;
    }
}
