namespace ForenSight.Modules.Common;

/// <summary>
/// D3: bounded Unix-epoch conversions for values read off suspect-controlled sources (SQLite rows,
/// registry strings, raw binary records, on-disk filesystem metadata). An unguarded
/// <c>DateTimeOffset.FromUnixTime*</c> throws <see cref="ArgumentOutOfRangeException"/> on a value
/// outside the representable range, and when that throw happens mid-row-loop the caller's enclosing
/// catch (typically <c>SubArtifactRunner</c>, at the SUB-ARTIFACT level) discards every OTHER row in
/// the same batch along with the one bad value (see the Firefox <c>moz_cookies.expiry</c> case,
/// commit d81b5e2). Every conversion here degrades an out-of-range or non-positive value to null
/// instead — the row and the artifact survive; only that one field is unset.
/// </summary>
internal static class EpochTime
{
    private static readonly long MinSeconds = DateTimeOffset.MinValue.ToUnixTimeSeconds();
    private static readonly long MaxSeconds = DateTimeOffset.MaxValue.ToUnixTimeSeconds();
    private static readonly long MinMilliseconds = DateTimeOffset.MinValue.ToUnixTimeMilliseconds();
    private static readonly long MaxMilliseconds = DateTimeOffset.MaxValue.ToUnixTimeMilliseconds();

    /// <summary>Unix seconds to a UTC instant, or null when non-positive or unrepresentable.</summary>
    public static DateTimeOffset? FromUnixSeconds(long seconds) =>
        seconds > 0 && seconds >= MinSeconds && seconds <= MaxSeconds
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    /// <summary>Unix milliseconds to a UTC instant, or null when non-positive or unrepresentable.</summary>
    public static DateTimeOffset? FromUnixMilliseconds(long milliseconds) =>
        milliseconds > 0 && milliseconds >= MinMilliseconds && milliseconds <= MaxMilliseconds
            ? DateTimeOffset.FromUnixTimeMilliseconds(milliseconds)
            : null;

    /// <summary>Seconds + sub-second milliseconds (auditd's <c>sec.msec</c>) as one instant. Bounds
    /// <paramref name="seconds"/> BEFORE the <c>* 1000L</c> multiply, so a huge parsed value cannot
    /// overflow a long before the range check is ever reached.</summary>
    public static DateTimeOffset? FromUnixSecondsAndMilliseconds(long seconds, int extraMilliseconds) =>
        seconds > 0 && seconds <= (MaxMilliseconds - extraMilliseconds) / 1000
            ? FromUnixMilliseconds(seconds * 1000L + extraMilliseconds)
            : null;

    // Formatting deliberately stays at the CALL SITES. This type guards the range and nothing else:
    // the tree emits two ISO shapes -- DateTimeOffset.ToString("O") ("+00:00", ~96 sites) and
    // .UtcDateTime.ToString("O") ("Z", ~28) -- and a shared Iso() helper would have to pick one,
    // silently rewriting the other group's emitted field. That is a schema change to shipped report
    // output, not a refactor; a first draft here did exactly that to four collectors and was caught
    // only by a pre-existing TCC assertion. Each caller keeps the shape it already had.
}
