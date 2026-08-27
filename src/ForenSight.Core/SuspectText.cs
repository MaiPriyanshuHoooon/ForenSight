namespace ForenSight.Core;

/// <summary>
/// Neutralises control characters and bidirectional overrides in text taken from a suspect-
/// controlled file before it becomes part of the evidence record.
///
/// This is not an XSS defence — facts reach the report template as a serialized JSON blob. It is
/// an evidence-document problem: an RTL override embedded in a torrent name, a recorded VeraCrypt
/// volume path or a Steam persona makes the report RENDER a string that differs from what is
/// actually on disk, inside a document meant to be court-defensible.
///
/// This lives in Core because ThumbnailStage (Core) and the Modules collectors both need it and
/// the project reference is one-directional. It replaces the two identical private copies that
/// previously sat in ZipEntryScanner and ThumbnailStage — torrent names, container paths and VM
/// config paths are the same trust class as archive entry names.
/// </summary>
public static class SuspectText
{
    /// <summary>Replaces every unsafe character with U+FFFD, or returns the input unchanged when
    /// it holds none (the overwhelmingly common case, so no allocation for it).</summary>
    public static string? Clean(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return value;

        foreach (var c in value)
            if (IsUnsafe(c))
                return new string(Array.ConvertAll(value.ToCharArray(), ch => IsUnsafe(ch) ? '�' : ch));
        return value;
    }

    private static bool IsUnsafe(char c) =>
        char.IsControl(c)
        || c is >= '​' and <= '‏'   // zero-width + LTR/RTL marks
        || c is >= '‪' and <= '‮'   // bidi embedding/override
        || c is >= '⁦' and <= '⁩';  // bidi isolates
}
