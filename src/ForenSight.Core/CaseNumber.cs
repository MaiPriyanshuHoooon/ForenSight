namespace ForenSight.Core;

/// <summary>
/// The single authority on what a valid case/incident number looks like. The CLI and the GUI both
/// require one and both validate it HERE — a rule duplicated on two surfaces is a rule that drifts,
/// and "the GUI rejected this but the CLI accepted it" is exactly the inconsistency an investigator
/// would later have to explain.
/// </summary>
public static class CaseNumber
{
    /// <summary>
    /// Characters that are illegal in a path segment on ANY supported host. The case number is
    /// echoed into report and export file names, so a value carrying one of these produces a broken
    /// or (worse) path-traversing name.
    ///
    /// Checked explicitly rather than via <see cref="Path.GetInvalidFileNameChars"/>, which returns
    /// only '/' and NUL on Unix — a case number typed on a Mac would then sail through and break on
    /// a Windows workstation later, which is the wrong place to discover it.
    /// </summary>
    public static readonly char[] IllegalCharacters = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];

    /// <summary>Human-readable list of the disallowed characters, spaced for legibility.</summary>
    public static string IllegalCharactersDisplay => string.Join("  ", IllegalCharacters);

    /// <summary>
    /// Returns null when <paramref name="value"/> is an acceptable case number, or a message
    /// explaining why it is not. Control characters are rejected alongside the explicit set: they
    /// are equally illegal in a file name and would be invisible in the UI.
    /// </summary>
    public static string? Validate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "A case number is required to continue.";

        if (value.IndexOfAny(IllegalCharacters) >= 0 || value.Any(char.IsControl))
            return $"Invalid format — these characters are not allowed:  {IllegalCharactersDisplay}";

        return null;
    }

    /// <summary>Convenience for callers that only need a yes/no.</summary>
    public static bool IsValid(string? value) => Validate(value) is null;
}
