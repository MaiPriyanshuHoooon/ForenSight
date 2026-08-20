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
    /// Names Windows refuses as a path segment whatever the extension — a folder called "CON" or
    /// "LPT1" cannot be created there. Rejected on every host for the same reason the character set
    /// above is: the case number is typed once and the report folder may be opened anywhere.
    /// </summary>
    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    /// <summary>
    /// Returns null when <paramref name="value"/> is an acceptable case number, or a message
    /// explaining why it is not. Control characters are rejected alongside the explicit set: they
    /// are equally illegal in a file name and would be invisible in the UI.
    ///
    /// Since the case number now NAMES A DIRECTORY under --output (see
    /// <see cref="ScanRunner"/>), the remaining non-character ways a string can fail as a path
    /// segment are rejected here too — this is the one place both surfaces consult, so a rule added
    /// here cannot be missing from the other. Chiefly "." and "..", which carry no illegal character
    /// at all yet would have made the case folder resolve to the output directory itself or to its
    /// PARENT — a write outside --output, which §3 forbids outright.
    /// </summary>
    public static string? Validate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "A case number is required to continue.";

        if (value.IndexOfAny(IllegalCharacters) >= 0 || value.Any(char.IsControl))
            return $"Invalid format — these characters are not allowed:  {IllegalCharactersDisplay}";

        var trimmed = value.Trim();

        if (trimmed.All(c => c == '.'))
            return "A case number cannot be '.' or '..' — it names the folder the report is written into.";

        // Windows silently strips a trailing dot/space from a path segment, so "2026-CF-42." would
        // create a folder the operator can no longer address by the name they typed.
        if (trimmed.EndsWith('.'))
            return "A case number cannot end with '.' — it names the folder the report is written into.";

        if (ReservedDeviceNames.Contains(trimmed))
            return $"'{trimmed}' is a reserved device name and cannot be used as a folder name.";

        return null;
    }

    /// <summary>
    /// The case number as a single, safe path segment — what the report folder is actually named.
    /// Only ever call this on a value <see cref="Validate"/> has already accepted.
    /// </summary>
    public static string ToFolderName(string value) => value.Trim();

    /// <summary>Convenience for callers that only need a yes/no.</summary>
    public static bool IsValid(string? value) => Validate(value) is null;
}
