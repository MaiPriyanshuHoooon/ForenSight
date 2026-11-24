namespace ForenSight.Modules.Common;

/// <summary>Which host OS a catalog rule applies to. "Any" runs on every OS (mainly the
/// Root=Removable rules, since a removable volume's contents aren't tied to the host).</summary>
internal enum RuleOs { Any, Windows, MacOS, Linux }

/// <summary>Where a rule's directory root resolves from (docs/decisions/file-category.md §4
/// "rootAnchor" concept, expressed as a kind + relative path rather than a raw SpecialFolder
/// enum — .NET's SpecialFolder mapping on macOS follows XDG conventions, not ~/Library, so a
/// home-relative path built the same way ChromiumBrowserCollector/BrowserHomes already do is
/// the only thing that resolves correctly on every OS).</summary>
internal enum RuleRoot
{
    /// <summary>Relative to each resolved user home directory (elevation-split via BrowserHomes).</summary>
    Home,
    /// <summary>Relative to a fixed OS-level location (SystemBase), never a per-user path.</summary>
    System,
    /// <summary>Applied against every removable/external volume's own root (DriveInfo intake).</summary>
    Removable,
}

/// <summary>What kind of directory entry a FileMask matches against.</summary>
internal enum RuleEntryKind { File, Directory }

/// <summary>
/// One catalog rule: a category → app/location mapping (docs/decisions/file-category.md §4/§5).
/// <see cref="FileMask"/> null means the rule IS a dir-presence check on the resolved directory
/// itself (MatchType "path"); non-null means the resolved directory is a PARENT to enumerate,
/// matching entries by name against the compiled glob/regex.
/// </summary>
internal sealed record FileCategoryRule(
    string Category,
    string App,
    RuleOs Os,
    RuleRoot Root,
    string? SystemBase,
    string? RelativePath,
    string? FileMask,
    bool Recursive,
    RuleEntryKind EntryKind,
    string MatchType,
    string? SignatureId,
    bool RemovableEligible);
