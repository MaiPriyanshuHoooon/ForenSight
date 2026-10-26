namespace ForenSight.Core;

/// <summary>
/// Where the operator-supplied reference data (keyword lists, hashsets, YARA rules, the OCR
/// binaries and language models, acquirers) actually lives for this run.
///
/// The shipping layout is one USB stick with the binary and those folders side by side, so the
/// answer is normally just <see cref="AppContext.BaseDirectory"/>. That answer is silently WRONG
/// for any build tree, where the binary sits in bin/&lt;config&gt;/&lt;tfm&gt;/ and the reference
/// data sits in a `sidecar/` folder at the repo root. Nothing failed loudly when it happened: every
/// sidecar consumer treats absent data as a disclosed skip, so a scan ran to completion and simply
/// reported no keyword hits, no hash matches, and — the reason this exists — "tesseract/tessdata
/// not provisioned on sidecar" for every image it OCR'd, which is indistinguishable from a picture
/// with no writing in it. That is the CLAUDE.md broken-vs-legitimately-empty trap.
///
/// So when the base directory holds none of the reference folders, a `sidecar/` directory beside
/// the binary — or in any ancestor of it — is used instead. An explicit path (CLI <c>--sidecar</c>)
/// always wins and is never second-guessed. The resolved path is recorded in the footprint log, so
/// which tree a run actually read stays part of the evidentiary record.
/// </summary>
public static class SidecarBase
{
    /// <summary>The reference-data folders a sidecar tree is recognised by. Presence of ANY one is
    /// enough — a stick carrying only keyword lists is still that operator's sidecar.</summary>
    private static readonly string[] Datasets =
    {
        "keywords", "keywords-regex", "hashsets", "yara", "yara-rules", "ocr", "oui",
        "crypto-addresses", "acquirers", "ioc", "encryption", "geoip", "templates", "mobile",
    };

    /// <summary>Resolves the sidecar base for a run. <paramref name="explicitPath"/> (the CLI's
    /// <c>--sidecar</c>) is returned unchanged when supplied, even if it holds nothing: an operator
    /// who names a directory must be told it is empty, not quietly given a different one.</summary>
    public static string Resolve(string? explicitPath = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
            return explicitPath;

        var baseDirectory = AppContext.BaseDirectory;
        if (HasAnyDataset(baseDirectory))
            return baseDirectory;

        for (var dir = SafeDirectory(baseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "sidecar");
            if (HasAnyDataset(candidate))
                return candidate;
        }

        return baseDirectory;
    }

    /// <summary>True when <paramref name="directory"/> looks like a sidecar tree. Unreadable is
    /// treated as absent — it is indistinguishable to every consumer that follows.</summary>
    public static bool HasAnyDataset(string directory)
    {
        try
        {
            return Datasets.Any(d => Directory.Exists(Path.Combine(directory, d)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>True for a filesystem bookkeeping entry that is never sidecar CONTENT, whatever
    /// directory it sits in: an AppleDouble twin, or a Finder/Spotlight leftover.
    ///
    /// This is not a cosmetic tidy-up. The sidecar ships on exFAT/FAT removable media, which cannot
    /// store extended attributes, so macOS writes a "._&lt;name&gt;" companion beside EVERY file it
    /// touches there — a freshly-copied stick carried 238 of them. Any consumer that enumerates a
    /// sidecar folder by pattern therefore sees each real file TWICE, once as itself and once as a
    /// 4 KB binary blob wearing its name. Hand those to a loader and the blob is parsed as a
    /// keyword list, a hashset index, or — measured on a real stick — a tesseract language, which
    /// produced the argument "-l eng+._eng+._hin+hin". Every one of those failures degrades to a
    /// DISCLOSED SKIP, i.e. "no hits" / "no text", which is indistinguishable from a clean result.
    ///
    /// The rule is any dot-prefixed name, not "._" specifically: no sidecar dataset file is ever
    /// legitimately hidden, and the broader rule also catches .DS_Store, ._.Trashes and friends
    /// without maintaining a list of them.</summary>
    public static bool IsFilesystemMetadata(string fileName) =>
        fileName.StartsWith('.');

    private static DirectoryInfo? SafeDirectory(string path)
    {
        try { return new DirectoryInfo(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }
}
