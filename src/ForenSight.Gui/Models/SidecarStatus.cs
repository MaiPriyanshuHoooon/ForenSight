namespace ForenSight.Gui.Models;

/// <summary>
/// A one-line readout of the operator-supplied reference data sitting beside the program.
///
/// The GUI has no --sidecar equivalent: the base is resolved by <see cref="ForenSight.Core.SidecarBase"/>,
/// which is the program's own directory in the shipping layout (one USB stick, binary and data
/// together). What was missing is any way to SEE that. A stick assembled without the reference folders still scans perfectly
/// happily and reports nothing about keywords, known-bad hashes, YARA or OCR — the omission is
/// recorded only in footprint.json, which nobody reads before starting a scan. An operator would
/// find out by presenting a report with no keyword hits and no idea the lists were never loaded.
///
/// This is deliberately a status line and not a folder picker. Pointing the GUI at reference data
/// somewhere else would invite exactly the split layout that causes the problem; the fix an
/// operator needs is "your stick is missing its hashsets", before the scan, not after.
/// </summary>
public static class SidecarStatus
{
    /// <summary>Directory name → what an operator calls it.</summary>
    private static readonly (string Dir, string Label)[] Datasets =
    {
        ("keywords", "keyword lists"),
        ("keywords-regex", "regex lists"),
        ("hashsets", "hash sets"),
        ("yara-rules", "YARA rules"),
        ("ocr", "OCR"),
        ("oui", "MAC vendors"),
        ("crypto-addresses", "crypto watchlists"),
    };

    /// <summary>Human-readable summary of what resolved under <paramref name="baseDirectory"/>.</summary>
    public static string Describe(string baseDirectory, bool withFolder = true)
    {
        var present = new List<string>();
        var missing = new List<string>();

        foreach (var (dir, label) in Datasets)
        {
            var path = Path.Combine(baseDirectory, dir);
            int count;
            try
            {
                // Recursive: OCR keeps its binary in a per-platform subdirectory and its language
                // data in tessdata, so a top-level-only count reports a provisioned OCR tree as empty.
                // Dot-prefixed entries are filesystem bookkeeping the loaders skip, so counting one
                // as content would report a dataset as present that no scan can actually load.
                count = Directory.Exists(path)
                    ? Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories)
                        .Where(f => !ForenSight.Core.SidecarBase.IsFilesystemMetadata(Path.GetFileName(f)))
                        .Take(1).Count()
                    : 0;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Unreadable is indistinguishable from absent to the scan that follows, so report it
                // the same way rather than claiming data is there.
                count = 0;
            }

            (count > 0 ? present : missing).Add(label);
        }

        // withFolder: false where the folder path is already shown beside the line
        var from = withFolder ? $" from {baseDirectory}" : "";
        if (missing.Count == 0)
            return $"Reference data loaded{from}. All sets present.";

        if (present.Count == 0)
            return withFolder ? $"No reference data found in {baseDirectory}. Missing: {string.Join(", ", missing)}." : $"No reference data found. Missing: {string.Join(", ", missing)}.";

        return $"Reference data{from}: using {string.Join(", ", present)}. " +
               $"Missing: {string.Join(", ", missing)}.";
    }
}
