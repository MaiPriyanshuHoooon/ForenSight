using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>What an apply or rollback said, in order. When <see cref="Ok"/> is false the LAST line is the refusal (the CLI prints it to stderr).</summary>
public sealed record UpdateOutcome(bool Ok, IReadOnlyList<string> Lines);

/// <summary>The state `triage update status` prints. Floor/FloorSource are null when nothing is current.</summary>
public sealed record UpdateStatus(string Medium, string RunningBuild, string? Current, IReadOnlyList<string> Installed,
    string? Floor, string? FloorSource, string? RollbackTarget, bool RollbackTargetBelowFloor, IReadOnlyList<string> Disclosures);

/// <summary>
/// The OFFLINE update route (ship plan §1.2 Route B, §1.6 U2/U3), shared by `triage update` and the GUI.
/// A bundle is handed over by hand; nothing here opens a socket.
///
/// The whole mechanism: verify the manifest's Ed25519 signature, verify every file's SHA-256,
/// extract to <c>versions/&lt;bundle_version&gt;/</c>, flip a one-line <c>current</c> pointer file.
/// Nothing is patched (§1.3.1 — replace whole files, never modify one), so an installed binary's OS
/// code signature stays intact, and rollback is just the pointer flipped back.
/// </summary>
public static class ToolUpdater
{
    private const string PointerFile = ToolMedium.PointerFileName;
    public const string VersionsDir = "versions";
    private const string InstalledManifest = "bundle.manifest";
    private const string InstalledSignature = "bundle.manifest.sig";
    private const string StagingPrefix = ".staging-";

    public static string DefaultMedium() => ToolMedium.Root();

    public static UpdateOutcome Apply(string bundlePath, string medium)
    {
        var lines = new List<string>();
        try
        {
            return ApplyVerified(bundlePath, medium, lines);
        }
        catch (InvalidDataException ex)
        {
            // A truncated or corrupt zip (central directory, entry header or deflate stream) is a refusal, never a stack trace.
            lines.Add($"REFUSED: the bundle zip is corrupt or truncated ({ex.Message}). Nothing was extracted.");
            return new UpdateOutcome(false, lines);
        }
    }

    private static UpdateOutcome ApplyVerified(string bundlePath, string medium, List<string> lines)
    {
        UpdateOutcome Refuse(string line) { lines.Add(line); return new UpdateOutcome(false, lines); }

        if (!File.Exists(bundlePath))
            return Refuse($"No such bundle: {bundlePath}");

        var stem = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(bundlePath))!,
                                Path.GetFileNameWithoutExtension(bundlePath));
        var manifestPath = stem + ".manifest";
        var signaturePath = stem + ".manifest.sig";
        if (!File.Exists(manifestPath) || !File.Exists(signaturePath))
            return Refuse($"REFUSED: a bundle is three files. Expected '{manifestPath}' and " +
                          $"'{signaturePath}' beside the zip — an unsigned or unaccompanied zip is " +
                          "never installed.");

        // Signature first: nothing in the manifest — not even its version number — is trusted before this.
        var manifestBytes = File.ReadAllBytes(manifestPath);
        if (!LicenseService.VerifyReleaseSignature(manifestBytes, File.ReadAllBytes(signaturePath)))
            return Refuse("REFUSED: the bundle manifest's Ed25519 signature did not verify against the " +
                          "embedded release public key. This bundle was not published by ForenSight, or " +
                          "it was modified in transit. Nothing was extracted.");

        BundleManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize(manifestBytes, ForenSightJsonContext.Default.BundleManifest);
        }
        catch (JsonException ex)
        {
            return Refuse($"REFUSED: the signed manifest is not valid JSON ({ex.Message}).");
        }
        if (manifest is null || manifest.Files.Count == 0 || !IsSafeName(manifest.BundleVersion))
            return Refuse("REFUSED: the signed manifest names no files, or its bundle_version is not a " +
                          "usable folder name.");

        var versionsRoot = Path.Combine(medium, VersionsDir);
        var versionDir = Path.Combine(versionsRoot, manifest.BundleVersion);
        if (Directory.Exists(versionDir))
            return Refuse($"REFUSED: version {manifest.BundleVersion} is already installed at " +
                          $"{versionDir}. An update writes a NEW directory and never overwrites one — " +
                          "remove that folder first to reinstall.");

        lines.Add($"Bundle    : {Path.GetFileName(bundlePath)}");
        lines.Add($"Version   : {manifest.BundleVersion}  ({manifest.Rid}, built {manifest.CreatedUtc:u})");
        lines.Add($"Signature : VERIFIED against the embedded release public key.");

        using var archive = ZipFile.OpenRead(bundlePath);
        var entries = archive.Entries
            .Where(e => !string.IsNullOrEmpty(e.Name))
            .ToDictionary(e => e.FullName.Replace('\\', '/'), StringComparer.Ordinal);

        foreach (var file in manifest.Files)
        {
            if (!IsSafeRelativePath(file.Path))
                return Refuse($"REFUSED: manifest path '{file.Path}' escapes the version folder.");
            if (!entries.TryGetValue(file.Path.Replace('\\', '/'), out var entry))
                return Refuse($"REFUSED: the signed manifest lists '{file.Path}' but the zip does not " +
                              "contain it. Nothing was extracted.");

            using var stream = entry.Open();
            var actual = Convert.ToHexString(SHA256.HashData(ReadAll(stream))).ToLowerInvariant();
            if (!string.Equals(actual, file.Sha256, StringComparison.OrdinalIgnoreCase) || entry.Length != file.Size)
                return Refuse($"REFUSED: '{file.Path}' does not match the signed manifest " +
                              $"(sha256 {actual}, {entry.Length} bytes; expected {file.Sha256}, " +
                              $"{file.Size} bytes). Nothing was extracted.");
        }

        // The other direction too: a file in the zip that the manifest does not list is unsigned content.
        var listed = manifest.Files.Select(f => f.Path.Replace('\\', '/')).ToHashSet(StringComparer.Ordinal);
        var unlisted = entries.Keys.Where(k => !listed.Contains(k)).ToList();
        if (unlisted.Count > 0)
            return Refuse($"REFUSED: the zip carries {unlisted.Count} file{(unlisted.Count == 1 ? "" : "s")} the signed manifest does " +
                          $"not list (first: '{unlisted[0]}'). Unsigned content is never installed.");

        lines.Add($"Contents  : {manifest.Files.Count} file{(manifest.Files.Count == 1 ? "" : "s")}, every SHA-256 matches the signed manifest.");

        // Staged, then moved: a half-extracted versions/<ver>/ must never be reachable as an install.
        var staging = Path.Combine(versionsRoot, StagingPrefix + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(staging);
            var stagingFull = Path.GetFullPath(staging) + Path.DirectorySeparatorChar;
            foreach (var file in manifest.Files)
            {
                var destination = Path.GetFullPath(Path.Combine(staging, file.Path));
                if (!destination.StartsWith(stagingFull, StringComparison.Ordinal))
                    throw new IOException($"'{file.Path}' resolves outside the version folder.");
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                entries[file.Path.Replace('\\', '/')].ExtractToFile(destination, overwrite: false);
                // Re-hash the bytes that landed: a zip rewritten after the check above must not install unverified.
                if (!StagedFileMatches(destination, file))
                    throw new InvalidDataException($"'{file.Path}' changed between verification and extraction and no longer matches the signed manifest");
            }

            File.WriteAllBytes(Path.Combine(staging, InstalledManifest), manifestBytes);
            File.Copy(signaturePath, Path.Combine(staging, InstalledSignature));
            Directory.Move(staging, versionDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            TryDelete(staging);
            return Refuse($"REFUSED: extraction failed ({ex.Message}). The staging folder was removed and " +
                          "no installed version was changed.");
        }

        var previous = ReadPointer(medium);
        WritePointer(medium, manifest.BundleVersion);

        lines.Add($"Installed : {versionDir}");
        lines.Add($"Current   : {manifest.BundleVersion}" +
                  (previous is null ? "  (first version on this medium)" : $"  (was {previous})"));
        lines.Add($"Rollback floor declared by this bundle: {manifest.MinRollbackVersion}");
        lines.Add("Untouched : the previously installed version folder, sidecar/, cases/ and " +
                  "license.forensight. This update replaced whole files in a new folder and patched " +
                  "nothing, so every installed binary's OS code signature is intact.");
        return new UpdateOutcome(true, lines);
    }

    public static UpdateOutcome Rollback(string medium, string? to, bool force)
    {
        var lines = new List<string>();
        UpdateOutcome Refuse(string line) { lines.Add(line); return new UpdateOutcome(false, lines); }

        var current = ReadPointer(medium);
        if (current is null)
            return Refuse($"REFUSED: no '{PointerFile}' pointer on {medium} — nothing is installed to roll back from.");

        var installed = InstalledVersions(medium);
        string? target;
        if (to is not null)
        {
            if (!installed.Contains(to, StringComparer.Ordinal))
                return Refuse($"REFUSED: version {to} is not installed on this medium. Installed: " +
                              $"{(installed.Count == 0 ? "(none)" : string.Join(", ", installed))}.");
            if (string.Equals(to, current, StringComparison.Ordinal))
            {
                lines.Add($"Current is already {current} — nothing to do.");
                return new UpdateOutcome(true, lines);
            }
            target = to;
        }
        else
        {
            target = PreviousVersion(installed, current);
            if (target is null)
                return Refuse($"REFUSED: {current} is the oldest version installed on this medium. Rollback " +
                              "keeps the previous version ON DISK — if it was deleted, rollback is gone with " +
                              "it. `--to <version>` names any installed version, including a newer one.");
        }

        // The pointer only ever lands on code that is still exactly what a signed manifest installed.
        if (VerifyInstalled(medium, target) is { } failure)
            return Refuse($"REFUSED: rollback target {target} failed verification: {failure}. Rollback never " +
                          $"points at unverified code; the current version is still {current} and nothing was changed.");

        var (floor, floorSource) = RollbackFloor(medium, current);
        if (Compare(target, floor) < 0)
        {
            if (!force)
                return Refuse($"REFUSED: {target} is below the rollback floor {floor} ({floorSource}). That " +
                              "floor is set when a release fixes something security-relevant, so rolling " +
                              "past it reinstates a known flaw. If a validation or court requirement needs " +
                              "that exact build anyway, re-run with --force-rollback: it is permitted, and " +
                              "it is disclosed in the footprint log of every scan you run afterwards.");

            var detail = $"FORCED ROLLBACK: pointer moved from {current} to {target}, BELOW the signed " +
                         $"min_rollback_version floor of {floor} ({floorSource}), using --force-rollback. The " +
                         "running build therefore predates a release the vendor marked as security-relevant.";
            // Fail closed: a forced rollback that leaves no record is the one outcome the floor exists to prevent.
            if (!ToolMedium.RecordDisclosure(medium, detail))
                return Refuse($"REFUSED: the forced-rollback disclosure could not be written to the medium " +
                              $"({Path.Combine(medium, ToolMedium.DisclosureFileName)}). A forced rollback is only " +
                              "allowed when it is recorded; the current version was not changed.");
            lines.Add($"DISCLOSED : {detail}");
        }

        WritePointer(medium, target);
        lines.Add($"Current   : {target}  (was {current})");
        lines.Add($"Untouched : {Path.Combine(medium, VersionsDir, current)} is intact and still installed — " +
                  $"`triage update rollback --to {current}` points back at it. Nothing was deleted, " +
                  "downloaded or reconstructed.");
        lines.Add("Note      : this rolled back the CODE only. sidecar/ data (malware hashes, YARA rules, " +
                  "NSRL) is shared by every version and is left current; the footprint log of " +
                  "each scan records exactly which data files it read.");
        return new UpdateOutcome(true, lines);
    }

    public static UpdateStatus GetStatus(string medium)
    {
        var current = ReadPointer(medium);
        var installed = InstalledVersions(medium);
        string? floor = null, floorSource = null, target = null;
        if (current is not null)
        {
            (floor, floorSource) = RollbackFloor(medium, current);
            target = PreviousVersion(installed, current);
        }
        return new UpdateStatus(medium, BuildInfo.ToolVersion, current, installed, floor, floorSource, target,
            target is not null && Compare(target, floor) < 0, ToolMedium.Disclosures(medium));
    }

    private static string? PreviousVersion(List<string> installed, string current) =>
        installed.Where(v => Compare(v, current) < 0).LastOrDefault();

    /// <summary>The floor the CURRENT version's own signed manifest declares; an unreadable or unsigned one means no floor, said out loud.</summary>
    private static (string Floor, string Source) RollbackFloor(string medium, string current)
    {
        var dir = Path.Combine(medium, VersionsDir, current);
        var manifestPath = Path.Combine(dir, InstalledManifest);
        var signaturePath = Path.Combine(dir, InstalledSignature);
        if (!File.Exists(manifestPath) || !File.Exists(signaturePath))
            return ("0.0.0", $"no {InstalledManifest} installed beside {current} — floor unknown, so none is enforced");

        try
        {
            var bytes = File.ReadAllBytes(manifestPath);
            if (!LicenseService.VerifyReleaseSignature(bytes, File.ReadAllBytes(signaturePath)))
                return ("0.0.0", $"{current}'s installed manifest FAILED signature verification — floor not enforced from an unverifiable file");
            var manifest = JsonSerializer.Deserialize(bytes, ForenSightJsonContext.Default.BundleManifest);
            return manifest is null
                ? ("0.0.0", $"{current}'s installed manifest is unreadable — floor unknown")
                : (manifest.MinRollbackVersion, $"declared by {current}'s signed manifest");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return ("0.0.0", $"{current}'s installed manifest could not be read ({ex.GetType().Name}) — floor unknown");
        }
    }

    /// <summary>Null when versions/&lt;target&gt; holds its own signed manifest for that version and every listed file matches it; otherwise why not.</summary>
    private static string? VerifyInstalled(string medium, string target)
    {
        var dir = Path.Combine(medium, VersionsDir, target);
        var manifestPath = Path.Combine(dir, InstalledManifest);
        var signaturePath = Path.Combine(dir, InstalledSignature);
        // Only `update apply` creates a version folder and it always writes both, so absence means hand-placed or altered.
        if (!File.Exists(manifestPath) || !File.Exists(signaturePath))
            return $"it has no installed {InstalledManifest} and {InstalledSignature}, so its files cannot be checked";

        try
        {
            var bytes = File.ReadAllBytes(manifestPath);
            if (!LicenseService.VerifyReleaseSignature(bytes, File.ReadAllBytes(signaturePath)))
                return $"its installed {InstalledManifest} did not verify against the embedded release public key";
            var manifest = JsonSerializer.Deserialize(bytes, ForenSightJsonContext.Default.BundleManifest);
            if (manifest is null || manifest.Files.Count == 0)
                return "its signed manifest names no files";
            // A renamed folder must not borrow a different release's signature and dodge the floor comparison.
            if (!string.Equals(manifest.BundleVersion, target, StringComparison.Ordinal))
                return $"its signed manifest is for version {manifest.BundleVersion}, not {target}";

            foreach (var file in manifest.Files)
            {
                if (!IsSafeRelativePath(file.Path))
                    return $"manifest path '{file.Path}' escapes the version folder";
                var path = Path.Combine(dir, file.Path);
                if (!File.Exists(path))
                    return $"'{file.Path}', listed in its signed manifest, is missing";
                if (!StagedFileMatches(path, file))
                    return $"'{file.Path}' no longer matches its signed manifest (size or SHA-256 differs)";
            }
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return $"its files could not be read ({ex.GetType().Name}: {ex.Message})";
        }
    }

    private static List<string> InstalledVersions(string medium)
    {
        var root = Path.Combine(medium, VersionsDir);
        if (!Directory.Exists(root))
            return new List<string>();
        return Directory.EnumerateDirectories(root)
            .Select(Path.GetFileName)
            .Where(name => name is not null && !name.StartsWith(StagingPrefix, StringComparison.Ordinal))
            .Select(name => name!)
            .OrderBy(x => x, Comparer<string>.Create(Compare))
            .ToList();
    }

    private static string? ReadPointer(string medium) => ToolMedium.CurrentVersion(medium);

    /// <summary>Written beside the pointer, flushed, then renamed over it: a pulled stick leaves the old pointer or the new one, never a truncated one.</summary>
    private static void WritePointer(string medium, string version)
    {
        Directory.CreateDirectory(medium);
        var pointer = Path.Combine(medium, PointerFile);
        var temp = pointer + ".tmp";
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            stream.Write(System.Text.Encoding.UTF8.GetBytes(version + Environment.NewLine));
            stream.Flush(flushToDisk: true);
        }
        // ponytail: FAT/exFAT do not journal the rename itself, so this narrows the window there rather than closing it; a stale current.tmp is overwritten next time.
        File.Move(temp, pointer, overwrite: true);
    }

    /// <summary>Numeric where both sides parse as a version, ordinal otherwise — a pre-release tag must still order.</summary>
    public static int Compare(string? a, string? b) =>
        Version.TryParse(a, out var va) && Version.TryParse(b, out var vb)
            ? va.CompareTo(vb)
            : string.CompareOrdinal(a, b);

    private static bool IsSafeName(string name) =>
        !string.IsNullOrWhiteSpace(name) && name != "." && name != ".." &&
        name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        name.IndexOf('/') < 0 && name.IndexOf('\\') < 0;

    private static bool IsSafeRelativePath(string path) =>
        !string.IsNullOrWhiteSpace(path) && !Path.IsPathRooted(path) &&
        !path.Split('/', '\\').Any(segment => segment is ".." or "." || segment.Length == 0);

    private static bool StagedFileMatches(string path, BundleFile file)
    {
        using var stream = File.OpenRead(path);
        return stream.Length == file.Size &&
               string.Equals(Convert.ToHexString(SHA256.HashData(stream)), file.Sha256, StringComparison.OrdinalIgnoreCase);
    }

    private static byte[] ReadAll(Stream stream)
    {
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    private static void TryDelete(string directory)
    {
        try { if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
