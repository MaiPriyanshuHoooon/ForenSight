using System.CommandLine;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Cli;

/// <summary>
/// `triage update apply | rollback | status` — the OFFLINE update route (ship plan §1.2 Route B,
/// §1.6 U2/U3). A bundle is handed over by hand; nothing here opens a socket. `update check` (the
/// HQ-only online route) is Phase 2 and deliberately absent.
///
/// The whole mechanism: verify the manifest's Ed25519 signature, verify every file's SHA-256,
/// extract to <c>versions/&lt;bundle_version&gt;/</c>, flip a one-line <c>current</c> pointer file.
/// Nothing is patched (§1.3.1 — replace whole files, never modify one), so an installed binary's OS
/// code signature stays intact, and rollback is just the pointer flipped back.
/// </summary>
public static class UpdateCommand
{
    private const string PointerFile = "current";
    private const string VersionsDir = "versions";
    private const string InstalledManifest = "bundle.manifest";
    private const string InstalledSignature = "bundle.manifest.sig";
    private const string StagingPrefix = ".staging-";

    public static Command Create()
    {
        // A plain text file, not a symlink/junction: symlinks need elevation on Windows and do not
        // exist on exFAT, which is exactly what a cross-platform field medium is formatted as.
        var mediumOption = new Option<string?>("--medium")
        {
            Description = "Tool medium root — the directory holding versions/, the 'current' pointer, cases/ and " +
                          "sidecar/. Default: resolved from the binary's own location (never a hardcoded path).",
        };

        var command = new Command("update",
            "Install, roll back or inspect ForenSight versions on this tool medium. Offline only: these verbs " +
            "never open a socket. A bundle arrives by hand (email, portal, courier, USB) as three sibling files " +
            "— the .zip, its .manifest and the .manifest.sig — and `apply` verifies the signature and every file " +
            "hash before it writes anything.");

        command.Subcommands.Add(ApplyCommand(mediumOption));
        command.Subcommands.Add(RollbackCommand(mediumOption));
        command.Subcommands.Add(StatusCommand(mediumOption));
        return command;
    }

    private static Command ApplyCommand(Option<string?> mediumOption)
    {
        var bundleArgument = new Argument<string>("bundle")
        {
            Description = "Path to the release bundle .zip. Its .manifest and .manifest.sig must sit beside it.",
        };
        var apply = new Command("apply",
            "Verify and install a release bundle. Order is fixed and fails closed at every step: the manifest's " +
            "Ed25519 signature is checked against the embedded release public key FIRST, then every file's SHA-256 " +
            "and size, then the payload is extracted to versions/<bundle_version>/ and the 'current' pointer is " +
            "flipped. It NEVER touches the previously installed version, sidecar/, cases/ or license.forensight.");
        apply.Arguments.Add(bundleArgument);
        apply.Options.Add(mediumOption);
        apply.SetAction(parseResult => Apply(parseResult.GetValue(bundleArgument)!, Medium(parseResult, mediumOption)));
        return apply;
    }

    private static Command RollbackCommand(Option<string?> mediumOption)
    {
        var forceOption = new Option<bool>("--force-rollback")
        {
            Description = "Roll back BELOW the signed min_rollback_version floor. The floor exists because an " +
                          "old version can carry a known flaw, including one in the licence gate itself — but a lab " +
                          "legally required to re-run on a validated build outranks that. So this is a documented " +
                          "override, not a locked door: using it is written to the medium's update-disclosure log " +
                          "and surfaces in the footprint log of every subsequent scan.",
        };
        var toOption = new Option<string?>("--to")
        {
            Description = "Point at this installed version instead of the next one down. Also the way BACK: a lab " +
                          "that rolled back to re-run a validated build returns to the newer one with --to, since " +
                          "`apply` refuses to reinstall over a version folder that already exists.",
        };
        var rollback = new Command("rollback",
            "Flip the 'current' pointer back to the previously installed version (or to --to). Nothing is downloaded, " +
            "nothing is reconstructed and no version folder is deleted. It does NOT roll back sidecar/ — an examiner " +
            "returning to a validated build still wants current malware hashes — and it does not touch the licence.");
        rollback.Options.Add(toOption);
        rollback.Options.Add(forceOption);
        rollback.Options.Add(mediumOption);
        rollback.SetAction(parseResult => Rollback(Medium(parseResult, mediumOption),
            parseResult.GetValue(toOption), parseResult.GetValue(forceOption)));
        return rollback;
    }

    private static Command StatusCommand(Option<string?> mediumOption)
    {
        var status = new Command("status",
            "Show the medium root, every installed version, which one 'current' points at, the rollback floor the " +
            "current version's manifest declares, and any forced-rollback disclosures recorded on this medium.");
        status.Options.Add(mediumOption);
        status.SetAction(parseResult => Status(Medium(parseResult, mediumOption)));
        return status;
    }

    private static string Medium(ParseResult parseResult, Option<string?> mediumOption) =>
        parseResult.GetValue(mediumOption) is { Length: > 0 } explicitRoot ? explicitRoot : ToolMedium.Root();

    private static int Apply(string bundlePath, string medium)
    {
        if (!File.Exists(bundlePath))
        {
            Console.Error.WriteLine($"No such bundle: {bundlePath}");
            return 1;
        }

        var stem = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(bundlePath))!,
                                Path.GetFileNameWithoutExtension(bundlePath));
        var manifestPath = stem + ".manifest";
        var signaturePath = stem + ".manifest.sig";
        if (!File.Exists(manifestPath) || !File.Exists(signaturePath))
        {
            Console.Error.WriteLine($"REFUSED: a bundle is three files. Expected '{manifestPath}' and " +
                                    $"'{signaturePath}' beside the zip — an unsigned or unaccompanied zip is " +
                                    "never installed.");
            return 1;
        }

        // Signature first: nothing in the manifest — not even its version number — is trusted before this.
        var manifestBytes = File.ReadAllBytes(manifestPath);
        if (!LicenseService.VerifyReleaseSignature(manifestBytes, File.ReadAllBytes(signaturePath)))
        {
            Console.Error.WriteLine("REFUSED: the bundle manifest's Ed25519 signature did not verify against the " +
                                    "embedded release public key. This bundle was not published by ForenSight, or " +
                                    "it was modified in transit. Nothing was extracted.");
            return 1;
        }

        BundleManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize(manifestBytes, ForenSightJsonContext.Default.BundleManifest);
        }
        catch (JsonException ex)
        {
            Console.Error.WriteLine($"REFUSED: the signed manifest is not valid JSON ({ex.Message}).");
            return 1;
        }
        if (manifest is null || manifest.Files.Count == 0 || !IsSafeName(manifest.BundleVersion))
        {
            Console.Error.WriteLine("REFUSED: the signed manifest names no files, or its bundle_version is not a " +
                                    "usable folder name.");
            return 1;
        }

        var versionsRoot = Path.Combine(medium, VersionsDir);
        var versionDir = Path.Combine(versionsRoot, manifest.BundleVersion);
        if (Directory.Exists(versionDir))
        {
            Console.Error.WriteLine($"REFUSED: version {manifest.BundleVersion} is already installed at " +
                                    $"{versionDir}. An update writes a NEW directory and never overwrites one — " +
                                    "remove that folder deliberately if you mean to reinstall.");
            return 1;
        }

        Console.WriteLine($"Bundle    : {Path.GetFileName(bundlePath)}");
        Console.WriteLine($"Version   : {manifest.BundleVersion}  ({manifest.Rid}, built {manifest.CreatedUtc:u})");
        Console.WriteLine($"Signature : VERIFIED against the embedded release public key.");

        using var archive = ZipFile.OpenRead(bundlePath);
        var entries = archive.Entries
            .Where(e => !string.IsNullOrEmpty(e.Name))
            .ToDictionary(e => e.FullName.Replace('\\', '/'), StringComparer.Ordinal);

        foreach (var file in manifest.Files)
        {
            if (!IsSafeRelativePath(file.Path))
            {
                Console.Error.WriteLine($"REFUSED: manifest path '{file.Path}' escapes the version folder.");
                return 1;
            }
            if (!entries.TryGetValue(file.Path.Replace('\\', '/'), out var entry))
            {
                Console.Error.WriteLine($"REFUSED: the signed manifest lists '{file.Path}' but the zip does not " +
                                        "contain it. Nothing was extracted.");
                return 1;
            }

            using var stream = entry.Open();
            var actual = Convert.ToHexString(SHA256.HashData(ReadAll(stream))).ToLowerInvariant();
            if (!string.Equals(actual, file.Sha256, StringComparison.OrdinalIgnoreCase) || entry.Length != file.Size)
            {
                Console.Error.WriteLine($"REFUSED: '{file.Path}' does not match the signed manifest " +
                                        $"(sha256 {actual}, {entry.Length} bytes; expected {file.Sha256}, " +
                                        $"{file.Size} bytes). Nothing was extracted.");
                return 1;
            }
        }

        // The other direction too: a file in the zip that the manifest does not list is unsigned content.
        var listed = manifest.Files.Select(f => f.Path.Replace('\\', '/')).ToHashSet(StringComparer.Ordinal);
        var unlisted = entries.Keys.Where(k => !listed.Contains(k)).ToList();
        if (unlisted.Count > 0)
        {
            Console.Error.WriteLine($"REFUSED: the zip carries {unlisted.Count} file(s) the signed manifest does " +
                                    $"not list (first: '{unlisted[0]}'). Unsigned content is never installed.");
            return 1;
        }

        Console.WriteLine($"Contents  : {manifest.Files.Count} file(s), every SHA-256 matches the signed manifest.");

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
            }

            File.WriteAllBytes(Path.Combine(staging, InstalledManifest), manifestBytes);
            File.Copy(signaturePath, Path.Combine(staging, InstalledSignature));
            Directory.Move(staging, versionDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(staging);
            Console.Error.WriteLine($"REFUSED: extraction failed ({ex.Message}). The staging folder was removed and " +
                                    "no installed version was changed.");
            return 1;
        }

        var previous = ReadPointer(medium);
        WritePointer(medium, manifest.BundleVersion);

        Console.WriteLine($"Installed : {versionDir}");
        Console.WriteLine($"Current   : {manifest.BundleVersion}" +
                          (previous is null ? "  (first version on this medium)" : $"  (was {previous})"));
        Console.WriteLine($"Rollback floor declared by this bundle: {manifest.MinRollbackVersion}");
        Console.WriteLine("Untouched : the previously installed version folder, sidecar/, cases/ and " +
                          "license.forensight. This update replaced whole files in a new folder and patched " +
                          "nothing, so every installed binary's OS code signature is intact.");
        return 0;
    }

    private static int Rollback(string medium, string? to, bool force)
    {
        var current = ReadPointer(medium);
        if (current is null)
        {
            Console.Error.WriteLine($"REFUSED: no '{PointerFile}' pointer on {medium} — nothing is installed to roll back from.");
            return 1;
        }

        var installed = InstalledVersions(medium);
        string? target;
        if (to is not null)
        {
            if (!installed.Contains(to, StringComparer.Ordinal))
            {
                Console.Error.WriteLine($"REFUSED: version {to} is not installed on this medium. Installed: " +
                                        $"{(installed.Count == 0 ? "(none)" : string.Join(", ", installed))}.");
                return 1;
            }
            if (string.Equals(to, current, StringComparison.Ordinal))
            {
                Console.WriteLine($"Current is already {current} — nothing to do.");
                return 0;
            }
            target = to;
        }
        else
        {
            target = installed.Where(v => Compare(v, current) < 0).LastOrDefault();
            if (target is null)
            {
                Console.Error.WriteLine($"REFUSED: {current} is the oldest version installed on this medium. Rollback " +
                                        "keeps the previous version ON DISK — if it was deleted, rollback is gone with " +
                                        "it. `--to <version>` names any installed version, including a newer one.");
                return 1;
            }
        }

        var (floor, floorSource) = RollbackFloor(medium, current);
        if (Compare(target, floor) < 0)
        {
            if (!force)
            {
                Console.Error.WriteLine($"REFUSED: {target} is below the rollback floor {floor} ({floorSource}). That " +
                                        "floor is set when a release fixes something security-relevant, so rolling " +
                                        "past it reinstates a known flaw. If a validation or court requirement needs " +
                                        "that exact build anyway, re-run with --force-rollback: it is permitted, and " +
                                        "it is disclosed in the footprint log of every scan you run afterwards.");
                return 1;
            }

            var detail = $"FORCED ROLLBACK: pointer moved from {current} to {target}, BELOW the signed " +
                         $"min_rollback_version floor of {floor} ({floorSource}), using --force-rollback. The " +
                         "running build therefore predates a release the vendor marked as security-relevant.";
            ToolMedium.RecordDisclosure(medium, detail);
            Console.WriteLine($"DISCLOSED : {detail}");
        }

        WritePointer(medium, target);
        Console.WriteLine($"Current   : {target}  (was {current})");
        Console.WriteLine($"Untouched : {Path.Combine(medium, VersionsDir, current)} is intact and still installed — " +
                          $"`triage update rollback --to {current}` points back at it. Nothing was deleted, " +
                          "downloaded or reconstructed.");
        Console.WriteLine("Note      : this rolled back the CODE only. sidecar/ data (malware hashes, YARA rules, " +
                          "NSRL) is shared by every version and is deliberately left current; the footprint log of " +
                          "each scan records exactly which data files it read.");
        return 0;
    }

    private static int Status(string medium)
    {
        var current = ReadPointer(medium);
        var installed = InstalledVersions(medium);

        Console.WriteLine($"Tool medium     : {medium}");
        Console.WriteLine($"Running build   : {BuildInfo.ToolVersion}");
        Console.WriteLine($"Current pointer : {current ?? "(none — no 'current' file on this medium)"}");

        if (installed.Count == 0)
            Console.WriteLine($"Installed       : (none — {Path.Combine(medium, VersionsDir)} holds no version folders)");
        else
            foreach (var version in installed)
                Console.WriteLine($"  {(string.Equals(version, current, StringComparison.Ordinal) ? "*" : " ")} {version}" +
                                  $"  {Path.Combine(medium, VersionsDir, version)}");

        if (current is not null)
        {
            var (floor, floorSource) = RollbackFloor(medium, current);
            Console.WriteLine($"Rollback floor  : {floor}  ({floorSource})");
            var target = installed.Where(v => Compare(v, current) < 0).LastOrDefault();
            Console.WriteLine($"Rollback target : {target ?? "(none — no older version is installed)"}" +
                              (target is not null && Compare(target, floor) < 0 ? "  — below the floor, needs --force-rollback" : ""));
        }

        var disclosures = ToolMedium.Disclosures(medium);
        if (disclosures.Count > 0)
        {
            Console.WriteLine($"Disclosures     : {disclosures.Count} recorded on this medium " +
                              $"({ToolMedium.DisclosureFileName}) — each is repeated in the footprint log of every scan:");
            foreach (var line in disclosures)
                Console.WriteLine($"  {line}");
        }
        return 0;
    }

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

    private static string? ReadPointer(string medium)
    {
        var path = Path.Combine(medium, PointerFile);
        try
        {
            if (!File.Exists(path))
                return null;
            var value = File.ReadAllText(path).Trim();
            return IsSafeName(value) ? value : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void WritePointer(string medium, string version)
    {
        Directory.CreateDirectory(medium);
        File.WriteAllText(Path.Combine(medium, PointerFile), version + Environment.NewLine);
    }

    /// <summary>Numeric where both sides parse as a version, ordinal otherwise — a pre-release tag must still order.</summary>
    private static int Compare(string? a, string? b) =>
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
