using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// The Encryption/FDE severity layer (docs/gateways/encryption-fde.md §0.1, §5 #1/#5). Reuses the
/// Gateway #4 analyzer/severity mechanism: a deterministic state→severity LOOKUP over the neutral
/// facts the encryption collector (<c>crossplatform.encryption</c>) and the File Category §9.2
/// file-triage (<c>crossplatform.filecategory</c>) emit — collectors never score (§0.1), this maps.
///
/// Severity defaults (§5 #5):
///  • active FDE (fde_active / fde_signature) or a running encryptor → <see cref="Severity.CriticalFde"/>
///    (the archetypal Critical scene alert — the same UI Critical tier as CriticalIoc, a DISTINCT finding class,
///    never a fifth tier, §6 Q4).
///  • EFS-encrypted file / archive with the encryption bit set → <see cref="Severity.High"/>.
///  • Potential Encrypted Container (entropy heuristic) → <see cref="Severity.Medium"/>, labelled
///    verbatim "Potential Encrypted Container (heuristic — not confirmable)" (§6 Q3); promotion to
///    High needs the chi-squared discriminator, which is a Lab-Mode ceiling not yet implemented.
///
/// This runs over an immutable snapshot of collector facts and has zero target access (it is an
/// <see cref="IAnalyzerModule"/>).
/// </summary>
public sealed class EncryptionSeverityAnalyzer : IAnalyzerModule
{
    public string Id => "analyzers.encryption";
    public string DisplayName => "Encryption Risk";

    public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Fact>();

        // Paths a container tool RECORDED having opened (VeraCrypt/TrueCrypt History.xml and
        // Favorite Volumes.xml, via the File Category intelligence stage). The entropy heuristic
        // below cannot confirm a container by design — but a high-entropy blob that the container
        // tool itself lists as a volume it mounted is no longer a guess about that file.
        var recordedContainers = context.Facts
            .Where(f => f.Fields.GetValueOrDefault("record_type") == "container history")
            .Select(f => f.Fields.GetValueOrDefault("volume_path"))
            .Where(p => !string.IsNullOrEmpty(p))
            .Select(Normalize)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var corroborated = 0;

        foreach (var fact in context.Facts)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var finding = Map(fact, recordedContainers, ref corroborated);
            if (finding is null)
                continue;

            findings.Add(finding);
            context.Progress.ReportHits(1);
        }

        if (findings.Count > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Encryption and full-disk encryption (FDE) severity: {findings.Count} state {(findings.Count == 1 ? "artefact" : "artefacts")} scored as findings. " +
                "Critical (FDE) is active FDE or a running encryptor; High is the Windows EFS or archive-encryption flag; Medium is the entropy container test. " +
                $"{corroborated} entropy {(corroborated == 1 ? "candidate matches" : "candidates match")} a volume recorded by a container program and rose from Medium to High. " +
                (recordedContainers.Count == 0
                    ? "No VeraCrypt or TrueCrypt volume history was available, so no entropy candidate could be checked. An unconfirmed candidate means there was no history to check against, not that it was checked and found unrelated."
                    : $"{recordedContainers.Count} recorded container {(recordedContainers.Count == 1 ? "path was" : "paths were")} available to check against."));

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    private Fact? Map(Fact fact, IReadOnlySet<string> recordedContainers, ref int corroborated)
    {
        switch (fact.SubArtifact)
        {
            case "FDE Volume State" when fact.Fields.GetValueOrDefault("fde_active") == "true":
                return Finding(fact, "Active Full-Disk Encryption", Severity.CriticalFde,
                    "Active full-disk encryption (FDE) detected. If the volume is unlocked, capture RAM now: the encryption key is in memory only while the volume is unlocked. Keep the device powered on and seize the disk.");

            case "Volume Header Signature" when fact.Fields.GetValueOrDefault("fde_signature") == "true":
                return Finding(fact, "On-Disk FDE Signature", Severity.CriticalFde,
                    "A full-disk-encryption signature was read from the raw partition header. This finds a dismounted encrypted volume that the operating-system query can miss.");

            case "Running Encryptor Process":
                return Finding(fact, "Running Encryptor Process", Severity.CriticalFde,
                    "An encryption program is running on the live system. Data may be encrypting or decrypting now; treat as a Critical on-scene condition.");

            case "EFS Encrypted File":
                return Finding(fact, "EFS Encrypted File", Severity.High,
                    "The file has the Windows EFS (Encrypting File System) attribute.");

            case "Archive Encryption" when fact.Fields.GetValueOrDefault("encrypted") == "true":
                return Finding(fact, "Encrypted Archive", Severity.High,
                    "The archive header marks its contents as encrypted. Only the header bytes were read; nothing was decompressed.");

            // Corroborated first: same artifact, but no longer a heuristic about THIS file.
            case "Potential Encrypted Container"
                when fact.Fields.GetValueOrDefault("path") is { } candidatePath && recordedContainers.Contains(Normalize(candidatePath)):
                corroborated++;
                return Finding(fact, "Encrypted Container (corroborated by the container tool's own history)", Severity.High,
                    "High-entropy file with a size that is a multiple of the sector size and no file signature. This exact path is in the volume list recorded by VeraCrypt or TrueCrypt, so the container program recorded opening it. The entropy test alone is a heuristic; the recorded path confirms it, so this is High, not Medium. The contents stay unreadable without the key.");

            case "Potential Encrypted Container":
                return Finding(fact, "Potential Encrypted Container (heuristic — not confirmable)", Severity.Medium,
                    "High-entropy file with a size that is a multiple of the sector size and no file signature. This is a possible encrypted container only: VeraCrypt and TrueCrypt containers look like random data by design. Compressed media, .iso images and wiped free space give the same result. It cannot be confirmed without the key, and hidden volumes are not detected.");

            default:
                return null;
        }
    }

    /// <summary>Both sides of this comparison are raw strings from different sources — a walk path
    /// and a path VeraCrypt recorded — so a trailing slash or macOS's /private prefix would
    /// otherwise defeat an otherwise-correct match.</summary>
    private static string Normalize(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return string.Empty;
        try { return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return path; }
    }

    private Fact Finding(Fact source, string label, Severity severity, string note) =>
        new(Id, label, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["findingClass"] = severity == Severity.CriticalFde ? "Critical-FDE" : severity.ToString(),
                ["path"] = source.Fields.GetValueOrDefault("path"),
                ["volume"] = source.Fields.GetValueOrDefault("volume"),
                ["os_provider"] = source.Fields.GetValueOrDefault("os_provider"),
                ["process_name"] = source.Fields.GetValueOrDefault("process_name"),
                ["signature"] = source.Fields.GetValueOrDefault("signature"),
                ["entropy"] = source.Fields.GetValueOrDefault("entropy"),
                ["note"] = note,
            },
            severity);
}
