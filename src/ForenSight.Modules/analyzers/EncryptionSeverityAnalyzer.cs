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
                $"Encryption/FDE severity layer: promoted {findings.Count} neutral state fact(s) to scored " +
                "findings (state→tier lookup; collectors never scored these). Critical-FDE = active FDE / " +
                "running encryptor; High = EFS/archive-encryption bit; Medium = entropy container heuristic. " +
                $"{corroborated} entropy candidate(s) were CORROBORATED against a container tool's own recorded " +
                "volume list and promoted Medium→High. " +
                (recordedContainers.Count == 0
                    ? "No VeraCrypt/TrueCrypt volume history was available this run, so NO entropy candidate could be " +
                      "corroborated either way — an uncorroborated candidate here means 'no history to check against', " +
                      "not 'checked and found unrelated'."
                    : $"{recordedContainers.Count} recorded container path(s) were available to check against."));

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    private Fact? Map(Fact fact, IReadOnlySet<string> recordedContainers, ref int corroborated)
    {
        switch (fact.SubArtifact)
        {
            case "FDE Volume State" when fact.Fields.GetValueOrDefault("fde_active") == "true":
                return Finding(fact, "Active Full-Disk Encryption", Severity.CriticalFde,
                    "Active FDE detected — Critical scene warning. If the volume is unlocked, acquire RAM NOW " +
                    "(the on-the-fly encryption key lives in memory only while unlocked); keep the machine " +
                    "powered and seize the disk.");

            case "Volume Header Signature" when fact.Fields.GetValueOrDefault("fde_signature") == "true":
                return Finding(fact, "On-Disk FDE Signature", Severity.CriticalFde,
                    "A full-disk-encryption on-disk signature was read from the raw partition header (catches " +
                    "dismounted/on-disk FDE the OS state query can miss).");

            case "Running Encryptor Process":
                return Finding(fact, "Running Encryptor Process", Severity.CriticalFde,
                    "An encryption application is running on the live system — data may be actively encrypting/" +
                    "decrypting; treat as a Critical scene condition.");

            case "EFS Encrypted File":
                return Finding(fact, "EFS Encrypted File", Severity.High,
                    "File carries the Windows EFS/Encrypted attribute bit.");

            case "Archive Encryption" when fact.Fields.GetValueOrDefault("encrypted") == "true":
                return Finding(fact, "Encrypted Archive", Severity.High,
                    "Archive header declares its contents encrypted (encryption bit read from header bytes only, " +
                    "never decompressed).");

            // Corroborated first: same artifact, but no longer a heuristic about THIS file.
            case "Potential Encrypted Container"
                when fact.Fields.GetValueOrDefault("path") is { } candidatePath && recordedContainers.Contains(Normalize(candidatePath)):
                corroborated++;
                return Finding(fact, "Encrypted Container (corroborated by the container tool's own history)", Severity.High,
                    "High-entropy, sector-multiple, no-magic blob AND this exact path appears in VeraCrypt/TrueCrypt's " +
                    "own recorded volume list — so the container tool itself records having opened it. The entropy " +
                    "heuristic alone is probabilistic; this corroboration is not, which is why this is High rather " +
                    "than Medium. It still says nothing about the CONTENTS, which remain unreadable without the key.");

            case "Potential Encrypted Container":
                return Finding(fact, "Potential Encrypted Container (heuristic — not confirmable)", Severity.Medium,
                    "High-entropy, sector-multiple, no-magic blob — a POSSIBLE encrypted container only. This is " +
                    "explicitly probabilistic (VeraCrypt/TrueCrypt containers are indistinguishable from random " +
                    "data by design). Known false-positive sources: compressed media, .iso images, and pre-wiped " +
                    "free space. Not confirmable without the key; hidden-volume detection is out of scope.");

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
