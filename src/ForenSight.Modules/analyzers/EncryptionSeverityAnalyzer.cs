using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// The Encryption/FDE severity layer (docs/decisions/encryption-fde.md §0.1, §5 #1/#5). Reuses the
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
                $"Encryption and full-disk encryption (FDE) severity: {findings.Count} state {(findings.Count == 1 ? "artifact" : "artifacts")} scored as findings. " +
                "Critical (FDE) is active FDE or a running encryptor; High is the Windows EFS or archive-encryption flag; Medium is the entropy container test. " +
                $"{corroborated} entropy {(corroborated == 1 ? "candidate matches" : "candidates match")} a volume recorded by a container program and rose from Medium to High. " +
                (recordedContainers.Count == 0
                    ? "No VeraCrypt or TrueCrypt volume history was available to check entropy candidates against."
                    : $"{recordedContainers.Count} recorded container {(recordedContainers.Count == 1 ? "path was" : "paths were")} available to check against."));

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    private Fact? Map(Fact fact, IReadOnlySet<string> recordedContainers, ref int corroborated)
    {
        switch (fact.SubArtifact)
        {
            case "FDE Volume State" when fact.Fields.GetValueOrDefault("fde_active") == "true":
                return Finding(fact, "Active Full-Disk Encryption", Severity.CriticalFde,
                    "Active full-disk encryption (FDE) detected.");

            case "Volume Header Signature" when fact.Fields.GetValueOrDefault("fde_signature") == "true":
                return Finding(fact, "On-Disk FDE Signature", Severity.CriticalFde,
                    "Full-disk-encryption signature read from the raw partition header.");

            case "Running Encryptor Process":
                return Finding(fact, "Running Encryptor Process", Severity.CriticalFde,
                    "An encryption program is running.");

            case "EFS Encrypted File":
                return Finding(fact, "EFS Encrypted File", Severity.High,
                    "The file has the Windows EFS (Encrypting File System) attribute.");

            case "Archive Encryption" when fact.Fields.GetValueOrDefault("encrypted") == "true":
                return Finding(fact, "Encrypted Archive", Severity.High,
                    "The archive header marks its contents as encrypted.");

            // Corroborated first: same artifact, but no longer a heuristic about THIS file.
            case "Potential Encrypted Container"
                when fact.Fields.GetValueOrDefault("path") is { } candidatePath && recordedContainers.Contains(Normalize(candidatePath)):
                corroborated++;
                return Finding(fact, "Encrypted Container (corroborated by the container tool's own history)", Severity.High,
                    "High-entropy file with no file signature; path recorded in the VeraCrypt or TrueCrypt volume history.");

            case "Potential Encrypted Container":
                return Finding(fact, "Potential Encrypted Container (heuristic — not confirmable)", Severity.Medium,
                    "High-entropy file with no file signature; possible encrypted container.");

            // Gateway #29 §10a Q8: a key that opens a selected volume is High, an attributed one Medium, the unattributed summary Low, RSA Medium (High on a match with a collected key or certificate). Never Critical.
            case "Recovered Encryption Keys":
                return KeyFinding(fact);

            default:
                return null;
        }
    }

    private Fact? KeyFinding(Fact fact)
    {
        var f = fact.Fields;
        var type = f.GetValueOrDefault("key_type") ?? "";
        var conf = f.GetValueOrDefault("confidence");
        var (sev, label, note) = type switch
        {
            "RSA private key" => (Severity.Medium, "RSA Private Key in Memory", "A valid RSA private key was held in memory."),
            "AES key (unattributed)" => (Severity.Low, "Unmatched Encryption Keys in Memory", "AES key schedules were found in memory and not matched to any drive or container."),
            _ when conf == "Confirmed" => (Severity.High, "Encryption Key Opens a Selected Volume", "The key decrypts the selected volume or container."),
            _ => (Severity.Medium, "Likely Volume Key in Memory", "The key was attributed by its structure but not proven against a selected volume."),
        };
        return new Fact(Id, label, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = fact.ModuleId, ["sourceSubArtifact"] = fact.SubArtifact, ["findingClass"] = sev.ToString(),
                ["key_type"] = type, ["key_fingerprint"] = f.GetValueOrDefault("key_fingerprint"), ["unlocks"] = f.GetValueOrDefault("unlocks"),
                ["confidence"] = conf, ["export_file"] = f.GetValueOrDefault("export_file"), ["note"] = note,
            }, sev);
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
