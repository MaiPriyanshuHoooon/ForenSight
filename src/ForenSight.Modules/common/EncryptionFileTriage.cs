using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The Encryption/FDE §9.2 high-speed file-triage stage (docs/gateways/encryption-fde.md §4
/// Option C, §5 #4). Rides the EXISTING File Category walk — it never adds a second traversal:
/// <see cref="ForenSight.Modules.Crossplatform.FileCategoryModule"/> hands it (a) the matched-file
/// paths already enumerated and (b) the walk's residue (files that matched no category), exactly
/// the way <see cref="FileHashProvider"/> is layered AFTER the walk.
///
/// Emits NEUTRAL facts only (§0.1) — the analyzer assigns severity:
///  • "EFS Encrypted File" — the Windows <see cref="FileAttributes.Encrypted"/> bit read from
///    directory metadata (no body read, no atime touch); on non-Windows the bit is never set so
///    this yields nothing (runtime OS gating by construction).
///  • "Archive Encryption" — the ZIP general-purpose-flag bit 0 read from header bytes only (never
///    decompressed).
///  • "Potential Encrypted Container" — Shannon entropy &gt; threshold over a first-block sample,
///    AND no compressed/container magic, AND size % 512 == 0, AND size ≥ min (§5 #4).
///
/// Only residue files that clear the size gate are ever opened, and only for a bounded first-block
/// read — the same small candidate set the walk already touched, confining atime exposure.
/// </summary>
internal static class EncryptionFileTriage
{
    private const int SampleBytes = 4096; // §9.2 "first 1–4 KB" — the top of that range

    public static IReadOnlyList<Fact> Run(
        string moduleId,
        IReadOnlyCollection<string> matchedFilePaths,
        IReadOnlyCollection<string> residuePaths,
        CollectionContext context)
    {
        var thresholds = EncryptionSidecar.LoadThresholds(moduleId, context);
        var facts = new List<Fact>();

        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Encryption/FDE §9.2 file-triage enabled: the EFS/attribute bit is read from directory " +
            "metadata already in hand (no body read); the archive-encryption bit and Shannon-entropy " +
            "container heuristic open ONLY the walk's unclassified residue files that pass the size gate " +
            $"(≥ {thresholds.MinSizeBytes:N0} bytes), for a bounded {SampleBytes}-byte first-block read. " +
            "Each such promoted read is logged below; this carries the same atime posture already " +
            "disclosed for the File Category Stage-2 signature reads.");

        // ---- EFS bit — Windows-only in effect, metadata-only, no content read ----
        // L1: check matched AND residue paths (an EFS-encrypted file that matched no category rule
        // would otherwise be missed). L3: dedup across both sets — the attribute read is metadata-
        // only (no size gate, no body read, no atime touch), so no size threshold applies here.
        var efsSeen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in matchedFilePaths.Concat(residuePaths))
        {
            if (!efsSeen.Add(path))
                continue;

            FileAttributes attrs;
            try { attrs = File.GetAttributes(path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            if (attrs.HasFlag(FileAttributes.Encrypted))
            {
                facts.Add(new Fact(moduleId, "EFS Encrypted File", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["path"] = path,
                        ["mechanism"] = "FileAttributes.Encrypted (EFS)",
                    }));
            }
        }

        // ---- archive-encryption bit + entropy container heuristic on the residue ----
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in residuePaths)
        {
            if (!seen.Add(path))
                continue;

            long size;
            try { size = new FileInfo(path).Length; } // metadata stat(), never a content read
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            if (size < thresholds.MinSizeBytes)
                continue; // size gate BEFORE opening — confines the content-read set to large residue

            var header = TryReadHeader(path);
            if (header is null)
                continue;

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Encryption/FDE: sampled '{EncryptionScan.Sanitize(path)}' ({size:N0} bytes) — first-block read of {header.Length} bytes (read-only) for the container/archive heuristic.");

            // ZIP: encryption is a header-readable general-purpose-flag bit — never decompress.
            if (IsZip(header))
            {
                if (IsZipEncrypted(header))
                {
                    facts.Add(new Fact(moduleId, "Archive Encryption", FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["path"] = path,
                            ["size_bytes"] = size.ToString(),
                            ["archive_format"] = "zip",
                            ["encrypted"] = "true",
                            ["mechanism"] = "ZIP general-purpose flag bit 0 (header-only)",
                        }));
                }
                continue; // ZIP has known magic → never an entropy container candidate
            }

            // Any other known compressed/container magic disqualifies the entropy heuristic: a
            // container is indistinguishable from random data precisely because it has NO magic.
            if (HasKnownMagic(header))
                continue;

            if (size % 512 != 0)
                continue; // §5 #4 gate — encrypted volumes are sector-multiple sized

            var entropy = EncryptionScan.ShannonEntropy(header);
            if (entropy > thresholds.MinEntropy)
            {
                facts.Add(new Fact(moduleId, "Potential Encrypted Container", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["path"] = path,
                        ["size_bytes"] = size.ToString(),
                        ["entropy"] = entropy.ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
                        ["entropy_threshold"] = thresholds.MinEntropy.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
                        ["sampled_bytes"] = header.Length.ToString(),
                        // Verbatim honesty label (§6 Q3) — the analyzer keeps it at Medium and the
                        // report surfaces the named false-positive sources.
                        ["heuristic"] = "size%512==0 + size>=min + no container magic + Shannon entropy > threshold",
                    }));
            }
        }

        return facts;
    }

    private static byte[]? TryReadHeader(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[SampleBytes];
            int total = 0;
            int n;
            while (total < buffer.Length && (n = stream.Read(buffer, total, buffer.Length - total)) > 0)
                total += n;
            if (total == 0)
                return null;
            return total == buffer.Length ? buffer : buffer[..total];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool IsZip(ReadOnlySpan<byte> h) =>
        h.Length >= 4 && h[0] == 0x50 && h[1] == 0x4B && (h[2] == 0x03 || h[2] == 0x05 || h[2] == 0x07);

    /// <summary>ZIP local-file-header general-purpose flag is the 16-bit little-endian field at
    /// offset 6; bit 0 set = the entry is encrypted. Header bytes only, never a decompress.</summary>
    private static bool IsZipEncrypted(ReadOnlySpan<byte> h)
    {
        if (h.Length < 8 || !(h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04))
            return false;
        int gpFlag = h[6] | (h[7] << 8);
        return (gpFlag & 0x0001) != 0;
    }

    // Known compressed/container/media magics — presence of ANY of these means "not a blank-magic
    // encrypted container", so the entropy heuristic is skipped (avoids the classic .iso / packed-
    // media false positive the report must name, §6 Q3). Header bytes only.
    private static bool HasKnownMagic(ReadOnlySpan<byte> h)
    {
        if (h.Length < 4)
            return false;
        return StartsWith(h, 0x37, 0x7A, 0xBC, 0xAF)        // 7z
            || StartsWith(h, 0x52, 0x61, 0x72, 0x21)        // RAR
            || StartsWith(h, 0x1F, 0x8B)                    // gzip
            || StartsWith(h, 0x42, 0x5A, 0x68)              // bzip2 "BZh"
            || StartsWith(h, 0xFD, 0x37, 0x7A, 0x58, 0x5A)  // xz
            || StartsWith(h, 0x28, 0xB5, 0x2F, 0xFD)        // zstd
            || StartsWith(h, 0x04, 0x22, 0x4D, 0x18)        // lz4
            || StartsWith(h, 0xFF, 0xD8, 0xFF)              // JPEG
            || StartsWith(h, 0x89, 0x50, 0x4E, 0x47)        // PNG
            || StartsWith(h, 0x25, 0x50, 0x44, 0x46)        // %PDF
            || StartsWith(h, 0x00, 0x00, 0x01, 0x00)        // ICO
            || IsIso9660(h);
    }

    private static bool IsIso9660(ReadOnlySpan<byte> h) =>
        h.Length >= 6 && h[0] == 0x01 && h[1] == 0x43 && h[2] == 0x44 && h[3] == 0x30 && h[4] == 0x30 && h[5] == 0x31; // "\x01CD001"

    private static bool StartsWith(ReadOnlySpan<byte> h, params byte[] magic)
    {
        if (h.Length < magic.Length)
            return false;
        for (int i = 0; i < magic.Length; i++)
            if (h[i] != magic[i])
                return false;
        return true;
    }
}
