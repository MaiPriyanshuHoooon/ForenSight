using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Unallocated-Space Signature Carving — Gateway Review #12 (docs/gateways/unallocated-carving.md),
/// APPROVED Option D. The FS-agnostic deep-recovery tier: recovers file BODIES that have no surviving
/// metadata (emptied trash, formatted volume, overwritten $MFT/journal) by scanning raw bytes for file
/// signatures. Complements the metadata tiers (Gateway #11) — carving has no filenames/timestamps but
/// works on every OS and after metadata is gone.
///
/// LAB-MODE + OPT-IN gated (never the default fast pass — carving is slow, disclosed-heavy). ELEVATION
/// needed to read a raw device (a file/image target does not). Writes carved bodies ONLY to
/// <c>--output/carved/</c> (§3), each hashed (SHA-256 + MD5); emits one neutral FACT per carved object.
///
/// Round-1 scope (disclosed): the <see cref="SignatureCarver"/> validated-signature engine over a capped
/// in-memory buffer of the target. Deferred: fragmentation-aware reconstruction, allocation-map-guided
/// free-space-only scanning, and streaming carving of multi-hundred-GB raw devices.
/// </summary>
public sealed class CarvingModule : ICollectorModule
{
    private const string Sub = "Carved File";
    private const int MaxFiles = 50_000;
    private const long MaxTotalBytes = 5L * 1024 * 1024 * 1024;  // 5 GB carved-output ceiling
    private const long ReadCapBytes = 2000L * 1024 * 1024;       // in-memory scan window (round-1); < int.MaxValue so the byte[] length can't overflow

    public string Id => "crossplatform.carving";
    public string DisplayName => "Carved Files";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    /// <summary>Collects nothing outside Lab Mode — see the guard in CollectAsync.</summary>
    public bool LabOnly => true;

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // Lab-only (Q: LOCKED) — carving NEVER runs in the default fast pass.
        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Carving: skipped — Lab Mode is off. Unallocated carving is slow, false-positive-heavy, and " +
                "filename-free; it is a Lab-tier deep-recovery pass (--lab), never the default triage path.");
            return Array.Empty<Fact>();
        }
        // Opt-in — even in Lab Mode, carving only runs when explicitly requested.
        if (!context.CarveUnallocatedOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Carving: available but NOT run — --carve-unallocated was not set. Opt-in only (slow, heavy).");
            return Array.Empty<Fact>();
        }

        var (buffer, truncated, elevatedRaw) = ReadTarget(context, cancellationToken);
        if (buffer is null)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carving: target '{context.TargetPath}' is not a readable file or device — point --target at a " +
                "disk image, a block device, or a file to carve. Skipped.");
            return Array.Empty<Fact>();
        }

        context.Progress.SetPhase("Artifact Carving");
        context.Footprint.Record(elevatedRaw ? FootprintKind.Elevation : FootprintKind.Other, Id,
            $"Carving: scanning {buffer.Length:N0} bytes of '{context.TargetPath}'" +
            (truncated ? $" (TRUNCATED to the {ReadCapBytes:N0}-byte round-1 in-memory window — a larger target " +
                         "is only partially carved until streaming carve lands)" : "") +
            (elevatedRaw ? "; raw device read (elevated) — read-only, no atime mutation" : "") +
            ". Full-surface scan (allocation-aware free-space-only prioritisation is a later round); carved " +
            "bodies + SHA-256/MD5 written ONLY to --output/carved/, never the target.");

        var carvedDir = Path.Combine(context.OutputDirectory, "carved");
        Directory.CreateDirectory(carvedDir);

        var facts = new List<Fact>();
        foreach (var hit in SignatureCarver.Carve(buffer, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes))
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Materialize to a byte[] (no Span held across the await below).
            var content = buffer.AsSpan(checked((int)hit.Offset), hit.Length).ToArray();
            var sha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
            var md5 = Convert.ToHexString(MD5.HashData(content)).ToLowerInvariant();

            var fileName = $"{hit.Offset:x}_{hit.Signature.Name.Replace(' ', '_').Replace('/', '-')}.{hit.Signature.Extension}";
            var outPath = Path.Combine(carvedDir, fileName);
            await File.WriteAllBytesAsync(outPath, content, cancellationToken);
            context.Progress.ReportItems();

            facts.Add(new Fact(Id, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["format"] = hit.Signature.Name,
                    ["extension"] = hit.Signature.Extension,
                    ["offset"] = "0x" + hit.Offset.ToString("x"),
                    ["size_bytes"] = hit.Length.ToString(),
                    ["sha256"] = sha,
                    ["md5"] = md5,
                    ["validated"] = hit.Signature.IsValidated ? "true" : "false",
                    ["relative_path"] = Path.GetRelativePath(context.OutputDirectory, outPath),
                    ["source"] = "signature carve of the target byte surface (metadata-free — no original " +
                                 "name/timestamps; recovered by header/footer signature)",
                }));
        }

        context.Footprint.Record(FootprintKind.Other, Id,
            $"Carving: {facts.Count} object(s) carved to '{carvedDir}'. Header/footer + validator carving " +
            "(round 1) — fragmented files recover only their first fragment until fragmentation-aware carving lands.");
        return facts;
    }

    /// <summary>Read the target (file/image or raw device) into a capped in-memory buffer. Returns
    /// (buffer, wasTruncated, usedRawElevatedRead). buffer is null when the target isn't readable.</summary>
    private static (byte[]? Buffer, bool Truncated, bool ElevatedRaw) ReadTarget(CollectionContext context, CancellationToken ct)
    {
        var target = context.TargetPath;
        bool isDevice = target.StartsWith("/dev/", StringComparison.Ordinal) || target.StartsWith(@"\\.\", StringComparison.Ordinal);
        try
        {
            if (!isDevice && !File.Exists(target))
                return (null, false, false); // directories / missing paths aren't carve targets in round 1

            using var stream = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            long available = TryLength(stream);
            bool truncated = available > ReadCapBytes;
            int toRead = (int)Math.Min(available > 0 ? available : ReadCapBytes, ReadCapBytes);

            var buffer = new byte[toRead];
            int read = 0;
            while (read < toRead)
            {
                ct.ThrowIfCancellationRequested();
                int n = stream.Read(buffer, read, toRead - read);
                if (n == 0) break;
                read += n;
            }
            if (read < toRead)
                Array.Resize(ref buffer, read);
            return (buffer, truncated, isDevice);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, false, isDevice);
        }
    }

    private static long TryLength(FileStream s)
    {
        try { return s.Length; } catch (Exception ex) when (ex is IOException or NotSupportedException) { return 0; }
    }
}
