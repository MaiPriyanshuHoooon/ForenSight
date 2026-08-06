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
/// Round-2 scope (disclosed): the <see cref="SignatureCarver"/> validated-signature engine STREAMED over the
/// whole target — no in-memory cap, so multi-hundred-GB devices are carved end to end. Deferred:
/// fragmentation-aware reconstruction and allocation-map-guided free-space-only scanning.
/// </summary>
public sealed class CarvingModule : ICollectorModule
{
    private const string Sub = "Carved File";
    private const int MaxFiles = 50_000;
    private const long MaxTotalBytes = 5L * 1024 * 1024 * 1024;  // 5 GB carved-output ceiling
    private const int CopyChunkBytes = 1024 * 1024;              // extraction granularity — bodies never materialize whole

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

        var (stream, length, elevatedRaw) = OpenTarget(context);
        if (stream is null)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Carving: target '{context.TargetPath}' is not a readable file or device — point --target at a " +
                "disk image, a block device, or a file to carve. Skipped.");
            return Array.Empty<Fact>();
        }
        await using var _ = stream;

        context.Progress.SetPhase("Artifact Carving");
        context.Footprint.Record(elevatedRaw ? FootprintKind.Elevation : FootprintKind.Other, Id,
            $"Carving: streaming {(length > 0 ? $"{length:N0} bytes" : "the full surface (size not reported by the device)")} " +
            $"of '{context.TargetPath}'" +
            (elevatedRaw ? "; raw device read (elevated) — read-only, no atime mutation" : "") +
            ". Sliding-window scan with header-length overlap and targeted forward footer search, so objects " +
            "spanning window boundaries are carved whole; the whole surface is scanned (allocation-aware " +
            "free-space-only prioritisation is a later round). Carved bodies + SHA-256/MD5 written ONLY to " +
            "--output/carved/, never the target.");

        var carvedDir = Path.Combine(context.OutputDirectory, "carved");
        Directory.CreateDirectory(carvedDir);

        var facts = new List<Fact>();
        long carvedBytes = 0;
        foreach (var hit in SignatureCarver.Carve(stream, length, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes))
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fileName = $"{hit.Offset:x}_{hit.Signature.Name.Replace(' ', '_').Replace('/', '-')}.{hit.Signature.Extension}";
            var outPath = Path.Combine(carvedDir, fileName);
            var (sha, md5, written) = await ExtractAsync(stream, hit.Offset, hit.Length, outPath, cancellationToken);
            carvedBytes += written;
            context.Progress.ReportItems();

            if (written < hit.Length)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Carving: object at 0x{hit.Offset:x} was cut short — {written:N0} of {hit.Length:N0} bytes " +
                    "readable before the surface ended. The carved body is INCOMPLETE and its hashes cover only " +
                    "the bytes actually recovered.");

            facts.Add(new Fact(Id, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["format"] = hit.Signature.Name,
                    ["extension"] = hit.Signature.Extension,
                    ["offset"] = "0x" + hit.Offset.ToString("x"),
                    ["size_bytes"] = written.ToString(),
                    ["sha256"] = sha,
                    ["md5"] = md5,
                    ["validated"] = hit.Signature.IsValidated ? "true" : "false",
                    ["relative_path"] = Path.GetRelativePath(context.OutputDirectory, outPath),
                    ["source"] = "signature carve of the target byte surface (metadata-free — no original " +
                                 "name/timestamps; recovered by header/footer signature)",
                }));
        }

        bool cappedOut = facts.Count >= MaxFiles || carvedBytes >= MaxTotalBytes;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Carving: {facts.Count} object(s) carved to '{carvedDir}'. Header/footer + validator carving — " +
            "fragmented files recover only their first fragment until fragmentation-aware carving lands." +
            (cappedOut ? $" RUN STOPPED AT A CAP ({MaxFiles:N0} objects / {MaxTotalBytes:N0} bytes) — the surface " +
                         "past the last carved offset was NOT scanned; absence of a result beyond it means nothing."
                       : ""));
        return facts;
    }

    /// <summary>Open the target (file/image or raw device) for streaming. Returns (stream, surfaceLength or
    /// -1 when the device won't report one, usedRawElevatedRead). stream is null when the target isn't readable.</summary>
    private static (FileStream? Stream, long Length, bool ElevatedRaw) OpenTarget(CollectionContext context)
    {
        var target = context.TargetPath;
        bool isDevice = target.StartsWith("/dev/", StringComparison.Ordinal) || target.StartsWith(@"\\.\", StringComparison.Ordinal);
        try
        {
            if (!isDevice && !File.Exists(target))
                return (null, 0, false); // directories / missing paths aren't carve targets

            var stream = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return (stream, ProbeLength(stream), isDevice);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, 0, isDevice);
        }
    }

    /// <summary>Surface size, or -1 when unknown — raw character devices often report neither.</summary>
    private static long ProbeLength(FileStream s)
    {
        try { if (s.Length > 0) return s.Length; } catch (Exception ex) when (ex is IOException or NotSupportedException) { }
        try { long end = s.Seek(0, SeekOrigin.End); if (end > 0) return end; } catch (Exception ex) when (ex is IOException or NotSupportedException) { }
        return -1;
    }

    /// <summary>Copy a carved object out chunk-by-chunk, hashing as it goes — a 500 MB body never lands in RAM.
    /// Returns the hashes and the byte count actually recovered (short when the surface ended early).</summary>
    private static async Task<(string Sha, string Md5, long Written)> ExtractAsync(
        Stream source, long offset, int length, string outPath, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buf = new byte[Math.Min(CopyChunkBytes, length)];
        long written = 0;

        source.Seek(offset, SeekOrigin.Begin);
        await using (var outFs = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            while (written < length)
            {
                ct.ThrowIfCancellationRequested();
                int n = await source.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, length - written)), ct);
                if (n == 0) break;
                sha.AppendData(buf, 0, n);
                md5.AppendData(buf, 0, n);
                await outFs.WriteAsync(buf.AsMemory(0, n), ct);
                written += n;
            }
        }
        return (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                written);
    }
}
