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
/// Scope (disclosed): the <see cref="SignatureCarver"/> validated-signature engine STREAMED over the
/// target — no in-memory cap, so multi-hundred-GB devices are carved end to end. Gap-aware fragment
/// reassembly and allocation-map-guided free-space-only scanning were both listed as deferred in
/// round 2 and have since SHIPPED (<see cref="SignatureCarver.ReassemblyOptions"/>; --carve-free-space-only,
/// which fails open to the full surface when the allocation map is unreadable). Still deferred: carving
/// a fragmented object whose fragments are out of order, which no signature-only engine can resolve.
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


        // Free-space-only is OPT-IN and FAILS OPEN to the full surface: an unreadable allocation map must
        // never quietly shrink the recovery surface, because a partial scan and a clean scan produce the
        // same "N objects carved" line.
        // The map is read either way: even in full-surface mode its CLUSTER SIZE is what lets fragment
        // reassembly step on real allocation boundaries instead of a guess. Only the SCOPE is opt-in.
        var freeSpace = AllocationMap.Read(stream, length);
        var scanExtents = context.CarveFreeSpaceOnly && freeSpace.Recognised ? freeSpace.Extents : null;

        context.Footprint.Record(elevatedRaw ? FootprintKind.Elevation : FootprintKind.Other, Id,
            $"Carving: streaming {(length > 0 ? $"{length:N0} bytes" : "the full surface (size not reported by the device)")} " +
            $"of '{context.TargetPath}'" +
            (elevatedRaw ? "; raw device read (elevated) — read-only, no atime mutation" : "") +
            ". Sliding-window scan with header-length overlap and targeted forward footer search, so objects " +
            "spanning window boundaries are carved whole. " +
            (scanExtents is not null
                ? $"SCOPE: free space ONLY (--carve-free-space-only) — allocation map read as {freeSpace!.Reason}, " +
                  $"{scanExtents.Count:N0} free extent(s) totalling {freeSpace.TotalBytes:N0} bytes " +
                  $"({(length > 0 ? 100.0 * freeSpace.TotalBytes / length : 0):F1}% of the surface). Allocated " +
                  "clusters, file slack and volume slack were NOT scanned; an object spanning two free extents " +
                  "recovers only its first fragment."
                : context.CarveFreeSpaceOnly
                    ? $"SCOPE: FULL surface — --carve-free-space-only was requested but the allocation map could " +
                      $"NOT be read ({freeSpace!.Reason}), so the carve fell back to scanning everything rather " +
                      "than guessing at a subset. Nothing was skipped."
                    : "SCOPE: full surface (allocation-aware free-space-only prioritisation is available via " +
                      "--carve-free-space-only).") +
            $" The volume's allocation map was read either way, for its cluster size ({(freeSpace.ClusterBytes > 0 ? $"{freeSpace.ClusterBytes:N0} bytes" : "unavailable — a 4,096-byte default is assumed")}), " +
            "which is the step size fragment reassembly searches on. Carved bodies + SHA-256/MD5 written " +
            "ONLY to --output/carved/, never the target.");

        var carvedDir = Path.Combine(context.OutputDirectory, "carved");
        Directory.CreateDirectory(carvedDir);

        var facts = new List<Fact>();
        long carvedBytes = 0;
        // Cluster size comes from the allocation map when we have one — fragment boundaries only ever
        // fall on an allocation unit, so a wrong guess just costs candidates, never correctness.
        var reassembly = freeSpace.ClusterBytes > 0
            ? SignatureCarver.ReassemblyOptions.Default with { ClusterSize = freeSpace.ClusterBytes }
            : SignatureCarver.ReassemblyOptions.Default;

        // Surface position, reported as the scan sweeps rather than only when it finds something. A
        // carve that goes ten minutes without a hit used to leave the status line on a stale offset,
        // which is the same thing a stuck scan looks like.
        var carvedSoFar = 0;
        void OnScanned(long offset) => context.Progress.SetActivity(
            length > 0
                ? $"scanning 0x{offset:x} — {100.0 * offset / length:F1}% of the surface, {carvedSoFar:N0} object(s) carved"
                : $"scanning 0x{offset:x} — {carvedSoFar:N0} object(s) carved");

        var hits = scanExtents is not null
            ? SignatureCarver.Carve(stream, scanExtents, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken)
            : SignatureCarver.Carve(stream, length, SignatureCarver.DefaultSignatures(), MaxFiles, MaxTotalBytes,
                                    reassembly: reassembly, onScanned: OnScanned, ct: cancellationToken);

        int reassembled = 0;
        foreach (var hit in hits)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fileName = $"{hit.Offset:x}_{hit.Signature.Name.Replace(' ', '_').Replace('/', '-')}" +
                           (hit.IsReassembled ? "_reassembled" : "") + $".{hit.Signature.Extension}";
            var outPath = Path.Combine(carvedDir, fileName);
            var fragments = hit.Fragments ?? new[] { (hit.Offset, (long)hit.Length) };
            var (sha, md5, written) = await ExtractAsync(stream, fragments, outPath, cancellationToken);
            carvedBytes += written;
            if (hit.IsReassembled) reassembled++;
            carvedSoFar++;
            context.Progress.SetActivity(length > 0
                ? $"carved {hit.Signature.Name} at 0x{hit.Offset:x} — {100.0 * hit.Offset / length:F1}% of the surface"
                : $"carved {hit.Signature.Name} at 0x{hit.Offset:x}");
            context.Progress.ReportItems();

            if (written < hit.Length)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Carving: object at 0x{hit.Offset:x} was cut short — {written:N0} of {hit.Length:N0} bytes " +
                    "readable before the surface ended. The carved body is INCOMPLETE and its hashes cover only " +
                    "the bytes actually recovered.");

            var carvedFact = new Fact(Id, Sub, FactClassification.SystemContextMetric,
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
                    // A reassembled body is NOT the same class of evidence as a contiguous one, and the
                    // report must never let the two blur together. Both fields are always present so
                    // "contiguous" is an explicit statement rather than an absent field.
                    ["reassembled"] = hit.IsReassembled ? "true" : "false",
                    ["fragments"] = fragments.Count.ToString(),
                    ["fragment_offsets"] = string.Join(" + ", fragments.Select(f => $"0x{f.Item1:x}[{f.Item2}]")),
                    ["source"] = hit.IsReassembled
                        ? "signature carve, REASSEMBLED from " + fragments.Count + " non-adjacent fragments " +
                          "(metadata-free — no original name/timestamps). The join was CONFIRMED by the " +
                          "format's own per-chunk CRC-32, not inferred: a wrong fragment fails that check with " +
                          "probability ~1-2^-32. Fragment byte ranges are listed in fragment_offsets so the " +
                          "join can be independently re-derived from the source image."
                        : "signature carve of the target byte surface (metadata-free — no original " +
                          "name/timestamps; recovered contiguously by header/footer signature)",
                });
            facts.Add(carvedFact);
            // Straight to the store: a carve that finds one object every few minutes should show one
            // more fact every few minutes, not nothing for an hour and then all of them.
            context.PublishFacts(new[] { carvedFact });
        }

        bool cappedOut = facts.Count >= MaxFiles || carvedBytes >= MaxTotalBytes;
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Carving: {facts.Count} object(s) carved to '{carvedDir}'" +
            (reassembled > 0
                ? $", of which {reassembled} were REASSEMBLED from non-adjacent fragments (bifragment carve). " +
                  "Every reassembly was confirmed by the format's own CRC-32 before being emitted; candidates " +
                  "that only looked plausible were discarded, never written."
                : ". No object required reassembly.") +
            " Formats carrying no checksum able to CONFIRM a join (JPEG, GIF, PDF, ZIP, TIFF, SQLite, WAV and " +
            "the archive families) are NEVER stitched — for those a fragmented file still recovers only its " +
            "first fragment, which is a deliberate refusal to fabricate, not a gap in coverage." +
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
        Stream source, IReadOnlyList<(long Offset, long Length)> fragments, string outPath, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buf = new byte[CopyChunkBytes];
        long written = 0;

        await using (var outFs = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            foreach (var (offset, length) in fragments)
            {
                long done = 0;
                source.Seek(offset, SeekOrigin.Begin);
                while (done < length)
                {
                    ct.ThrowIfCancellationRequested();
                    int n = await source.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, length - done)), ct);
                    if (n == 0) break;
                    sha.AppendData(buf, 0, n);
                    md5.AppendData(buf, 0, n);
                    await outFs.WriteAsync(buf.AsMemory(0, n), ct);
                    done += n;
                    written += n;
                }
            }
        }
        return (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                written);
    }
}
